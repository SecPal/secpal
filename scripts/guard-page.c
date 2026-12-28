// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#define _GNU_SOURCE
#include "guard-confinement.h"
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mupdf/fitz.h>
#include <mupdf/pdf.h>
#include <zlib.h>

#define INVALID 2
#define UNQUALIFIED 3
#define EDGE 1600
#define PIXELS 25000000
#define MAX_RAW (64 * 1024 * 1024)

typedef unsigned char byte;
static byte input[4 * 1024 * 1024 + 1];
static int diagnostic;

// One disposable process. Never emit diagnostics, partial decoder results or metadata.
static void reject(void *user, const char *message)
{
    (void)user;
    (void)message;
    diagnostic = 1;
}

static unsigned u16(const byte *p, int little)
{
    return little ? p[0] + 256u * p[1] : p[1] + 256u * p[0];
}

static uint32_t u32(const byte *p, int little)
{
    return little ? u16(p, 1) + 65536u * u16(p + 2, 1) : u16(p + 2, 0) + 65536u * u16(p, 0);
}

// IFD0 only. Do not follow offsets into thumbnails, GPS or maker metadata.
static int orientation(const byte *p, size_t n)
{
    if (n < 8 || (memcmp(p, "II", 2) && memcmp(p, "MM", 2)))
        return 0;
    int le = p[0] == 'I';
    size_t off = u32(p + 4, le);
    if (u16(p + 2, le) != 42 || off < 8 || off > n - 2)
        return 0;
    unsigned count = u16(p + off, le);
    off += 2;
    if (count > (n - off) / 12)
        return 0;
    int value = 0;
    for (unsigned i = 0; i < count; ++i, off += 12) {
        if (u16(p + off, le) != 0x112)
            continue;
        if (value || u16(p + off + 2, le) != 3 || u32(p + off + 4, le) != 1)
            return 0;
        value = u16(p + off + 8, le);
        if (value < 1 || value > 8)
            return 0;
    }
    return value ? value : 1;
}

// JPEG admission remains the strict external decoder's job. APP1 need not be first.
static int jpeg_orientation(size_t n)
{
    if (n < 4 || u16(input, 0) != 0xffd8 || u16(input + n - 2, 0) != 0xffd9)
        return 0;
    int value = 0;
    for (size_t pos = 2; pos < n;) {
        if (input[pos] != 255)
            return 0;
        while (pos < n && input[pos] == 255)
            ++pos;
        if (n - pos < 3)
            return 0;
        int marker = input[pos++];
        size_t length = u16(input + pos, 0);
        if (length < 2 || length > n - pos)
            return 0;
        if (marker == 0xda)
            return value ? value : 1;
        if (marker == 0xe1 && length >= 8 && !memcmp(input + pos + 2, "Exif\0\0", 6)) {
            if (value || !(value = orientation(input + pos + 8, length - 8)))
                return 0;
        }
        pos += length;
    }
    return 0;
}

#include "guard-png.h"

static fz_pixmap *canvas(fz_context *ctx, int w, int h)
{
    if (w < 1 || h < 1 || w > EDGE || h > EDGE)
        return NULL;
    fz_pixmap *pix = fz_new_pixmap(ctx, fz_device_rgb(ctx), w, h, NULL, 0);
    fz_clear_pixmap_with_value(ctx, pix, 255);
    return pix;
}

static fz_pixmap *picture(fz_context *ctx, size_t n, int exif)
{
    // EXIF transforms of the unit square; swap output axes for 5..8.
    static const fz_matrix transform[] = {
        {1,0,0,1,0,0}, {-1,0,0,1,1,0}, {-1,0,0,-1,1,1}, {1,0,0,-1,0,1},
        {0,1,1,0,0,0}, {0,1,-1,0,1,0}, {0,-1,-1,0,1,1}, {0,-1,1,0,0,1}
    };
    if (exif < 1 || exif > 8)
        return NULL;
    fz_buffer *buffer = fz_new_buffer_from_shared_data(ctx, input, n);
    fz_image *image = fz_new_image_from_buffer(ctx, buffer);
    if (image->w <= 0 || image->h <= 0 || image->w > PIXELS / image->h)
        return NULL;
    float scale = fminf(1, EDGE / fmaxf(image->w, image->h));
    int w = fmaxf(1, roundf((exif >= 5 ? image->h : image->w) * scale));
    int h = fmaxf(1, roundf((exif >= 5 ? image->w : image->h) * scale));
    fz_pixmap *pix = canvas(ctx, w, h);
    if (!pix)
        return NULL;
    fz_device *dev = fz_new_draw_device(ctx, fz_identity, pix);
    fz_fill_image(ctx, dev, image, fz_post_scale(transform[exif - 1], w, h), 1, fz_default_color_params);
    fz_close_device(ctx, dev);
    fz_drop_device(ctx, dev);
    fz_drop_image(ctx, image);
    fz_drop_buffer(ctx, buffer);
    return pix;
}

// Qualification only. Check the original, not a rendered page. The caller still
// requires both confined QPDF checks. Each invocation exits after one document.
static int check_stream(fz_context *ctx, pdf_document *doc, int num, size_t n,
                        size_t *remaining, pdf_lexbuf *lex)
{
    // Copy the offset before resolving an indirect Length: resolving objects
    // can reorganize the xref. Do not rely on a decoder finding its own EOF.
    pdf_xref_entry *entry = pdf_cache_object(ctx, doc, num);
    if (!entry || entry->stm_ofs <= 0 || (uint64_t)entry->stm_ofs > n)
        return 0;
    size_t start = (size_t)entry->stm_ofs;
    pdf_obj *length = pdf_dict_get(ctx, entry->obj, PDF_NAME(Length));
    if (!pdf_is_int(ctx, length))
        return 0;
    int64_t size = pdf_to_int64(ctx, length);
    if (size < 0 || (uint64_t)size > n - start)
        return 0;
    size_t end = start + (size_t)size;
    if (end < n && input[end] == '\r')
        ++end;
    if (end < n && input[end] == '\n')
        ++end;
    if (n - end < 9 || memcmp(input + end, "endstream", 9))
        return 0;
    fz_stream *tail = fz_open_memory(ctx, input + end, n - end);
    int complete = pdf_lex(ctx, tail, lex) == PDF_TOK_ENDSTREAM && pdf_lex(ctx, tail, lex) == PDF_TOK_ENDOBJ;
    fz_drop_stream(ctx, tail);
    if (!complete)
        return 0;

    fz_stream *decoded = pdf_open_stream_number(ctx, doc, num);
    byte block[8192];
    size_t got;
    while ((got = fz_read(ctx, decoded, block, sizeof(block))) != 0) {
        if (got > *remaining || diagnostic)
            return 0;
        *remaining -= got;
    }
    int ok = !decoded->error;
    fz_drop_stream(ctx, decoded);
    return ok && !diagnostic;
}

static int check_contents(fz_context *ctx, pdf_document *doc, pdf_obj *page, pdf_lexbuf *lex)
{
    pdf_obj *contents = pdf_dict_get(ctx, page, PDF_NAME(Contents));
    if (!contents)
        return 1;
    // Parse operands and delimiters without executing drawing operators or
    // requiring fonts, XObjects, page dimensions or a successful rendering.
    fz_stream *stm = pdf_open_contents_stream(ctx, doc, contents);
    while (!diagnostic) {
        pdf_token token = pdf_lex(ctx, stm, lex);
        switch (token) {
        case PDF_TOK_EOF: {
            int ok = !stm->error;
            fz_drop_stream(ctx, stm);
            return ok;
        }
        case PDF_TOK_OPEN_ARRAY:
            pdf_drop_obj(ctx, pdf_parse_array(ctx, doc, stm, lex));
            break;
        case PDF_TOK_OPEN_DICT:
            pdf_drop_obj(ctx, pdf_parse_dict(ctx, doc, stm, lex));
            break;
        case PDF_TOK_KEYWORD:
            if (!strcmp(lex->scratch, "BI")) {
                // Inline images contain binary data. Let MuPDF parse them with
                // a sink processor; never search for an EI substring ourselves.
                fz_drop_stream(ctx, stm);
                fz_cookie cookie = {0};
                pdf_processor *sink = pdf_new_processor(ctx, sizeof(pdf_processor));
                pdf_obj *resources = pdf_dict_get_inheritable(ctx, page, PDF_NAME(Resources));
                pdf_process_contents(ctx, sink, doc, resources, contents, &cookie, NULL);
                pdf_close_processor(ctx, sink);
                pdf_drop_processor(ctx, sink);
                return !cookie.abort && !cookie.errors && !cookie.incomplete && !diagnostic;
            }
            break;
        case PDF_TOK_NAME: case PDF_TOK_INT: case PDF_TOK_REAL: case PDF_TOK_STRING:
        case PDF_TOK_TRUE: case PDF_TOK_FALSE: case PDF_TOK_NULL:
            break;
        default:
            return 0;
        }
    }
    return 0;
}

static int check_pdf(fz_context *ctx, size_t n)
{
    if (n < 5 || memcmp(input, "%PDF-", 5))
        return INVALID;
    fz_stream *stream = fz_open_memory(ctx, input, n);
    pdf_document *doc = pdf_open_document_with_stream(ctx, stream);
    if (diagnostic || pdf_was_repaired(ctx, doc) || pdf_needs_password(ctx, doc) ||
        pdf_dict_gets(ctx, pdf_trailer(ctx, doc), "Encrypt") || pdf_check_document(ctx, doc) ||
        diagnostic || pdf_was_repaired(ctx, doc))
        return INVALID;
    // MuPDF recognizes fast web view but does not check the hint tables as
    // QPDF does. Do not return a positive verdict for that unqualified case.
    if (pdf_doc_was_linearized(ctx, doc))
        return UNQUALIFIED;
    pdf_obj *trailer = pdf_trailer(ctx, doc);
    int objects = pdf_xref_len(ctx, doc);
    if (pdf_dict_get_int(ctx, trailer, PDF_NAME(Size)) != objects ||
        !pdf_name_eq(ctx, pdf_dict_getp(ctx, trailer, "Root/Type"), PDF_NAME(Catalog)) ||
        !pdf_name_eq(ctx, pdf_dict_getp(ctx, trailer, "Root/Pages/Type"), PDF_NAME(Pages)))
        return INVALID;
    pdf_lexbuf lex;
    pdf_lexbuf_init(ctx, &lex, PDF_LEXBUF_SMALL);
    size_t remaining = MAX_RAW;
    for (int i = 1; i < objects; ++i) {
        if (pdf_object_exists(ctx, doc, i) && pdf_obj_num_is_stream(ctx, doc, i) &&
            !check_stream(ctx, doc, i, n, &remaining, &lex))
            return INVALID;
    }
    int pages = pdf_count_pages(ctx, doc);
    if (pages < 1 || pages >= objects)
        return INVALID;
    for (int i = 0; i < pages; ++i) {
        pdf_obj *page = pdf_lookup_page_obj(ctx, doc, i);
        if (!pdf_name_eq(ctx, pdf_dict_get(ctx, page, PDF_NAME(Type)), PDF_NAME(Page)) ||
            !pdf_dict_get(ctx, page, PDF_NAME(Parent)) || !check_contents(ctx, doc, page, &lex))
            return INVALID;
    }
    pdf_lexbuf_fin(ctx, &lex);
    int repaired = pdf_was_repaired(ctx, doc);
    pdf_drop_document(ctx, doc);
    fz_drop_stream(ctx, stream);
    fz_flush_warnings(ctx);
    return diagnostic || repaired ? INVALID : 0;
}

static fz_pixmap *document(fz_context *ctx, size_t n, int number, int *count)
{
    if (n < 5 || memcmp(input, "%PDF-", 5))
        return NULL;
    fz_stream *stream = fz_open_memory(ctx, input, n);
    pdf_document *doc = pdf_open_document_with_stream(ctx, stream);
    pdf_obj *trailer = pdf_trailer(ctx, doc);
    if (pdf_was_repaired(ctx, doc) || pdf_needs_password(ctx, doc) ||
        pdf_dict_gets(ctx, trailer, "Encrypt") || pdf_dict_getp(ctx, trailer, "Root/AcroForm/XFA"))
        return NULL;
    *count = fz_count_pages(ctx, (fz_document *)doc);
    if (*count < number || *count > 100)
        return NULL;
    fz_page *page = fz_load_page(ctx, (fz_document *)doc, number - 1);
    fz_rect box = fz_bound_page(ctx, page);
    float w = box.x1 - box.x0, h = box.y1 - box.y0;
    if (!(w > 0 && h > 0 && w <= 100000 && h <= 100000))
        return NULL;
    float scale = EDGE / fmaxf(w, h);
    if (!isfinite(scale) || fminf(w, h) * scale < 1)
        return NULL;
    fz_pixmap *pix = canvas(ctx, roundf(w * scale), roundf(h * scale));
    if (!pix)
        return NULL;
    fz_device *dev = fz_new_draw_device(ctx, fz_identity, pix);
    fz_cookie cookie = {0};
    fz_matrix matrix = fz_post_scale(fz_translate(-box.x0, -box.y0), pix->w / w, pix->h / h);
    fz_run_page(ctx, page, dev, matrix, &cookie);
    fz_close_device(ctx, dev);
    fz_drop_device(ctx, dev);
    fz_drop_page(ctx, page);
    int failed = cookie.abort || cookie.errors || cookie.incomplete || pdf_was_repaired(ctx, doc);
    pdf_drop_document(ctx, doc);
    fz_drop_stream(ctx, stream);
    return failed ? NULL : pix;
}

static void send_bytes(const byte *p, size_t n)
{
    while (n) {
        ssize_t size = write(STDOUT_FILENO, p, n);
        if (size <= 0)
            _exit(UNAVAILABLE);
        p += size;
        n -= size;
    }
}

static int render(fz_context *ctx, const char *format, int number, size_t n)
{
    int count = 1;
    fz_pixmap *pix;
    if (!strcmp(format, "pdf"))
        pix = document(ctx, n, number, &count);
    else if (number == 1 && !strcmp(format, "png"))
        pix = picture(ctx, n, png_orientation(n));
    else if (number == 1 && !strcmp(format, "jpeg"))
        pix = picture(ctx, n, jpeg_orientation(n));
    else
        return INVALID;
    fz_flush_warnings(ctx);
    if (!pix || diagnostic || pix->n != 3 || pix->alpha || pix->stride != pix->w * 3)
        return INVALID;
    byte header[] = {1, number, count, 3, pix->w >> 8, pix->w, pix->h >> 8, pix->h};
    send_bytes(header, sizeof(header));
    send_bytes(pix->samples, pix->stride * pix->h);
    return 0;
}

int main(int argc, char **argv)
{
    const int check = argc == 2 && !strcmp(argv[1], "pdf-check");
    int page = 0;
    if (!check) {
        if (argc != 3 || argv[2][0] == '0')
            return INVALID;
        for (const char *s = argv[2]; *s; ++s) {
            if (*s < '0' || *s > '9' || (page = page * 10 + *s - '0') > 100)
                return INVALID;
        }
        if (!page)
            return INVALID;
    }
    alarm(check ? 5 : 8);
    if (close_inherited(2) || confine(NULL))
        return UNAVAILABLE;
    size_t n = 0;
    while (n < sizeof(input)) {
        ssize_t size = read(STDIN_FILENO, input + n, sizeof(input) - n);
        if (size < 0)
            return UNAVAILABLE;
        if (!size)
            break;
        n += size;
    }
    if (!n || n == sizeof(input))
        return INVALID;
    fz_context *ctx = fz_new_context(NULL, NULL, 32 * 1024 * 1024);
    if (!ctx)
        return UNAVAILABLE;
    fz_set_error_callback(ctx, reject, NULL);
    fz_set_warning_callback(ctx, reject, NULL);
    // No persistent state. Exit without running stdio/atexit handlers, including on exceptions.
    fz_var(page);
    fz_var(n);
    fz_try(ctx)
        _exit(check ? check_pdf(ctx, n) : render(ctx, argv[1], page, n));
    fz_catch(ctx)
        _exit(fz_caught(ctx) == FZ_ERROR_SYSTEM ? UNAVAILABLE : INVALID);
    return UNAVAILABLE;
}
