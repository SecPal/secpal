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
    if (argc != 3 || argv[2][0] == '0')
        return INVALID;
    int page = 0;
    for (const char *s = argv[2]; *s; ++s) {
        if (*s < '0' || *s > '9' || (page = page * 10 + *s - '0') > 100)
            return INVALID;
    }
    if (!page)
        return INVALID;
    alarm(8);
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
        _exit(render(ctx, argv[1], page, n));
    fz_catch(ctx)
        _exit(fz_caught(ctx) == FZ_ERROR_SYSTEM ? UNAVAILABLE : INVALID);
    return UNAVAILABLE;
}
