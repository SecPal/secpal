// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// One raw RGB8 page per process. Load only packaged models before locking down;
// no user input, image codecs, file paths or text are passed to initialization.
#define GUARD_CONFINEMENT_IMPLEMENTATION
#include "guard-confinement.h"
#include <stdint.h>
#include <stdlib.h>

// libtesseract.so.5 public C ABI (capi.h); no C++ ABI or Leptonica headers.
typedef struct TessBaseAPI TessBaseAPI;
typedef struct TessResultIterator TessResultIterator;
typedef struct TessPageIterator TessPageIterator;
enum { WORD = 3 }; // TessPageIteratorLevel.RIL_WORD
extern TessBaseAPI *TessBaseAPICreate(void);
extern int TessBaseAPIInit3(TessBaseAPI *, const char *, const char *);
extern char **TessBaseAPIGetLoadedLanguagesAsVector(const TessBaseAPI *);
extern void TessBaseAPISetImage(TessBaseAPI *, const unsigned char *, int, int, int, int);
extern int TessBaseAPIRecognize(TessBaseAPI *, void *);
extern TessResultIterator *TessBaseAPIGetIterator(TessBaseAPI *);
extern const TessPageIterator *TessResultIteratorGetPageIteratorConst(const TessResultIterator *);
extern char *TessResultIteratorGetUTF8Text(const TessResultIterator *, int);
extern int TessResultIteratorNext(TessResultIterator *, int);
extern int TessPageIteratorBoundingBox(const TessPageIterator *, int, int *, int *, int *, int *);
extern void TessDeleteText(const char *);

// The parent fixes cwd to the application directory, never an upload path.
#define TESSDATA "./document-ocr-data"

static void receive(unsigned char *dst, size_t size)
{
    while (size) {
        ssize_t n = read(STDIN_FILENO, dst, size);
        if (n <= 0) _exit(UNAVAILABLE);
        dst += n;
        size -= (size_t)n;
    }
}

static void send_bytes(const void *src, size_t size)
{
    if (write(STDOUT_FILENO, src, size) != (ssize_t)size) _exit(UNAVAILABLE);
}

static void number(unsigned value)
{
    const unsigned char bytes[] = { (unsigned char)value, (unsigned char)(value >> 8) };
    send_bytes(bytes, sizeof(bytes));
}

int main(void)
{
    if (close_inherited(3) || limit(RLIMIT_CORE, 0) || limit(RLIMIT_CPU, 3) ||
        limit(RLIMIT_AS, 256 * 1024 * 1024) || limit(RLIMIT_FSIZE, 0))
        _exit(UNAVAILABLE);
    TessBaseAPI *api = TessBaseAPICreate();
    if (!api || TessBaseAPIInit3(api, TESSDATA, "deu+eng")) _exit(UNAVAILABLE);
    char **langs = TessBaseAPIGetLoadedLanguagesAsVector(api);
    int german = 0, english = 0;
    for (int i = 0; langs && langs[i]; i++) {
        german |= !strcmp(langs[i], "deu");
        english |= !strcmp(langs[i], "eng");
    }
    if (!german || !english || close_inherited(2) || confine(NULL)) _exit(UNAVAILABLE);

    unsigned char header[4], extra;
    receive(header, sizeof(header));
    int width = header[0] + 256 * header[1], height = header[2] + 256 * header[3];
    if (!width || !height || width > 1600 || height > 1600) _exit(UNAVAILABLE);
    size_t size = (size_t)width * height * 3;
    unsigned char *rgb = malloc(size);
    if (!rgb) _exit(UNAVAILABLE);
    receive(rgb, size);
    if (read(STDIN_FILENO, &extra, 1) != 0) _exit(UNAVAILABLE);

    TessBaseAPISetImage(api, rgb, width, height, 3, 3 * width);
    if (TessBaseAPIRecognize(api, NULL)) _exit(UNAVAILABLE);
    TessResultIterator *it = TessBaseAPIGetIterator(api);
    if (!it) _exit(UNAVAILABLE);
    const TessPageIterator *boxes = TessResultIteratorGetPageIteratorConst(it);
    if (!boxes) _exit(UNAVAILABLE);
    send_bytes(header, sizeof(header));
    unsigned count = 0;
    do {
        int x, y, right, bottom;
        char *word = TessResultIteratorGetUTF8Text(it, WORD);
        if (!word) {
            if (count || TessPageIteratorBoundingBox(boxes, WORD, &x, &y, &right, &bottom))
                _exit(UNAVAILABLE);
            break; // Empty page.
        }
        size_t length = strnlen(word, 1025);
        if (!length || length > 1024 || ++count > 4096 ||
            !TessPageIteratorBoundingBox(boxes, WORD, &x, &y, &right, &bottom) ||
            x < 0 || y < 0 || right <= x || bottom <= y || right > width || bottom > height)
            _exit(UNAVAILABLE);
        number(length);
        number(x);
        number(y);
        number(right - x);
        number(bottom - y);
        send_bytes(word, length);
        TessDeleteText(word);
    } while (TessResultIteratorNext(it, WORD));
    number(0);
    number(count);
    _exit(0);
}
