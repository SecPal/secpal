// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Tesseract retains debug calls even with graphics and debug fonts disabled.
// Do not pull their file readers, image encoders or PDF writer into a raw RGB
// worker. If an upgrade actually tries to use any of them, fail the whole job.
#include "guard-confinement.h"
#include <leptonica/allheaders.h>
#include <unistd.h>

// Check signatures against the very same headers used by Tesseract.
#define DENY_FORMAT(name, result, args) \
    extern __typeof__(name) __wrap_##name; \
    result __wrap_##name args { _exit(UNAVAILABLE); }

DENY_FORMAT(pixRead, PIX *, (const char *))
DENY_FORMAT(pixReadMem, PIX *, (const l_uint8 *, size_t))
DENY_FORMAT(pixWrite, l_ok, (const char *, PIX *, l_int32))
DENY_FORMAT(pixWriteMem, l_ok, (l_uint8 **, size_t *, PIX *, l_int32))
DENY_FORMAT(pixDisplay, l_ok, (PIX *, l_int32, l_int32))
DENY_FORMAT(pixDisplayWithTitle, l_ok, (PIX *, l_int32, l_int32, const char *, l_int32))
DENY_FORMAT(pixaConvertToPdf, l_ok, (PIXA *, l_int32, l_float32, l_int32, l_int32, const char *, const char *))
