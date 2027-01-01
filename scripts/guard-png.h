// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// MuPDF is a tolerant viewer, not a PNG admission check. Validate the entire
// static stream, including data that its decoder can ignore or silently repair.
static int paeth(int a, int b, int c)
{
    int x = abs(b - c), y = abs(a - c), z = abs(a + b - 2 * c);
    return x <= y && x <= z ? a : y <= z ? b : c;
}

static int valid_indices(byte *row, const byte *prev, unsigned width, unsigned depth, unsigned colors)
{
    // Indexed scanlines always filter one byte at a time, even at sub-byte depths.
    unsigned filter = *row++;
    for (unsigned i = 0; i < (width * depth + 7) / 8; ++i) {
        int a = i ? row[i - 1] : 0, b = prev ? prev[i] : 0, c = prev && i ? prev[i - 1] : 0;
        switch (filter) {
        case 1: row[i] += a; break;
        case 2: row[i] += b; break;
        case 3: row[i] += (a + b) / 2; break;
        case 4: row[i] += paeth(a, b, c); break;
        }
    }
    for (unsigned i = 0; i < width * depth; i += depth)
        if (((row[i / 8] >> (8 - depth - i % 8)) & ((1u << depth) - 1)) >= colors)
            return 0;
    return 1;
}

static int scanlines(byte *compressed, unsigned long size, unsigned w, unsigned h,
                     unsigned bits, int adam7, unsigned colors)
{
    // Each Adam7 pass has its own row filters and byte padding.
    static const byte passes[][4] = {
        {0,0,8,8}, {4,0,8,8}, {0,4,4,8}, {2,0,4,4}, {0,2,2,4}, {1,0,2,2}, {0,1,1,2}, {0,0,1,1}
    };
    unsigned long total = 0;
    byte *raw = NULL;
    for (int check = 0; check < 2; ++check) {
        size_t offset = 0;
        for (int i = adam7 ? 0 : 7; i < (adam7 ? 7 : 8); ++i) {
            const byte *p = passes[i];
            if (w <= p[0] || h <= p[1])
                continue;
            unsigned width = (w - p[0] + p[2] - 1) / p[2];
            unsigned height = (h - p[1] + p[3] - 1) / p[3];
            size_t stride = 1 + (width * bits + 7) / 8;
            if (!check) {
                total += stride * height;
                continue;
            }
            for (unsigned y = 0; y < height; ++y, offset += stride) {
                byte *row = raw + offset;
                if (*row > 4 || (colors && !valid_indices(row, y ? row - stride + 1 : NULL, width, bits, colors)))
                    return 0;
            }
        }
        if (!check) {
            if (!size || total > MAX_RAW)
                return 0;
            raw = malloc(total);
            if (!raw)
                _exit(UNAVAILABLE);
            unsigned long in = size, out = total;
            if (uncompress2(raw, &out, compressed, &in) != Z_OK || out != total || in != size)
                return 0;
        }
    }
    free(raw);
    return 1;
}

static int png_orientation(size_t n)
{
    if (n < 33 || memcmp(input, "\211PNG\r\n\032\n", 8) || u32(input + 8, 0) != 13 ||
        memcmp(input + 12, "IHDR", 4) || crc32(0, input + 12, 17) != u32(input + 29, 0))
        return 0;
    uint32_t w = u32(input + 16, 0), h = u32(input + 20, 0);
    unsigned depth = input[24], type = input[25];
    static const unsigned channels[] = {1,0,3,1,2,0,4};
    if (!w || !h || w > PIXELS / h || type > 6 || !channels[type] ||
        !(depth == 8 || (depth == 16 && type != 3) ||
          ((depth == 1 || depth == 2 || depth == 4) && (type == 0 || type == 3))) ||
        input[26] || input[27] || input[28] > 1)
        return 0;
    byte *compressed = malloc(n);
    if (!compressed)
        _exit(UNAVAILABLE);
    unsigned long size = 0;
    unsigned colors = 0;
    int data = 0, transparent = 0, exif = 0, phys = 0, gamma = 0, srgb = 0, chroma = 0;
    int background = 0, significant = 0, timestamp = 0;
    for (size_t pos = 33; n - pos >= 12;) {
        size_t length = u32(input + pos, 0);
        const byte *tag = input + pos + 4, *p = tag + 4;
        if (length > n - pos - 12 || crc32(0, tag, length + 4) != u32(p + length, 0))
            return 0;
        pos += length + 12;
        if (!memcmp(tag, "IDAT", 4)) {
            if (data == 2 || (type == 3 && !colors))
                return 0;
            data = 1;
            memcpy(compressed + size, p, length);
            size += length;
            continue;
        }
        if (data)
            data = 2;
        if (!memcmp(tag, "IEND", 4)) {
            if (length || pos != n || !scanlines(compressed, size, w, h, channels[type] * depth,
                                                 input[28], type == 3 ? colors : 0))
                return 0;
            free(compressed);
            return exif ? exif : 1;
        } else if (!memcmp(tag, "PLTE", 4)) {
            if (data || colors || transparent || background || type == 0 || type == 4 || !length || length % 3 ||
                length > 768 || (type == 3 && length > 3u << depth))
                return 0;
            colors = length / 3;
        } else if (!memcmp(tag, "tRNS", 4)) {
            if (data || transparent++ || type > 3 || !length)
                return 0;
            if (type == 3) {
                if (length > colors)
                    return 0;
            } else {
                if (length != 2 * channels[type])
                    return 0;
                for (unsigned i = 0; i < length; i += 2)
                    if (u16(p + i, 0) >= 1u << depth)
                        return 0;
            }
        } else if (!memcmp(tag, "bKGD", 4)) {
            // Validate, but the display contract always composites on white.
            if (background++ || data)
                return 0;
            if (type == 3) {
                if (length != 1 || *p >= colors)
                    return 0;
            } else {
                if (length != (type == 0 || type == 4 ? 2u : 6u))
                    return 0;
                for (unsigned i = 0; i < length; i += 2)
                    if (u16(p + i, 0) >= 1u << depth)
                        return 0;
            }
        } else if (!memcmp(tag, "sBIT", 4)) {
            if (significant++ || data || colors || length != (type == 3 ? 3 : channels[type]))
                return 0;
            for (unsigned i = 0; i < length; ++i)
                if (!p[i] || p[i] > (type == 3 ? 8 : depth))
                    return 0;
        } else if (!memcmp(tag, "tIME", 4)) {
            if (timestamp++ || length != 7 || !p[2] || p[2] > 12 || !p[3] || p[3] > 31 ||
                p[4] > 23 || p[5] > 59 || p[6] > 60)
                return 0;
        } else if (!memcmp(tag, "eXIf", 4)) {
            if (exif || !(exif = orientation(p, length)))
                return 0;
        } else if (!memcmp(tag, "pHYs", 4)) {
            if (phys++ || data || length != 9 || p[8] > 1 || u32(p, 0) > INT_MAX || u32(p + 4, 0) > INT_MAX)
                return 0;
        } else if (!memcmp(tag, "gAMA", 4)) {
            if (gamma++ || colors || data || length != 4 || !u32(p, 0) || u32(p, 0) > INT_MAX)
                return 0;
        } else if (!memcmp(tag, "sRGB", 4)) {
            if (srgb++ || colors || data || length != 1 || *p > 3)
                return 0;
        } else if (!memcmp(tag, "cHRM", 4)) {
            if (chroma++ || colors || data || length != 32)
                return 0;
            for (unsigned i = 0; i < length; i += 4)
                if (u32(p + i, 0) > INT_MAX)
                    return 0;
        } else if (!memcmp(tag, "tEXt", 4)) {
            const byte *end = memchr(p, 0, length);
            if (!end || end == p || end - p > 79 || memchr(end + 1, 0, p + length - end - 1))
                return 0;
            for (const byte *s = p; s < end; ++s)
                if (*s < 32 || (*s > 126 && *s < 161) || (*s == 32 && (s == p || s[-1] == 32 || s + 1 == end)))
                    return 0;
        } else {
            // Includes APNG, unknown critical chunks and compressed metadata.
            return 0;
        }
    }
    return 0;
}
