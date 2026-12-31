// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers;
using System.IO.Compression;

namespace SecPal.Documents;

internal static class ConvertedPages
{
    // Intake only, on an exact RGB8 frame. A line or a 2x2 tile cannot
    // resolve even a stroke between two sides of its background.
    internal static bool HasVisibleDetail(int width, int height, ReadOnlySpan<byte> rgb)
    {
        if (width < 2 || height < 2 || (width == 2 && height == 2)) return false;

        // If at most one pixel differs, two of the first three must be
        // background. Count whole pixels, including a speck at either end.
        var background = rgb[..3].SequenceEqual(rgb[3..6]) ? rgb[..3] : rgb[6..9];
        var different = 0;
        for (var i = 0; i < rgb.Length; i += 3)
            if (!rgb.Slice(i, 3).SequenceEqual(background) && ++different == 2)
                return true;
        return false;
    }

    // A soft check, never grounds for erasure. Look for repeated strokes
    // on two parallel lines. Compare steps to the page's own contrast,
    // not to a fixed brightness, ink area or paper size.
    internal static bool HasResolvedStrokes(int width, int height, ReadOnlySpan<byte> rgb)
    {
        var range = 0;
        for (var channel = 0; channel < 3 && range < 255; channel++)
        {
            int low = 255, high = 0;
            for (var i = channel; i < rgb.Length; i += 3)
            {
                low = Math.Min(low, rgb[i]);
                high = Math.Max(high, rgb[i]);
            }
            range = Math.Max(range, high - low);
        }

        // Even a full-contrast ramp spread evenly over more than 16
        // pixels is insufficient by itself. A faint sharp mark can pass.
        const int rampPixels = 16;
        var step = (range + rampPixels - 1) / rampPixels;
        return TwoLines(rgb, height, width * 3, width, 3, step) ||
            TwoLines(rgb, width, 3, height, width * 3, step);
    }

    private static bool TwoLines(ReadOnlySpan<byte> rgb, int lines, int stride, int length, int advance, int step)
    {
        var matched = 0;
        for (var line = 0; line < lines; line++)
        {
            for (var channel = 0; channel < 3; channel++)
            {
                if (!TwoStrokes(rgb[(line * stride + channel)..], length, advance, step)) continue;
                if (++matched == 2) return true;
                break; // Count a line once, not once per colour.
            }
        }
        return false;
    }

    // Four alternating edges in one channel. A lone rule or a single
    // contrast ramp, even with many intermediate colours, is insufficient.
    private static bool TwoStrokes(ReadOnlySpan<byte> samples, int length, int advance, int step)
    {
        int direction = 0, edges = 0;
        for (var i = advance; i < length * advance; i += advance)
        {
            var delta = samples[i] - samples[i - advance];
            if (Math.Abs(delta) < step) continue;
            var sign = Math.Sign(delta);
            if (sign == direction) continue;
            direction = sign;
            if (++edges == 4) return true;
        }
        return false;
    }

    internal static bool Complete(DocumentConversion conversion)
    {
        if (conversion.Status is not (DocumentConversionStatus.Success or DocumentConversionStatus.LegibilityUnclear) ||
            conversion.ContentType is not ("application/pdf" or "image/jpeg" or "image/png" or DocumentConverter.CaptureType) ||
            conversion.Pages.Count is < 1 or > DocumentLimits.Pages ||
            conversion.ContentType is ("image/jpeg" or "image/png") && conversion.Pages.Count != 1)
            return false;

        var remaining = DocumentLimits.RgbBytes;
        try
        {
            for (var index = 0; index < conversion.Pages.Count; index++)
            {
                var page = conversion.Pages[index];
                if (page.Page != index + 1 || page.PageCount != conversion.Pages.Count)
                    return false;
                Decode(page, ref remaining, release: false, requireDetail:
                    conversion.RecognitionUncertain || conversion.Status == DocumentConversionStatus.LegibilityUnclear);
            }
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException) { return false; }
    }

    internal static void Validate(DocumentPage page)
    {
        var remaining = DocumentLimits.RgbBytes;
        Decode(page, ref remaining, release: false);
    }

    // Only for the explicitly authorized, complete unredacted view. No source
    // parsing, embedded strings or substitute pages on the output path.
    internal static ReleasedPage Release(DocumentPage page, ref int remaining) =>
        Decode(page, ref remaining, release: true)!;

    private static ReleasedPage? Decode(DocumentPage page, ref int remaining, bool release, bool requireDetail = false)
    {
        if (page.Width is < 1 or > DocumentLimits.Edge || page.Height is < 1 or > DocumentLimits.Edge)
            throw new InvalidDataException();
        var size = page.Width * page.Height * 3;
        if ((remaining -= size) < 0 || page.Bytes.Length > DocumentLimits.PackedBound(size))
            throw new InvalidDataException();
        var buffer = ArrayPool<byte>.Shared.Rent(size);
        try
        {
            using var input = new CompleteStream(page.Bytes);
            using var rgb = new ZLibStream(input, CompressionMode.Decompress);
            rgb.ReadExactly(buffer, 0, size);
            if (rgb.ReadByte() != -1 || input.Position != input.Length ||
                requireDetail && !HasVisibleDetail(page.Width, page.Height, buffer.AsSpan(0, size)))
                throw new InvalidDataException();
            return release ? ReleasedPage.FromSubmission(page.Page, page.PageCount, page.Width, page.Height,
                buffer.AsSpan(0, size), []) : null;
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    // Require an explicit zlib end marker and checksum, not just EOF after
    // enough samples. A truncated frame must not look like a complete page.
    private sealed class CompleteStream(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public override int Read(byte[] buffer, int offset, int count) =>
            Position == Length ? throw new InvalidDataException() : base.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) =>
            Position == Length ? throw new InvalidDataException() : base.Read(buffer);
    }
}
