// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers;
using System.IO.Compression;

namespace SecPal.Documents;

internal static class ConvertedPages
{
    // Intake only, on an exact RGB8 frame. A single row/column or a solid
    // fill cannot show a document. Compare adjacent RGB triples, not channels.
    // No trusted optional-page designation exists for this qualification:
    // even a white back cannot be distinguished from a lost required page.
    // Visible variation is not proof of focus, readable text or qualification.
    internal static bool HasVisibleDetail(int width, int height, ReadOnlySpan<byte> rgb) =>
        width > 1 && height > 1 && !rgb[..^3].SequenceEqual(rgb[3..]);

    internal static bool Complete(DocumentConversion conversion)
    {
        if (conversion.Status != DocumentConversionStatus.Success ||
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
                Decode(page, ref remaining, release: false);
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

    private static ReleasedPage? Decode(DocumentPage page, ref int remaining, bool release)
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
            if (rgb.ReadByte() != -1 || input.Position != input.Length)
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
