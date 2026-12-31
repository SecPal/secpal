// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;

namespace SecPal.Documents;

internal static class ConvertedPages
{
    internal static bool Complete(DocumentConversion conversion)
    {
        if (conversion.Status != DocumentConversionStatus.Success ||
            conversion.ContentType is not ("application/pdf" or "image/jpeg" or "image/png") ||
            conversion.Pages.Count is < 1 or > 100)
            return false;

        var remaining = 128 << 20;
        var buffer = new byte[65536];
        try
        {
            for (var index = 0; index < conversion.Pages.Count; index++)
            {
                var page = conversion.Pages[index];
                if (page.Page != index + 1 || page.PageCount != conversion.Pages.Count ||
                    page.Width is < 1 or > 1600 || page.Height is < 1 or > 1600)
                    return false;
                var size = page.Width * page.Height * 3;
                remaining -= size;
                if (remaining < 0 || page.Bytes.Length > size + (size >> 12) + (size >> 14) + (size >> 25) + 13)
                    return false;
                using var input = new CompleteStream(page.Bytes);
                using var rgb = new ZLibStream(input, CompressionMode.Decompress);
                while (size > 0)
                {
                    var count = rgb.Read(buffer, 0, Math.Min(size, buffer.Length));
                    if (count == 0)
                        return false;
                    size -= count;
                }
                if (rgb.ReadByte() != -1 || input.Position != input.Length)
                    return false;
            }
            return true;
        }
        catch (InvalidDataException) { return false; }
        finally { CryptographicOperations.ZeroMemory(buffer); }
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
