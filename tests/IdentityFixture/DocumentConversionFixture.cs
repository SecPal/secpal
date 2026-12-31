// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;
using SecPal.Documents;

internal static class DocumentConversionFixture
{
    private static readonly IDocumentConverter Converter = new DocumentConverter();

    private static void Check(bool success, string sample)
    {
        if (!success) throw new InvalidOperationException($"Document conversion failed: {sample}");
    }

    internal static async Task ExerciseAsync(string samples)
    {
        if (samples == "protocol")
        {
            await ProtocolAsync();
            return;
        }

        await CapturesAsync(samples);
        foreach (var path in Directory.GetFiles(samples, "reject-*").Order(StringComparer.Ordinal))
        {
            var rejected = await Converter.ConvertAsync(File.ReadAllBytes(path), default);
            Check(rejected is { Status: DocumentConversionStatus.Rejected, ContentType: null, Pages.Count: 0 }, Path.GetFileName(path));
        }
        foreach (var (sample, type, count) in new[]
        {
            ("still", "image/png", 1), ("photo", "image/jpeg", 1), ("scan", "application/pdf", 3),
            ("two", "application/pdf", 2), ("allowed", "application/pdf", 2),
            ("linear", "application/pdf", 2), ("text", "application/pdf", 2), ("large", "application/pdf", 2),
            ("separator", "application/pdf", 2), ("image-pdf", "application/pdf", 1)
        })
        {
            var original = File.ReadAllBytes(Path.Combine(samples, sample));
            var hash = SHA256.HashData(original);
            var result = await Converter.ConvertAsync(original, default);
            Check(hash.SequenceEqual(SHA256.HashData(original)), sample);
            Check(result.Status == DocumentConversionStatus.Success && result.ContentType == type && result.Pages.Count == count, sample);
            for (var i = 0; i < count; ++i)
            {
                var page = result.Pages[i];
                Check(page.Page == i + 1 && page.PageCount == count, sample);
                var size = page.Width * page.Height * 3;
                Check(page.Bytes.Length <= size + (size >> 12) + (size >> 14) + 13, sample);
                using var stream = new ZLibStream(new MemoryStream(page.Bytes), CompressionMode.Decompress);
                var rgb = new byte[size];
                stream.ReadExactly(rgb);
                Check(stream.ReadByte() == -1, sample);
                if (sample == "scan")
                {
                    Check(page is { Width: 1131, Height: 1600 }, sample);
                    Check(i switch
                    {
                        0 => rgb is [> 240, < 16, < 16, ..],
                        1 => rgb is [< 16, < 16, > 240, ..],
                        _ => rgb is [> 240, > 240, > 240, ..]
                    }, sample);
                    Check(rgb.Min() < 64, sample); // rules below the heading on all three sheets
                }
                else if (sample is "still" or "photo" or "image-pdf")
                {
                    Check(page is { Width: 1600, Height: 800 } && rgb is [> 240, < 16, < 16, ..] &&
                        rgb.AsSpan(1599 * 3, 3) is [< 16, < 16, > 240], sample);
                    // Crossbar and counter of the A, then stem of the 1.
                    Check(rgb[(440 * 1600 + 600) * 3] < 16 && rgb[(360 * 1600 + 600) * 3] > 240 &&
                        rgb[(440 * 1600 + 1040) * 3] < 16, sample);
                }
                else if ((sample == "text" && i == 0) || (sample == "separator" && i == 1))
                    Check(rgb.Min() < 64 && rgb.Max() == 255, sample);
                else Check(i == 0 ? rgb is [> 240, < 16, < 16, ..] : rgb is [< 16, < 16, > 240, ..], sample);
            }
        }
    }

    private static async Task CapturesAsync(string samples)
    {
        Task<DocumentConversion> Convert(string name) =>
            Converter.ConvertAsync(File.ReadAllBytes(Path.Combine(samples, name)), default);

        static byte[] Pixels(DocumentPage page)
        {
            using var stream = new ZLibStream(new MemoryStream(page.Bytes), CompressionMode.Decompress);
            var rgb = new byte[page.Width * page.Height * 3];
            stream.ReadExactly(rgb);
            Check(stream.ReadByte() == -1, "exact photo raster");
            return rgb;
        }

        var pair = await Convert("captures");
        Check(pair is
        {
            Status: DocumentConversionStatus.Success,
            ContentType: "application/vnd.secpal.capture",
            Pages: [{ Page: 1, PageCount: 2, Width: 800, Height: 1600 }, { Page: 2, PageCount: 2, Width: 1600, Height: 800 }]
        }, "two ordered captures");
        var single = await Convert("turned");
        Check(single.Pages is [{ Page: 1, PageCount: 1, Width: 1600, Height: 800 }], "single half turn");
        var top = Pixels((await Convert("photo")).Pages.Single());
        var next = Pixels((await Convert("second-photo")).Pages.Single());
        var right = Pixels(pair.Pages[0]);
        var left = Pixels(pair.Pages[1]);
        var bottom = Pixels(single.Pages.Single());
        for (var y = 0; y < 800; y++)
            for (var x = 0; x < 1600; x++)
            {
                var i = (1600 * y + x) * 3;
                var j = (800 * x + 799 - y) * 3;
                Check(top.AsSpan(i, 3).SequenceEqual(right.AsSpan(j, 3)) &&
                    top.AsSpan(i, 3).SequenceEqual(bottom.AsSpan(top.Length - i - 3, 3)) &&
                    next.AsSpan(j, 3).SequenceEqual(left.AsSpan(i, 3)), "clockwise turns after EXIF");
            }
        foreach (var name in new[] { "sharp-pair", "soft-pair" })
        {
            var control = await Convert(name);
            Check(control.Pages is [_, { Width: 800, Height: 1600 }] && control.Status == DocumentConversionStatus.Success, name);
            // After the clockwise turn: stroke and open counter of A, then stem of 1.
            var rgb = Pixels(control.Pages[1]);
            int At(int x, int y) => rgb[(x * 800 + 799 - y) * 3];
            Check(At(780, 400) < 64 && At(780, 392) > 192 && At(828, 400) < 64, name);
        }
        var faint = await Convert("faint");
        Check(faint.Pages is [{ Width: 16, Height: 8 }] &&
            Pixels(faint.Pages[0]).Where((_, i) => i % 3 == 1).Count(value => value == 240) == 28, "faint strokes");
        foreach (var name in new[] { "split", "blurred-pair", "blurred-rule", "review" })
            Check(await Convert(name) is { Status: DocumentConversionStatus.LegibilityUnclear } uncertain &&
                uncertain.Pages.Count == (name == "split" ? 1 : 2) && ConvertedPages.Complete(uncertain), name);
        var many = await Convert("hundred");
        Check(many.Pages.Count == 100 && many.Pages.Select((p, i) => p.Page == i + 1 &&
            p.PageCount == 100 && p.Width == 16 && p.Height == 8).All(ok => ok), "100 captures");
    }

    private static async Task ProtocolAsync()
    {
        byte[] photo = [0, 0, 0, 0, 5, 255, 216, 255, 255, 217];
        Check(await Converter.ConvertAsync([.. "SPCAP001"u8, 2, .. photo, .. photo], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "capture count independent of worker");
        Check(await Converter.ConvertAsync([.. "SPCAP001"u8, 1, 1, .. photo[1..]], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "old worker cannot reject captures");
        byte[] row = [0, 0, 0, 255, 255, 255, 0, 0, 0, 255, 255, 255, 0, 0, 0];
        byte[] first = [1, 1, 2, 3, 0, 5, 0, 2, .. row, .. row];
        byte[] last = [1, 2, .. first[2..]];
        byte[] flat = [.. last[..8], .. Enumerable.Repeat((byte)42, 30)];
        byte[] blankFirst = [.. first[..8], .. new byte[30]];
        byte[] speck = [.. blankFirst[..8], 1, .. new byte[29]];
        byte[] divided = [.. first[..8], .. new byte[15], .. Enumerable.Repeat((byte)255, 15)];
        byte[] spots = [.. first[..8], .. new byte[3], 1, .. new byte[20], 1, .. new byte[5]];
        Task<DocumentConversion> Echo(byte[] bytes) => Converter.ConvertAsync([.. "%PDF-echo\n"u8, .. bytes], default);
        foreach (var data in new byte[][]
        {
            [], first, last, blankFirst, [.. blankFirst, .. last[..^1]],
            [.. divided, .. last[..^1]], [.. divided, .. last, 0],
            [.. speck, .. last[..^1]], [.. speck, .. last, 0],
            [.. first, .. flat, 0], [.. first, .. first], [.. first, .. last[..^1]], [.. first, .. last, 0],
            [.. first, 1, 2, 3, .. last[3..]], [.. first, 1, 2, 2, 4, .. last[4..]],
            [1, 1, 1, 3, 0, 0, 0, 1], [1, 1, 1, 3, 6, 65, 0, 1, .. new byte[4803]],
            [2, .. first[1..], .. last], [1, 1, 101, .. first[3..]]
        })
            Check(await Echo(data) is { Status: DocumentConversionStatus.Pending, Pages.Count: 0, ContentType: null }, "bad frames");
        Check(await Echo([.. spots, .. last]) is { Status: DocumentConversionStatus.LegibilityUnclear, Pages.Count: 2 }, "two specks");
        Check(await Echo([.. divided, .. last]) is { Status: DocumentConversionStatus.LegibilityUnclear, Pages.Count: 2 }, "one split");
        Check(await Converter.ConvertAsync([.. "%PDF-fail\n"u8, .. divided, .. last], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "failed worker cannot establish unclear detail");
        Check(await Echo([.. divided, .. flat]) is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "definite blank after split");
        Check(await Echo([.. speck, .. last]) is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "first pixel");
        Check(await Echo([.. first, .. flat[..^1], 41]) is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "last pixel");
        Check(await Converter.ConvertAsync([.. "%PDF-fail\n"u8, .. speck, .. last], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "no erasure after failed exit");
        Check(await Echo([.. blankFirst, .. last]) is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "flat first page");
        Check(await Echo([.. first, .. flat]) is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "flat last page");
        Check(await Converter.ConvertAsync([.. "%PDF-fail\n"u8, .. first, .. flat], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "no verdict on failed worker");
        Check(await Converter.ConvertAsync([.. "%PDF-fail\n"u8, .. first, .. last], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "failed exit");
        Check(await Converter.ConvertAsync([.. "%PDF-reject\n"u8, .. first, .. last[..^1]], default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "malformed rejection");
        Check(await Converter.ConvertAsync("%PDF-old\n"u8.ToArray(), default)
            is { Status: DocumentConversionStatus.Pending, Pages.Count: 0 }, "old worker");
        var oversized = new byte[32 * 1024 * 1024 + 1];
        "%PDF-echo\n"u8.CopyTo(oversized);
        Check(await Converter.ConvertAsync(oversized, default)
            is { Status: DocumentConversionStatus.Rejected, Pages.Count: 0 }, "oversized input");
        using var stop = new CancellationTokenSource();
        var blocked = Converter.ConvertAsync([.. "%PDF-block\n"u8, .. new byte[5 * 1024 * 1024]], stop.Token);
        Check(await Echo([.. first, .. last]) is { Status: DocumentConversionStatus.Pending }, "busy");
        stop.Cancel();
        try
        {
            await blocked;
            throw new InvalidOperationException("Blocked worker ignored cancellation");
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        Check(await Echo([.. first, .. last]) is { Status: DocumentConversionStatus.Success, Pages.Count: 2 }, "slot recovery");
    }
}
