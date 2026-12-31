// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace SecPal.Documents;

internal sealed record PdfExport(byte[] Bytes, Recognition[] Text);

// Write only a fixed PDF subset. No source streams, fonts, annotations, actions or metadata.
internal sealed class DocumentPdf
{
    private readonly MemoryStream output = new();
    private readonly List<long> offsets = [];
    private readonly Dictionary<Rune, int> alphabet = [];
    private readonly List<Recognition> statuses = [];

    // The caller binds both source permissions and current business rights to this
    // exact released revision. A view grant alone never authorizes a searchable file.
    internal static PdfExport Export(ReadOnlySpan<ReleasedPage> pages, Func<DocumentUse, bool> allowed,
        CancellationToken token = default)
    {
        void Demand()
        {
            token.ThrowIfCancellationRequested();
            if (!allowed(DocumentUse.Export) || !allowed(DocumentUse.CopyText))
                throw new UnauthorizedAccessException();
        }

        if (pages.Length is < 1 or > DocumentLimits.Pages) throw new InvalidDataException();
        var snapshot = pages.ToArray();
        Demand();
        var writer = new DocumentPdf();
        try
        {
            writer.Write(snapshot, allowed, token);
            var result = new PdfExport(writer.output.ToArray(), writer.statuses.ToArray());
            try
            {
                Demand();
                return result;
            }
            catch
            {
                Array.Clear(result.Bytes);
                throw;
            }
        }
        finally
        {
            writer.output.GetBuffer().AsSpan(0, (int)writer.output.Length).Clear();
            writer.output.Dispose();
        }
    }

    private void Write(ReleasedPage[] pages, Func<DocumentUse, bool> allowed, CancellationToken token)
    {
        var text = new VisibleWord[pages.Length][];
        int bytes = 0, characters = 0, words = 0;
        foreach (var page in pages)
        {
            token.ThrowIfCancellationRequested();
            if (page is null || page.Page != statuses.Count + 1 || page.PageCount != pages.Length ||
                (bytes += page.Pixels.Length) > DocumentLimits.RgbBytes)
                throw new InvalidDataException();
            var visible = text[page.Page - 1] = page.CopyText(allowed);
            if ((words += visible.Length) > 100_000) throw new InvalidDataException();
            statuses.Add(page.Status);
            foreach (var word in visible)
            {
                if ((characters += word.Text.Length) > 1_000_000) throw new InvalidDataException();
                foreach (var rune in word.Text.EnumerateRunes())
                    if (alphabet.TryAdd(rune, alphabet.Count) && alphabet.Count > 8192)
                        throw new InvalidDataException();
            }
        }

        Ascii("%PDF-1.7\n");
        output.Write([37, 226, 227, 207, 211, 10]);
        Object("<< /Type /Catalog /Pages 2 0 R >>");
        var kids = string.Join(' ', pages.Select(p => $"{5 + (p.Page - 1) * 3} 0 R"));
        Object($"<< /Type /Pages /Count {pages.Length} /Kids [{kids}] >>");

        // Type 3 with a single non-painting, unit-advance glyph. The ToUnicode
        // maps contain only surviving scalars. No dependency on installed fonts.
        Stream("", "1000 0 0 0 1000 1000 d1\n"u8);
        var fonts = alphabet.OrderBy(pair => pair.Value).Select(pair => pair.Key).Chunk(255).ToArray();
        int firstFont = 5 + pages.Length * 3;
        Object("<< " + string.Join(' ', fonts.Select((_, i) => $"/F{i} {firstFont + 2 * i} 0 R")) + " >>");
        foreach (var page in pages)
        {
            token.ThrowIfCancellationRequested();
            int image = offsets.Count + 2;
            Object($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page.Width} {page.Height}] " +
                $"/Resources << /XObject << /Im {image} 0 R >> /Font 4 0 R >> /Contents {image + 1} 0 R >>");
            using var compressed = new MemoryStream(DocumentLimits.PackedBound(page.Pixels.Length));
            try
            {
                using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
                    zlib.Write(page.Pixels);
                Stream($"/Type /XObject /Subtype /Image /ColorSpace /DeviceRGB /BitsPerComponent 8 " +
                    $"/Width {page.Width} /Height {page.Height} /Filter /FlateDecode",
                    compressed.GetBuffer().AsSpan(0, (int)compressed.Length));
            }
            finally { Array.Clear(compressed.GetBuffer()); }
            Stream("", Encoding.ASCII.GetBytes(Content(page, text[page.Page - 1])));
        }
        for (int i = 0; i < fonts.Length; i++) Font(i, fonts[i]);

        long xref = output.Position;
        Ascii($"xref\n0 {offsets.Count + 1}\n0000000000 65535 f \n");
        foreach (long offset in offsets) Ascii($"{offset:D10} 00000 n \n");
        Ascii($"trailer\n<< /Size {offsets.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
    }

    private string Content(ReleasedPage page, VisibleWord[] words)
    {
        var content = new StringBuilder($"q {page.Width} 0 0 {page.Height} 0 0 cm /Im Do Q\nBT 3 Tr\n");
        foreach (var word in words)
        {
            var b = word.Box;
            double advance = (double)b.Width / word.Text.EnumerateRunes().Count();
            content.Append(CultureInfo.InvariantCulture,
                $"{advance:0.########} 0 0 {b.Height} {b.Left} {page.Height - b.Top - b.Height} Tm ");
            int font = -1;
            foreach (var rune in word.Text.EnumerateRunes())
            {
                int index = alphabet[rune];
                if (font != index / 255)
                {
                    if (font >= 0) content.Append("> Tj ");
                    font = index / 255;
                    content.Append($"/F{font} 1 Tf <");
                }
                content.Append($"{index % 255 + 1:X2}");
            }
            content.Append("> Tj\n");
        }
        return content.Append("ET\n").ToString();
    }

    private void Font(int index, Rune[] runes)
    {
        int map = offsets.Count + 2;
        Object("<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] /FontMatrix [.001 0 0 .001 0 0] " +
            $"/FirstChar 1 /LastChar {runes.Length} /Widths [{string.Concat(Enumerable.Repeat("1000 ", runes.Length))}] " +
            "/CharProcs << /blank 3 0 R >> /Encoding << /Type /Encoding /Differences [1 " +
            string.Concat(Enumerable.Repeat("/blank ", runes.Length)) + $"] >> /ToUnicode {map} 0 R >>");
        var cmap = new StringBuilder("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
            $"/CMapName /SecPal{index} def\n/CMapType 2 def\n1 begincodespacerange\n<01> <FF>\nendcodespacerange\n");
        int code = 1;
        foreach (var chunk in runes.Chunk(100))
        {
            cmap.Append($"{chunk.Length} beginbfchar\n");
            foreach (var rune in chunk)
            {
                var unicode = Convert.ToHexString(Encoding.BigEndianUnicode.GetBytes(rune.ToString()));
                cmap.Append($"<{code++:X2}> <{unicode}>\n");
            }
            cmap.Append("endbfchar\n");
        }
        cmap.Append("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        Stream("", Encoding.ASCII.GetBytes(cmap.ToString()));
    }

    private void Ascii(string text) => output.Write(Encoding.ASCII.GetBytes(text));

    private void Object(string value)
    {
        offsets.Add(output.Position);
        Ascii($"{offsets.Count} 0 obj\n{value}\nendobj\n");
    }

    private void Stream(string dictionary, ReadOnlySpan<byte> data)
    {
        offsets.Add(output.Position);
        Ascii($"{offsets.Count} 0 obj\n<< {dictionary} /Length {data.Length} >>\nstream\n");
        output.Write(data);
        Ascii("\nendstream\nendobj\n");
    }
}
