// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.Text;

namespace SecPal.Documents;

internal readonly record struct PixelBox(int Left, int Top, int Width, int Height)
{
    internal void Validate(int width, int height)
    {
        if (Left < 0 || Top < 0 || Width < 1 || Height < 1 || Left > width - Width || Top > height - Height)
            throw new InvalidDataException();
    }

    internal bool Intersects(PixelBox other) =>
        Left < other.Left + other.Width && Top < other.Top + other.Height &&
        other.Left < Left + Width && other.Top < Top + Height;
}

internal readonly record struct VisibleWord(string Text, PixelBox Box);
internal enum Recognition { Pending, Layout, Uncertain, NoText, Failed }
internal enum DocumentUse { Recognize, CopyText, Export }

// A server-side snapshot, not an input DTO. Only a trusted layout engine can supply
// the words it painted. Never accept native PDF strings or client text as layout.
internal sealed class ReleasedPage
{
    internal int Page { get; }
    internal int PageCount { get; }
    internal int Width { get; }
    internal int Height { get; }
    internal Recognition Status { get; }
    private readonly byte[] pixels;
    private readonly VisibleWord[] words;
    private readonly PixelBox[] masks;

    internal ReadOnlySpan<byte> Pixels => pixels;

    internal static ReleasedPage FromSubmission(int page, int count, int width, int height,
        ReadOnlySpan<byte> rgb, ReadOnlySpan<PixelBox> redactions) =>
        new(page, count, width, height, rgb, [], redactions);

    internal static ReleasedPage FromLayout(int page, int count, int width, int height,
        ReadOnlySpan<byte> rgb, ReadOnlySpan<VisibleWord> painted, ReadOnlySpan<PixelBox> redactions) =>
        new(page, count, width, height, rgb, painted, redactions);

    private ReleasedPage(int page, int count, int width, int height, ReadOnlySpan<byte> rgb,
        ReadOnlySpan<VisibleWord> painted, ReadOnlySpan<PixelBox> redactions)
    {
        if (count is < 1 or > DocumentLimits.Pages || page < 1 || page > count ||
            width is < 1 or > DocumentLimits.Edge || height is < 1 or > DocumentLimits.Edge || rgb.Length != width * height * 3 || redactions.Length > 256)
            throw new InvalidDataException();
        (Page, PageCount, Width, Height) = (page, count, width, height);
        masks = redactions.ToArray();
        pixels = rgb.ToArray();
        var area = 0;
        foreach (var mask in masks)
        {
            mask.Validate(width, height);
            area += mask.Width * mask.Height;
            if (area > 4 * width * height) throw new InvalidDataException();
            for (int y = mask.Top; y < mask.Top + mask.Height; y++)
                pixels.AsSpan((y * width + mask.Left) * 3, mask.Width * 3).Clear();
        }
        words = Visible(painted);
        Status = words.Length == 0 ? Recognition.Pending : Recognition.Layout;
    }

    private ReleasedPage(ReleasedPage page, VisibleWord[] candidates, Recognition whenEmpty)
    {
        (Page, PageCount, Width, Height) = (page.Page, page.PageCount, page.Width, page.Height);
        masks = page.masks;
        pixels = page.pixels;
        words = Visible(candidates);
        Status = words.Length == 0 ? whenEmpty : Recognition.Uncertain;
    }

    // Only authenticated OCR of this exact raster, never source or client text.
    internal ReleasedPage WithStoredOcr(VisibleWord[] words) => new(this, words, Recognition.NoText);

    // All OCR snapshots of a page share the same pixels. Called by their owner
    // only after the worker and any final export have drained.
    internal void ClearPixels() => Array.Clear(pixels);

    internal VisibleWord[] CopyText(Func<DocumentUse, bool> allowed)
    {
        if (!allowed(DocumentUse.CopyText)) throw new UnauthorizedAccessException();
        return words.ToArray();
    }

    internal async Task<ReleasedPage> RecognizeAsync(Func<DocumentUse, bool> allowed,
        CancellationToken token = default)
    {
        void Demand()
        {
            token.ThrowIfCancellationRequested();
            if (!allowed(DocumentUse.Recognize)) throw new UnauthorizedAccessException();
        }

        Demand();
        if (Status is Recognition.Layout or Recognition.Uncertain) return this;
        ReleasedPage result;
        try
        {
            var candidates = await DocumentOcr.TryReadAsync(Width, Height, pixels, token);
            result = candidates is null ? this : new(this, candidates, Recognition.NoText);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException
            or System.ComponentModel.Win32Exception)
        {
            result = new(this, [], Recognition.Failed);
        }
        Demand();
        return result;
    }

    private VisibleWord[] Visible(ReadOnlySpan<VisibleWord> candidates)
    {
        if (candidates.Length > 4096) throw new InvalidDataException();
        List<VisibleWord> result = [];
        int characters = 0, area = 0;
        foreach (var word in candidates)
        {
            var box = word.Box;
            box.Validate(Width, Height);
            area += box.Width * box.Height;
            if (area > 4 * Width * Height || string.IsNullOrEmpty(word.Text) || word.Text.Length > 256 ||
                (characters += word.Text.Length) > 65536)
                throw new InvalidDataException();
            foreach (var rune in word.Text.EnumerateRunes())
                if (rune == Rune.ReplacementChar || Rune.IsWhiteSpace(rune) ||
                    Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format)
                    throw new InvalidDataException();

            if (!Array.Exists(masks, box.Intersects) && HasContrast(box)) result.Add(word);
        }
        return result.ToArray();
    }

    // Reject flat areas as an additional sanity check, not as proof of what was painted.
    private bool HasContrast(PixelBox box)
    {
        var sample = Pixels.Slice((box.Top * Width + box.Left) * 3, 3);
        for (int y = box.Top; y < box.Top + box.Height; y++)
        {
            var row = Pixels.Slice((y * Width + box.Left) * 3, box.Width * 3);
            for (int i = 0; i < row.Length; i += 3)
                if (!row.Slice(i, 3).SequenceEqual(sample)) return true;
        }
        return false;
    }
}
