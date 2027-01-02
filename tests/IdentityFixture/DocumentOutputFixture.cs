// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Documents;

internal static class DocumentOutputFixture
{
    internal static async Task ExerciseAsync(string[] args)
    {
        static void Reject<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new Exception($"Expected {typeof(T).Name}");
        }

        var pixels = File.ReadAllBytes("first.rgb");
        var words = new VisibleWord[]
        {
            new("Tür", new(20, 20, 60, 32)),
            new("Größe", new(120, 20, 100, 32)),
            new("GESPERRT", new(30, 80, 175, 32)),
            new("VERDECKT", new(220, 80, 150, 32)),
            new("LEER", new(220, 130, 120, 25))
        };
        PixelBox[] masks = [new(20, 75, 190, 45), new(369, 110, 10, 10)];
        var first = ReleasedPage.FromLayout(1, 2, 400, 160, pixels, words, masks);
        var second = ReleasedPage.FromLayout(2, 2, 320, 128, File.ReadAllBytes("second.rgb"),
            [new("Öl", new(20, 20, 40, 32)), new("für", new(100, 20, 50, 32)), new("Köln", new(200, 20, 70, 32))], []);
        var scan = ReleasedPage.FromSubmission(1, 1, 400, 160, pixels, masks);
        Array.Clear(pixels);
        words[0] = words[2];
        masks[0] = default;
        ReleasedPage[] pages = [first, second];
        Reject<UnauthorizedAccessException>(() => DocumentPdf.Export(pages, use => use != DocumentUse.CopyText));
        Reject<UnauthorizedAccessException>(() => DocumentPdf.Export(pages, use => use != DocumentUse.Export));
        var checks = 0;
        Reject<UnauthorizedAccessException>(() => DocumentPdf.Export(pages, use => use != DocumentUse.Export || ++checks == 1));
        Reject<OperationCanceledException>(() => DocumentPdf.Export(pages, _ => true, new(true)));
        Reject<InvalidDataException>(() => DocumentPdf.Export([second, first], _ => true));
        Reject<InvalidDataException>(() => DocumentPdf.Export([first], _ => true));
        Reject<InvalidDataException>(() => DocumentPdf.Export([first, first], _ => true));
        Reject<InvalidDataException>(() => DocumentPdf.Export([], _ => true));
        Reject<InvalidDataException>(() => ReleasedPage.FromSubmission(1, 1, 4, 1, new byte[11], []));
        Reject<InvalidDataException>(() => ReleasedPage.FromSubmission(1, 101, 4, 1, new byte[12], []));
        Reject<InvalidDataException>(() => ReleasedPage.FromSubmission(1, 1, 1601, 1, new byte[4803], []));
        foreach (var box in new PixelBox[] { new(-1, 0, 1, 1), new(1, 1, int.MaxValue, 1), new(0, 0, 0, 5) })
        {
            Reject<InvalidDataException>(() => ReleasedPage.FromSubmission(1, 1, 400, 160, pixels, [box]));
            Reject<InvalidDataException>(() => ReleasedPage.FromLayout(1, 1, 400, 160, pixels, [new("X", box)], []));
        }
        foreach (var text in new[] { "", "a\nb", "\u202E", "\uD800", new string('A', 257) })
            Reject<InvalidDataException>(() => ReleasedPage.FromLayout(1, 1, 400, 160, pixels, [new(text, new(1, 1, 30, 20))], []));

        var result = DocumentPdf.Export(pages, _ => true);
        if (!result.Text.SequenceEqual([Recognition.Layout, Recognition.Layout])) throw new Exception();
        File.WriteAllBytes("export.pdf", result.Bytes);
        var pending = DocumentPdf.Export([scan], _ => true);
        if (pending.Text.Single() != Recognition.Pending) throw new Exception();
        File.WriteAllBytes("scan.pdf", pending.Bytes);

        Reject<UnauthorizedAccessException>(() => scan.RecognizeAsync(_ => false).GetAwaiter().GetResult());
        Reject<OperationCanceledException>(() => scan.RecognizeAsync(_ => true, new(true)).GetAwaiter().GetResult());
        if (await first.RecognizeAsync(_ => true) != first) throw new Exception("Replaced trusted layout");
        if (args is ["unavailable"])
        {
            var failed = await scan.RecognizeAsync(_ => true);
            if (failed.Status != Recognition.Failed || failed.CopyText(_ => true).Length != 0)
                throw new Exception("Unavailable worker supplied text");
            return;
        }

        using (var cancel = new CancellationTokenSource())
        {
            var active = scan.RecognizeAsync(_ => true, cancel.Token);
            var busy = await scan.RecognizeAsync(_ => true);
            if (busy.Status != Recognition.Pending) throw new Exception("Busy page was consumed");
            cancel.Cancel();
            Reject<OperationCanceledException>(() => active.GetAwaiter().GetResult());
        }
        var attempt = await scan.RecognizeAsync(_ => true);
        if (attempt.Status != Recognition.Uncertain) throw new Exception($"Scan: {attempt.Status}");
        if (scan.Status != Recognition.Pending) throw new Exception("Changed an existing revision");
        var recognized = attempt.CopyText(_ => true);
        if (recognized.Length != 2 || recognized[0].Text != "Tür" || recognized[1].Text != "Größe" ||
            recognized[0].Box.Left is < 18 or > 23 || recognized[0].Box.Top is < 20 or > 30)
            throw new Exception("Unexpected OCR text or geometry");
        Reject<UnauthorizedAccessException>(() => attempt.CopyText(_ => false));
        File.WriteAllBytes("recognized.pdf", DocumentPdf.Export([attempt], _ => true).Bytes);
        var mixed = ReleasedPage.FromSubmission(1, 2, 400, 160, File.ReadAllBytes("first.rgb"),
            [new(20, 75, 190, 45), new(369, 110, 10, 10)]);
        var combined = DocumentPdf.Export([await mixed.RecognizeAsync(_ => true), second], _ => true);
        if (!combined.Text.SequenceEqual([Recognition.Uncertain, Recognition.Layout])) throw new Exception();
        File.WriteAllBytes("mixed.pdf", combined.Bytes);
        var empty = ReleasedPage.FromSubmission(1, 1, 400, 160, pixels, []);
        if ((await empty.RecognizeAsync(_ => true)).Status != Recognition.NoText) throw new Exception("Blank page");
        var calls = 0;
        Reject<UnauthorizedAccessException>(() => scan.RecognizeAsync(_ => ++calls == 1).GetAwaiter().GetResult());

        byte[] frame = [144, 1, 160, 0, 1, 0, 20, 0, 20, 0, 30, 0, 32, 0, 65, 0, 0, 1, 0];
        var parsed = DocumentOcr.Decode(frame, 400, 160);
        if (parsed.Single().Text != "A") throw new Exception();
        for (int cut = 0; cut < frame.Length; cut++)
            Reject<InvalidDataException>(() => DocumentOcr.Decode(frame[..cut], 400, 160));
        Reject<InvalidDataException>(() => DocumentOcr.Decode([.. frame, 0], 400, 160));
        Reject<InvalidDataException>(() => DocumentOcr.Decode(frame, 399, 160));
        frame[17] = 2;
        Reject<InvalidDataException>(() => DocumentOcr.Decode(frame, 400, 160));
        frame[17] = 1;
        frame[14] = 255;
        Reject<InvalidDataException>(() => DocumentOcr.Decode(frame, 400, 160));
        frame[14] = 65;
        frame[7] = 2;
        Reject<InvalidDataException>(() => DocumentOcr.Decode(frame, 400, 160));
    }
}
