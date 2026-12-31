// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;
using SecPal.Identity;

namespace SecPal.Documents;

internal sealed partial class PersonalDocuments
{
    private ReleasedPage Raster(DocumentEntry entry, int page)
    {
        var size = entry.Pages![page - 1];
        var pixels = new byte[checked(size.Width * size.Height * 3)];
        var bytes = store.ReadPage(entry, page);
        try
        {
            using var input = new MemoryStream(bytes, writable: false);
            using var stream = new ZLibStream(input, CompressionMode.Decompress);
            stream.ReadExactly(pixels);
            if (stream.ReadByte() != -1) throw new InvalidDataException();
            return ReleasedPage.FromSubmission(page, entry.Pages.Length, size.Width, size.Height, pixels, []);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pixels);
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static Task<IResult> WriteTextAsync(HttpContext http, VisibleWord[]? words, Func<Task<bool>> current,
        CancellationToken token) => WriteAsync(http, new
        {
            Status = words is { Length: > 0 } ? "uncertain" : "missing",
            Retry = words is null,
            Words = (words ?? []).Select((word, order) => new
            {
                word.Text,
                Order = order,
                word.Box.Left,
                word.Box.Top,
                word.Box.Width,
                word.Box.Height
            })
        }, current, token);

    internal async Task<IResult> TextAsync(ManagedSession session, DocumentSelection selection, int page,
        bool recognize, HttpContext http)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
        ReleasedPage? raster = null;
        Permission? started = null;
        var claimed = false;
        try
        {
            var result = await WithUseAsync(session, [selection], http, async (documents, current, token) =>
            {
                var document = documents[0];
                if (page < 1 || page > document.Count) return Results.NotFound();
                var words = store.ReadText(document.Entry, page);
                if (!recognize || words is not null)
                    return await WriteTextAsync(http, words, current, token);
                if (!await worker.WaitAsync(0, token)) return Results.StatusCode(429);
                claimed = true;
                raster = Raster(document.Entry, page);
                started = document.Grant;
                active = new(selection.Target.Id, stop, new(TaskCreationOptions.RunContinuationsAsynchronously));
                return Results.Empty;
            });
            if (raster is null || started is null) return result;

            var recognized = await raster.RecognizeAsync(started.Allows, stop.Token);
            return await WithUseAsync(session, [selection], http, async (documents, current, token) =>
            {
                var document = documents[0];
                if (document.Grant != started || stop.IsCancellationRequested || !await current())
                    return Results.NotFound();
                VisibleWord[]? words = null;
                if (recognized.Status is Recognition.Uncertain or Recognition.NoText)
                {
                    words = recognized.CopyText(document.Grant.Allows);
                    store.SaveText(document.Entry, page, words);
                }
                return await WriteTextAsync(http, words, current, token);
            });
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested && !http.RequestAborted.IsCancellationRequested)
        {
            return Results.NotFound();
        }
        finally
        {
            raster?.ClearPixels();
            if (claimed) await FinishWorkerAsync();
        }
    }

    internal Task<IResult> PdfAsync(ManagedSession session, DocumentSelection selection, HttpContext http) =>
        WithUseAsync(session, [selection], http, async (documents, current, token) =>
        {
            var document = documents[0];
            if (!document.Grant.Export) return Results.NotFound();
            var pages = new ReleasedPage[document.Count];
            PdfExport? pdf = null;
            try
            {
                for (var index = 0; index < pages.Length; index++)
                {
                    token.ThrowIfCancellationRequested();
                    pages[index] = Raster(document.Entry, index + 1);
                    if (store.ReadText(document.Entry, index + 1) is { } words)
                        pages[index] = pages[index].WithStoredOcr(words);
                }
                try { pdf = DocumentPdf.Export(pages, document.Grant.Allows, token); }
                catch (InvalidDataException) { return Results.UnprocessableEntity(); }
                if (!await current()) return Results.NotFound();
                http.Response.ContentType = "application/pdf";
                http.Response.Headers.ContentDisposition = "attachment; filename=derived.pdf";
                http.Response.Headers["X-Document-Text"] = pdf.Text.All(s => s == Recognition.Uncertain)
                    ? "uncertain" : "incomplete";
                await http.Response.Body.WriteAsync(pdf.Bytes, token);
                return Results.Empty;
            }
            finally
            {
                if (pdf is not null) CryptographicOperations.ZeroMemory(pdf.Bytes);
                foreach (var page in pages) page?.ClearPixels();
            }
        });
}
