// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using SecPal.Identity;

namespace SecPal.Documents;

internal sealed partial class PersonalDocuments
{
    private ReleasedPage Raster(DocumentEntry entry, int page, ref int remaining)
    {
        var size = entry.Pages![page - 1];
        var bytes = store.ReadPage(entry, page);
        try
        {
            return ConvertedPages.Release(new(page, entry.Pages.Length, size.Width, size.Height, bytes), ref remaining);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    // Only the USER release barrier authorizes stored OCR. The internal
    // whole-view callback grants raster export only, even when text exists.
    private PdfExport? ExportView(DocumentEntry entry, Func<DocumentUse, bool> allowed, bool includeOcr,
        CancellationToken token)
    {
        var pages = new ReleasedPage[entry.Pages!.Length];
        try
        {
            var remaining = DocumentLimits.RgbBytes;
            for (var index = 0; index < pages.Length; index++)
            {
                token.ThrowIfCancellationRequested();
                pages[index] = Raster(entry, index + 1, ref remaining);
                if (includeOcr && store.ReadText(entry, index + 1) is { } words)
                    pages[index] = pages[index].WithStoredOcr(words);
            }
            try { return DocumentPdf.Export(pages, allowed, token); }
            catch (InvalidDataException) { return null; } // Writer limit, not a damaged stored frame.
        }
        finally
        {
            foreach (var page in pages) page?.ClearPixels();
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
                var remaining = DocumentLimits.RgbBytes;
                raster = Raster(document.Entry, page, ref remaining);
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
            var pdf = ExportView(document.Entry, document.Grant.Allows, includeOcr: true, token);
            if (pdf is null) return Results.UnprocessableEntity();
            try
            {
                if (!await current()) return Results.NotFound();
                http.Response.ContentType = "application/pdf";
                http.Response.Headers.ContentDisposition = "attachment; filename=derived.pdf";
                http.Response.Headers["X-Document-Text"] = pdf.Text.All(s => s == Recognition.Uncertain)
                    ? "uncertain" : "incomplete";
                await http.Response.Body.WriteAsync(pdf.Bytes, token);
                return Results.Empty;
            }
            finally { CryptographicOperations.ZeroMemory(pdf.Bytes); }
        });
}
