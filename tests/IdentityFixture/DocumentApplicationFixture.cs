// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;

internal static partial class PersonalDocumentFixture
{
    private static async Task<JsonElement> ReviewAsync(HttpClient client, Send post, string path,
        JsonElement pending, bool readable, string? alternate = null, string? foreign = null,
        NpgsqlCommand? change = null)
    {
        Check(Status(pending) == "legibilityUnclear" && pending.GetProperty("pageCount").GetInt32() == 2,
            "complete personal review before acceptance");
        var proof = pending.GetProperty("confirmation").GetString()!;
        var view = pending.GetProperty("reviewId").GetGuid();
        var url = $"{path}/review/{view}";
        async Task<HttpResponseMessage> PageAsync(int number, string? cookie = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{url}/pages/{number}");
            request.Headers.Add("X-Document-Confirmation", proof);
            if (cookie is not null) request.Headers.Add("Cookie", cookie);
            return await client.SendAsync(request);
        }
        Task<HttpResponseMessage> Decide(params string[] pages) => post(url + "/readable",
            JsonSerializer.SerializeToUtf8Bytes(pages), proof, media: "application/json");
        if (alternate is not null)
        {
            Check((await PageAsync(1, alternate)).StatusCode == HttpStatusCode.Conflict &&
                (await post(url + "/discard", proof: proof, cookie: alternate)).StatusCode == HttpStatusCode.Conflict,
                "same account cannot transfer review across sessions");
            Check((await PageAsync(1, foreign)).StatusCode == HttpStatusCode.NotFound &&
                (await post(url + "/discard", proof: proof, cookie: foreign)).StatusCode == HttpStatusCode.NotFound,
                "another member sees and decides nothing");
            Check((await post($"{path}/review/{Guid.NewGuid()}/discard", proof: proof)).StatusCode == HttpStatusCode.Conflict,
                "another version cannot be discarded");
        }
        Check((await client.GetAsync(path + "/pages/1")).StatusCode == HttpStatusCode.NotFound,
            "no accepted page yet");
        var receipts = new string[2];
        for (int page = 1; page <= 2; page++)
        {
            using var response = await PageAsync(page);
            var data = await Read(response);
            Check(response.Headers.CacheControl?.NoStore == true &&
                Guid.Parse(response.Headers.GetValues("X-Document-View").Single()) == view &&
                data.GetProperty("page").GetInt32() == page && data.GetProperty("pageCount").GetInt32() == 2 &&
                !data.TryGetProperty("words", out _), "only passive pixels for this review");
            receipts[page - 1] = response.Headers.GetValues("X-Document-Review").Single();
        }
        using var partial = await Decide(receipts[0]);
        Check(partial.StatusCode == HttpStatusCode.Conflict, $"partial review: {partial.StatusCode}");
        using var duplicate = await Decide(receipts[0], receipts[0]);
        Check(duplicate.StatusCode == HttpStatusCode.Conflict, $"duplicate review page: {duplicate.StatusCode}");
        // A complete revoke/regrant between two requests must not revive either proof.
        if (change is not null)
        {
            Check(await change.ExecuteNonQueryAsync() == 1, "revoke review access");
            change.Parameters[0].Value = true;
            Check(await change.ExecuteNonQueryAsync() == 1, "restore review access");
            Check((await PageAsync(1)).StatusCode == HttpStatusCode.NotFound &&
                (await Decide(receipts)).StatusCode == HttpStatusCode.Conflict &&
                (await post(url + "/discard", proof: proof)).StatusCode == HttpStatusCode.Conflict,
                "regrant must not revive page access or either old decision");
            var fresh = await Read(await client.GetAsync(path));
            Check(fresh.GetProperty("reviewId").GetGuid() == view &&
                fresh.GetProperty("deleteAt").GetDateTimeOffset() == pending.GetProperty("deleteAt").GetDateTimeOffset(),
                "regrant keeps rendition and deadline");
            proof = fresh.GetProperty("confirmation").GetString()!;
            Check((await Decide(receipts)).StatusCode == HttpStatusCode.Conflict, "old receipts with new proof");
            return await ReviewAsync(client, post, path, fresh, readable);
        }
        var result = await Read(readable ? await Decide(receipts) : await post(url + "/discard", proof: proof));
        var expected = readable ? "accepted" : "open";
        Check(Status(result) == expected, $"review decision: expected {expected}, got {Status(result)}");
        Check(result.GetProperty("deleteAt").GetDateTimeOffset() == pending.GetProperty("retentionUntil").GetDateTimeOffset(),
            "review decision preserves the retention deadline");
        using var replay = await Decide(receipts);
        Check(replay.StatusCode == HttpStatusCode.Conflict, $"readable after {expected}: {replay.StatusCode}");
        using var discard = await post(url + "/discard", proof: proof);
        Check(discard.StatusCode == HttpStatusCode.Conflict, $"discard after {expected}: {discard.StatusCode}");
        using var pageResponse = await PageAsync(1);
        Check(pageResponse.StatusCode == HttpStatusCode.NotFound, $"review page after {expected}: {pageResponse.StatusCode}");
        var current = await Read(await client.GetAsync(path));
        Check(Status(current) == expected, $"review replay changed {expected} to {Status(current)}");
        Check(current.GetProperty("attempt").GetGuid() == result.GetProperty("attempt").GetGuid() &&
            current.GetProperty("reviewId").ValueKind == JsonValueKind.Null, "same attempt and no lingering review");
        return result;
    }

    private static async Task EarliestReceiptAsync(WebApplication app, HttpClient client, Send post, string path,
        JsonElement pending, Clock clock)
    {
        var view = pending.GetProperty("reviewId").GetGuid();
        var url = $"{path}/review/{view}";
        var protection = app.Services.GetRequiredService<IDataProtectionProvider>();
        var pages = protection.CreateProtector("SecPal.Documents.ReviewPage.v2").ToTimeLimitedDataProtector();
        var confirmations = protection.CreateProtector("SecPal.Documents.Confirm.v2").ToTimeLimitedDataProtector();
        async Task<string> ReceiptAsync(int page)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{url}/pages/{page}");
            request.Headers.Add("X-Document-Confirmation", pending.GetProperty("confirmation").GetString());
            using var response = await client.SendAsync(request);
            response.EnsureSuccessStatusCode();
            return response.Headers.GetValues("X-Document-Review").Single();
        }

        var first = await ReceiptAsync(1);
        var second = await ReceiptAsync(2);
        var fresh = await Read(await client.GetAsync(path));
        var confirmation = fresh.GetProperty("confirmation").GetString()!;
        pages.Unprotect(first, out var earliest);
        pages.Unprotect(second, out var later);
        confirmations.Unprotect(confirmation, out var until);
        var intake = pending.GetProperty("deleteAt").GetDateTimeOffset();
        Check(clock.Now < earliest && earliest < later && earliest < until && earliest < intake,
            "only the first page will expire");
        var control = Path.Combine(app.Configuration["SECPAL_DOCUMENT_DIRECTORY"]!, "control");
        clock.AdvanceWhenStaged(control, pending.GetProperty("id").GetGuid(), earliest);
        using var decision = await post(url + "/readable", JsonSerializer.SerializeToUtf8Bytes(new[] { first, second }),
            confirmation, media: "application/json");
        Check(decision.StatusCode == HttpStatusCode.Conflict && clock.Now == earliest,
            "earliest authenticated page expired after evaluation");
        var current = await Read(await client.GetAsync(path));
        Check(Status(current) == "legibilityUnclear" && current.GetProperty("reviewId").GetGuid() == view &&
            current.GetProperty("deleteAt").GetDateTimeOffset() == intake, "same review and intake after page expiry");
        await ReviewAsync(client, post, path, current, true);
    }

    // Run before installing the protocol peer, only in the private copy made by tests/guard-page.
    private static async Task ApplicationAsync(WebApplication app, NpgsqlConnection db, HttpClient client,
        ManagedSession session, DocumentCase target, string confirmation, Send post, string samples)
    {
        var service = app.Services.GetRequiredService<PersonalDocuments>();
        var vault = app.Services.GetRequiredService<DocumentStorage>();
        var path = $"{Documents}/{target.Id}";
        var folder = Path.Combine(app.Configuration["SECPAL_DOCUMENT_DIRECTORY"]!, "content", target.Id.ToString("N"));
        var source = File.ReadAllBytes(Path.Combine(samples, "qualification"));
        var receipt = await Read(await post(path + "/submit", source, confirmation));
        var sealedSource = File.ReadAllBytes(Path.Combine(folder, "source"));
        Check(Status(receipt) == "queued" && receipt.GetProperty("pageCount").GetInt32() == 0 &&
            sealedSource.Length == source.Length + 28 && sealedSource.AsSpan().IndexOf(source) < 0, "protected receipt only");
        Check(Status(await Read(await post(path + "/resume", proof: confirmation))) == "retry" &&
            (await client.GetAsync(path + "/pages/1")).StatusCode == HttpStatusCode.NotFound, "no converter: no acceptance");
        var converter = Path.Combine(AppContext.BaseDirectory, "guard-page");
        File.Move(converter + ".ready", converter);
        var accepted = await ReviewAsync(client, post, path, await Read(await post(path + "/resume", proof: confirmation)), true);
        Check(Status(accepted) == "accepted" && accepted.GetProperty("pageCount").GetInt32() == 2, "resume without resubmission");

        var pixels = new List<byte[]>();
        Guid revision = default;
        for (int page = 1; page <= 2; page++)
        {
            using var raster = await client.GetAsync($"{path}/pages/{page}");
            var data = await Read(raster);
            var view = Guid.Parse(raster.Headers.GetValues("X-Document-View").Single());
            Check(view != Guid.Empty && (page == 1 || revision == view) && data.GetProperty("page").GetInt32() == page &&
                data.GetProperty("pageCount").GetInt32() == 2, "same complete assigned view");
            revision = view;
            pixels.Add(PixelDigest(data.GetProperty("bytes").GetBytesFromBase64()));
        }
        Check(!pixels[0].SequenceEqual(pixels[1]), "distinct pages");
        var selection = new Selection(target.Id, revision, confirmation);
        var assigned = (await service.RequestsAsync(session, target.Id, default)).Single();
        using (var entry = vault.Find(target.Id)!)
        {
            Check(entry.Case == assigned && entry.ViewId == revision && vault.ReadOriginal(entry).SequenceEqual(source),
                "sealed original and revision match USER submission");
        }
        Task<HttpResponseMessage> Recognize(int page) => post(selection.Page(page), proof: confirmation, binding: selection.Binding);
        Task<HttpResponseMessage> Search() => SearchAsync(post, "training record", selection);
        Task<HttpResponseMessage> Export() => post(selection.Pdf, proof: confirmation, binding: selection.Binding);
        Check((await GetUseAsync(client, selection)).StatusCode == HttpStatusCode.NotFound &&
            (await Recognize(2)).StatusCode == HttpStatusCode.NotFound && (await Search()).StatusCode == HttpStatusCode.NotFound &&
            (await Export()).StatusCode == HttpStatusCode.NotFound, "acceptance alone grants no use");
        await AllowAsync(db, selection, pdf: false);
        var use = await Read(await GetUseAsync(client, selection));
        selection = selection with { Binding = use.GetProperty("binding").GetString()! };
        Check(use.GetProperty("viewId").GetGuid() == revision && !use.GetProperty("export").GetBoolean(), "text grant only");
        var missing = await Read(await Search());
        Check(missing.GetProperty("hits").GetArrayLength() == 0 && missing.GetProperty("missing").GetArrayLength() == 2 &&
            (await Export()).StatusCode == HttpStatusCode.NotFound, "no implicit OCR, search is not export");
        var pending = await Read(await Recognize(2));
        Check(Status(pending) == "missing" && pending.GetProperty("retry").GetBoolean() &&
            !File.Exists(Path.Combine(folder, "view", "ocr-2")), "absent OCR: no false result");

        var worker = Path.Combine(AppContext.BaseDirectory, "document-ocr");
        var withOcr = File.Exists(worker + ".ready");
        if (withOcr)
        {
            File.Move(worker + ".ready", worker);
            try
            {
                for (int page = 1; page <= 2; page++)
                {
                    var text = await Read(await Recognize(page));
                    Check(Status(text) == "uncertain" && !text.GetProperty("retry").GetBoolean(), "real OCR completed");
                }
            }
            finally { File.Move(worker, worker + ".ready"); }
            // No worker now: both search and delivery must use the sealed page-specific result.
            var search = await Read(await Search());
            var hits = search.GetProperty("hits");
            Check(search.GetProperty("missing").GetArrayLength() == 0 && hits.GetArrayLength() == 1 &&
                hits[0].GetProperty("id").GetGuid() == target.Id && hits[0].GetProperty("viewId").GetGuid() == revision &&
                hits[0].GetProperty("page").GetInt32() == 2 && hits[0].GetProperty("first").GetInt32() == 0 &&
                hits[0].GetProperty("last").GetInt32() == 1, "real two-word hit on page two only");
            var words = (await Read(await GetUseAsync(client, selection, 2))).GetProperty("words");
            Check(words[0].GetProperty("text").GetString() == "Training" && words[1].GetProperty("text").GetString() == "record" &&
                words[0].GetProperty("left").GetInt32() < words[1].GetProperty("left").GetInt32(), "visible word positions");
        }
        foreach (var file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            Check(File.ReadAllBytes(file).AsSpan().IndexOf("Training"u8) < 0, "no plaintext original or OCR");
        await DenyAsync(db, selection);
        Check((await Search()).StatusCode == HttpStatusCode.NotFound, "no cached hit after revocation");
        await AllowAsync(db, selection, pdf: true);
        selection = await OpenAsync(client, selection);
        // A separate raster-only consumer must not inherit the USER text grant.
        var rasterOnly = await service.ExportAsync(session, assigned, revision,
            (_, _, _, use) => use is DocumentUse.Export or DocumentUse.CopyText);
        Check(rasterOnly is not null && rasterOnly.Text.All(s => s == Recognition.Pending) &&
            rasterOnly.Bytes.AsSpan().IndexOf("/ToUnicode"u8) < 0, "no implicit OCR on internal raster path");
        Array.Clear(rasterOnly!.Bytes);
        using var pdf = await Export();
        var bytes = await pdf.Content.ReadAsByteArrayAsync();
        Check(pdf.IsSuccessStatusCode && pdf.Content.Headers.ContentType?.MediaType == "application/pdf" &&
            pdf.Headers.CacheControl?.NoStore == true && pdf.Headers.GetValues("X-Document-Text").Single() ==
            (withOcr ? "uncertain" : "incomplete") && (bytes.AsSpan().IndexOf("/ToUnicode"u8) >= 0) == withOcr &&
            bytes.AsSpan().IndexOf("SecPal-synthetic-location"u8) < 0, "derived PDF text state and origin");
        var output = await new DocumentConverter().ConvertAsync(bytes, default);
        Check(output.Status == DocumentConversionStatus.Success && output.Pages.Count == 2 &&
            output.Pages.All(p => PixelDigest(p.Bytes).SequenceEqual(pixels[p.Page - 1])), "PDF exactly matches visible pages");
        Check(await service.EraseAsync(assigned) && vault.Closed(target.Id) && !Directory.Exists(folder), "joint application erasure");
        Check((await client.GetAsync(path)).StatusCode == HttpStatusCode.NotFound &&
            (await client.GetAsync(path + "/pages/2")).StatusCode == HttpStatusCode.NotFound &&
            (await Recognize(2)).StatusCode == HttpStatusCode.NotFound && (await Search()).StatusCode == HttpStatusCode.NotFound &&
            (await Export()).StatusCode == HttpStatusCode.NotFound &&
            (await post(path + "/submit", source, confirmation)).StatusCode == HttpStatusCode.NotFound, "no revival under stale release");
        var photos = target with { Id = Guid.NewGuid() };
        await IssueAsync(db, photos);
        var capturePath = $"{Documents}/{photos.Id}";
        var captureProof = (await Read(await client.GetAsync(capturePath))).GetProperty("confirmation").GetString();
        var pair = File.ReadAllBytes(Path.Combine(samples, "captures"));
        Check(Status(await Read(await post(capturePath + "/submit", pair, captureProof))) == "queued", "one capture submission");
        File.Move(converter, converter + ".ready");
        try
        {
            Check(Status(await Read(await post(capturePath + "/resume", proof: captureProof))) == "retry" &&
                (await client.GetAsync(capturePath + "/pages/1")).StatusCode == HttpStatusCode.NotFound, "capture outage");
        }
        finally { File.Move(converter + ".ready", converter); }
        var resumed = await ReviewAsync(client, post, capturePath, await Read(await post(capturePath + "/resume", proof: captureProof)), true);
        Check(Status(resumed) == "accepted" && resumed.GetProperty("pageCount").GetInt32() == 2, "resume entire capture");
        var captured = (await service.RequestsAsync(session, photos.Id, default)).Single();
        using (var entry = vault.Find(photos.Id)!)
        {
            Check(entry.Case == captured && vault.ReadOriginal(entry).SequenceEqual(pair), "protected sequence");
            var release = new Selection(photos.Id, entry.ViewId, captureProof!);
            Check((await post(release.Pdf, proof: captureProof)).StatusCode == HttpStatusCode.NotFound, "capture grants nothing");
            await AllowAsync(db, release, pdf: true);
            Check((await post(release.Pdf, proof: captureProof)).StatusCode == HttpStatusCode.Conflict,
                "capture export needs the selected use decision");
            release = await OpenAsync(client, release);
            using var download = await post(release.Pdf, proof: captureProof, binding: release.Binding);
            var exported = await new DocumentConverter().ConvertAsync(await download.Content.ReadAsByteArrayAsync(), default);
            Check(download.IsSuccessStatusCode && exported.Pages is
                [{ Width: 800, Height: 1600 }, { Width: 1600, Height: 800 }], "ordered capture PDF");
            foreach (var page in exported.Pages)
            {
                var visible = await Read(await client.GetAsync($"{capturePath}/pages/{page.Page}"));
                Check(visible.GetProperty("pageCount").GetInt32() == 2 &&
                    PixelDigest(visible.GetProperty("bytes").GetBytesFromBase64()).SequenceEqual(PixelDigest(page.Bytes)),
                    "capture PDF matches released raster");
            }
        }
        Check(await service.EraseAsync(captured) && vault.Closed(photos.Id) &&
            (await client.GetAsync(capturePath + "/pages/2")).StatusCode == HttpStatusCode.NotFound, "erase capture");
        Console.WriteLine(withOcr
            ? "USER application: conversion, OCR, sealed page-two hit, searchable PDF and joint erasure passed."
            : "USER application: conversion, pending OCR, incomplete PDF and joint erasure passed (no OCR stage supplied).");
    }

    private static async Task ReplacementAsync(WebApplication app, HttpClient client, string blurredPath,
        Guid id, Send post, string samples)
    {
        var service = app.Services.GetRequiredService<PersonalDocuments>();
        var vault = app.Services.GetRequiredService<DocumentStorage>();
        var removed = Path.Combine(app.Configuration["SECPAL_DOCUMENT_DIRECTORY"]!, "content", id.ToString("N"));
        var pair = File.ReadAllBytes(Path.Combine(samples, "captures"));
        var blurredProof = (await Read(await client.GetAsync(blurredPath))).GetProperty("confirmation").GetString();
        var blurredPair = File.ReadAllBytes(Path.Combine(samples, "blurred-pair"));
        Check(Status(await Read(await post(blurredPath + "/submit", blurredPair, blurredProof))) == "queued", "blurred receipt");
        var unclear = await Read(await post(blurredPath + "/resume", proof: blurredProof));
        Check(Status(unclear) == "legibilityUnclear" && unclear.GetProperty("pageCount").GetInt32() == 2,
            "blur is not a technical retry");
        Check(Status(await Read(await client.GetAsync(blurredPath))) == "legibilityUnclear" &&
            Status(await Read(await post(blurredPath + "/resume", proof: blurredProof))) == "legibilityUnclear" &&
            (await client.GetAsync(blurredPath + "/pages/1")).StatusCode == HttpStatusCode.NotFound,
            "no partial view or retry on blur");
        using (var entry = vault.Find(id)!)
        {
            Check(unclear.GetProperty("deleteAt").GetDateTimeOffset() == entry.Expires &&
                vault.ReadOriginal(entry).SequenceEqual(blurredPair), "unchanged receipt and expiry");
            var replacement = await ReviewAsync(client, post, blurredPath, unclear, false);
            using var empty = vault.Find(id)!;
            Check(!Directory.Exists(removed) && empty.Key.Length == 0 && empty.Digest.Length == 0 &&
                empty.Pages is null && empty.ViewId == Guid.Empty && empty.Attempt != entry.Attempt &&
                empty.Attempt == replacement.GetProperty("attempt").GetGuid(), "discard erases content and key for a fresh attempt");
            Check((await post(blurredPath + "/submit", pair, blurredProof)).StatusCode == HttpStatusCode.Conflict,
                "stale picker must not fill replacement slot");
            var fresh = replacement.GetProperty("confirmation").GetString();
            Check(Status(await Read(await post(blurredPath + "/submit", pair, fresh))) == "queued", "new version");
            Check((await post(blurredPath + "/resume", proof: blurredProof)).StatusCode == HttpStatusCode.Conflict &&
                Status(await Read(await client.GetAsync(blurredPath))) == "queued", "late resume cannot process replacement");
            var next = await Read(await post(blurredPath + "/resume", proof: fresh));
            Check(next.GetProperty("reviewId").GetGuid() != entry.ViewId &&
                (await post($"{blurredPath}/review/{entry.ViewId}/discard",
                    proof: unclear.GetProperty("confirmation").GetString())).StatusCode == HttpStatusCode.Conflict &&
                (await Read(await client.GetAsync(blurredPath))).GetProperty("reviewId").GetGuid() == next.GetProperty("reviewId").GetGuid(), "late discard cannot erase replacement");
            await ReviewAsync(client, post, blurredPath, next, true);
            Check(await service.EraseAsync(entry.Case) && vault.Closed(id) && !Directory.Exists(removed) &&
                (await client.GetAsync(blurredPath)).StatusCode == HttpStatusCode.NotFound, "cleanup of replacement");
        }
        Console.WriteLine("USER application: discard, stale decisions, replacement review and erasure passed.");
    }

    private static async Task RejectionsAsync(WebApplication app, NpgsqlConnection db, HttpClient client,
        DocumentCase target, Send post, string samples)
    {
        var vault = app.Services.GetRequiredService<DocumentStorage>();
        var content = Path.Combine(app.Configuration["SECPAL_DOCUMENT_DIRECTORY"]!, "content");
        foreach (var sample in new[] { "reject-speck-second", "reject-copy", "reject-bad-second", "reject-pixel", "reject-blank-second",
            "reject-black-second", "reject-capture-broken", "reject-capture-blank" })
        {
            var refused = target with { Id = Guid.NewGuid() };
            await IssueAsync(db, refused);
            var url = $"{Documents}/{refused.Id}";
            var open = await Read(await client.GetAsync(url));
            var proof = open.GetProperty("confirmation").GetString();
            var input = File.ReadAllBytes(Path.Combine(samples, sample));
            Check(Status(await Read(await post(url + "/submit", input, proof))) == "queued", sample);
            Check(File.Exists(Path.Combine(content, refused.Id.ToString("N"), "source")), $"stored before processing: {sample}");
            using var rejection = await post(url + "/resume", proof: proof);
            Check(rejection.StatusCode == HttpStatusCode.UnprocessableEntity, $"{sample}: {rejection.StatusCode}");
            var fresh = await Read(await client.GetAsync(url));
            Check(vault.Closed(refused.Id) && Status(fresh) == "open" && fresh.GetProperty("pageCount").GetInt32() == 0 &&
                fresh.GetProperty("attempt").GetGuid() != open.GetProperty("attempt").GetGuid() &&
                (await client.GetAsync(url + "/pages/1")).StatusCode == HttpStatusCode.NotFound &&
                !Directory.EnumerateFileSystemEntries(content).Any(), $"rejection without partial view: {sample}");
        }
        Console.WriteLine("USER application: rejected inputs erased without a partial view.");
    }

    private static byte[] PixelDigest(byte[] packed)
    {
        using var stream = new ZLibStream(new MemoryStream(packed), CompressionMode.Decompress);
        return SHA256.HashData(stream);
    }
}
