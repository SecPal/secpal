// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;

internal static partial class PersonalDocumentFixture
{
    private delegate Task<HttpResponseMessage> Send(string url, byte[]? body = null, string? proof = null,
        string origin = Origin, string media = "application/octet-stream", string? cookie = null);

    private sealed record Selection(Guid Id, Guid ViewId, string Confirmation)
    {
        internal string Path => $"{Documents}/{Id}/use";
        internal string Page(int page) => $"{Path}/{ViewId}/pages/{page}";
        internal string Pdf => $"{Path}/{ViewId}/pdf";
    }

    private static async Task AllowAsync(NpgsqlConnection db, Selection selection, bool pdf)
    {
        await using var release = db.Command("""
            INSERT INTO secpal.personal_document_release(request_id, view_id, source_permits_use, allow_text,
                allow_search, allow_copy, allow_pdf) VALUES ($1,$2,true,true,true,true,$3)
            """, selection.Id, selection.ViewId, pdf);
        Check(await release.ExecuteNonQueryAsync() == 1, "setup: exact use grant");
    }

    private static async Task DenyAsync(NpgsqlConnection db, Selection selection)
    {
        await using var revoke = db.Command("DELETE FROM secpal.personal_document_release WHERE request_id = $1", selection.Id);
        Check(await revoke.ExecuteNonQueryAsync() == 1, "setup: revoke use");
    }

    private static async Task<HttpResponseMessage> GetUseAsync(HttpClient client, Selection item, int? page = null,
        string? cookie = null)
    {
        using var message = new HttpRequestMessage(HttpMethod.Get, page is null ? item.Path : item.Page(page.Value));
        message.Headers.Add("X-Document-Confirmation", item.Confirmation);
        if (cookie is not null) message.Headers.Add("Cookie", cookie);
        return await client.SendAsync(message);
    }

    private static Task<HttpResponseMessage> SearchAsync(Send post, string query, params Selection[] documents) =>
        post(Documents + "/search", JsonSerializer.SerializeToUtf8Bytes(new { query, documents }, JsonSerializerOptions.Web),
            media: "application/json");

    private static DocumentConversion UsePages()
    {
        static DocumentPage Make(int page)
        {
            using var buffer = new MemoryStream();
            using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, true))
                zlib.Write([(byte)page, 0, 0, 255, 255, 255, 0, 0, 0, 255, 255, 255, .. new byte[12]]);
            return new(page, 2, 4, 2, buffer.ToArray());
        }
        return new(DocumentConversionStatus.Success, "application/pdf", [Make(1), Make(2)], RecognitionUncertain: false);
    }

    private static async Task UseAsync(WebApplication app, NpgsqlConnection db, HttpClient client, ManagedSession session,
        DocumentCase target, Converter converter, string foreign, string alternate, Send post)
    {
        var service = app.Services.GetRequiredService<PersonalDocuments>();
        var root = app.Configuration["SECPAL_DOCUMENT_QUALIFICATION_DIRECTORY"]!;
        var convert = converter.Convert;
        converter.Convert = _ => Task.FromResult(UsePages());
        Task Allow(Selection selection, bool pdf = false) => AllowAsync(db, selection, pdf);
        Task Deny(Selection selection) => DenyAsync(db, selection);
        async Task<Selection> Accept()
        {
            var id = Guid.NewGuid();
            await IssueAsync(db, target with { Id = id });
            var assigned = (await service.RequestsAsync(session, id, default)).Single();
            Check(await service.SubmitAsync(session, assigned, "NEVER_NATIVE_TEXT"u8.ToArray()) == DocumentStatus.Queued &&
                await service.ResumeAsync(session, assigned) == DocumentStatus.Accepted, "new synthetic document");
            using var raster = await client.GetAsync($"{Documents}/{id}/pages/1");
            var viewId = Guid.Parse(raster.EnsureSuccessStatusCode().Headers.GetValues("X-Document-View").Single());
            var request = await client.GetFromJsonAsync<JsonElement>($"{Documents}/{id}");
            return new(id, viewId, request.GetProperty("confirmation").GetString()!);
        }
        Task<HttpResponseMessage> Get(Selection item, int? page = null, string? cookie = null) =>
            GetUseAsync(client, item, page, cookie);
        Task<HttpResponseMessage> Recognize(Selection item, int page = 1) => post(item.Page(page), proof: item.Confirmation);
        Task<HttpResponseMessage> Search(string query, params Selection[] documents) => SearchAsync(post, query, documents);
        Task<HttpResponseMessage> Pdf(Selection item) => post(item.Pdf, proof: item.Confirmation);
        string Folder(Selection item) => Path.Combine(root, "content", item.Id.ToString("N"));
        async Task Erase(Selection item)
        {
            var assigned = (await service.RequestsAsync(session, item.Id, default)).Single();
            Check(await service.EraseAsync(assigned) && !Directory.Exists(Folder(item)), "all derivatives erased");
        }

        var first = await Accept();
        var second = await Accept();
        converter.Convert = convert;
        await using (var direct = db.Command("""
            SELECT has_table_privilege('secpal_runtime', 'secpal.personal_document_release',
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
            """))
            Check(await direct.ExecuteScalarAsync() is false, "runtime cannot issue or inspect grants");
        await Allow(first with { ViewId = second.ViewId });
        Check((await Get(first)).StatusCode == HttpStatusCode.NotFound, "grant for wrong view");
        await Deny(first);
        await Allow(first);
        await using (var block = db.Command("""
            UPDATE secpal.personal_document_release SET source_permits_use = false WHERE request_id = $1
            """, first.Id))
        {
            await block.ExecuteNonQueryAsync();
            Check((await Recognize(first)).StatusCode == HttpStatusCode.NotFound, "no use without source permission");
            block.CommandText = "UPDATE secpal.personal_document_release SET source_permits_use = true, allow_copy = false WHERE request_id = $1";
            await block.ExecuteNonQueryAsync();
            Check((await Get(first, 1)).StatusCode == HttpStatusCode.NotFound, "no copyable layer without copy right");
        }
        await Deny(first);
        await Allow(first);
        var use = await Read(await Get(first));
        Check(use.GetProperty("viewId").GetGuid() == first.ViewId && !use.GetProperty("export").GetBoolean(), "use grant");
        Check((await Pdf(first)).StatusCode == HttpStatusCode.NotFound, "copy is not export");
        Check((await Get(first, 1, foreign)).StatusCode == HttpStatusCode.NotFound, "another account");
        Check((await Get(first, 1, alternate)).StatusCode == HttpStatusCode.Conflict, "changed session");
        Check((await Get(first with { ViewId = second.ViewId }, 1)).StatusCode == HttpStatusCode.NotFound, "changed view");
        Check((await Get(first, 3)).StatusCode == HttpStatusCode.NotFound, "unknown text page");
        Check((await Recognize(second)).StatusCode == HttpStatusCode.NotFound, "no OCR by view");
        Check((await Search("word", first, second)).StatusCode == HttpStatusCode.NotFound, "no partial result");
        Check((await Search("word", first with { Confirmation = second.Confirmation })).StatusCode == HttpStatusCode.Conflict,
            "no transferable search binding");
        Check((await Search("  ", first)).StatusCode == HttpStatusCode.BadRequest, "blank query");
        Check((await Search("word", first, first)).StatusCode == HttpStatusCode.BadRequest, "duplicate selection");
        Check((await Read(await Get(first, 1))).GetProperty("retry").GetBoolean(), "missing OCR");
        await Allow(second, true);

        // This fixture owns an isolated output directory. Never replace a real
        // worker. The peer checks the complete RGB input and speaks T23 framing.
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var worker = Path.Combine(AppContext.BaseDirectory, "document-ocr");
        Check(!File.Exists(worker), "need a disposable fixture output without an OCR worker");
        Check((await Read(await Recognize(first))).GetProperty("retry").GetBoolean(), "worker absent: retry");
        var marker = worker + ".busy";
        var wait = worker + ".wait";
        await using (var file = new FileStream(worker, FileMode.CreateNew, FileAccess.Write))
            await file.WriteAsync("""
                #!/bin/sh
                set -eu
                set -- $(/usr/bin/od -An -v -tu1)
                page=$5
                test "$*" = "4 0 2 0 $page 0 0 255 255 255 0 0 0 255 255 255 0 0 0 0 0 0 0 0 0 0 0 0"
                if test -f "$0.wait"; then
                    touch "$0.busy"
                    while test -f "$0.wait"; do sleep .02; done
                fi
                printf '\004\000\002\000'
                if test "$page" = 1; then
                    printf '\005\000\000\000\000\000\002\000\001\000Gr\303\274n'
                    printf '\004\000\002\000\000\000\002\000\001\000Haus\000\000\002\000'
                else
                    printf '\000\000\000\000'
                fi
                """u8.ToArray());
        async Task<Task<HttpResponseMessage>> StartPaused()
        {
            File.Delete(marker);
            File.WriteAllBytes(wait, []);
            var pending = Recognize(second, 2);
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            while (!File.Exists(marker)) await Task.Delay(10, limit.Token);
            return pending;
        }
        try
        {
            File.SetUnixFileMode(worker, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            var text = await Read(await Recognize(first));
            var words = text.GetProperty("words");
            Check(text.GetProperty("status").GetString() == "uncertain" && words.GetArrayLength() == 2 &&
                words[0].GetProperty("text").GetString() == "Grün" && words[1].GetProperty("order").GetInt32() == 1 &&
                words[1].GetProperty("left").GetInt32() == 2, "copyable positioned OCR only");
            Check(!(await Read(await Recognize(first, 2))).GetProperty("retry").GetBoolean(), "completed blank page");
            await Read(await Recognize(second));
            var search = await Read(await Search("RU\u0308N    HA", first, second));
            var hits = search.GetProperty("hits");
            Check(hits.GetArrayLength() == 2 && hits[0].GetProperty("id").GetGuid() == first.Id &&
                hits[1].GetProperty("viewId").GetGuid() == second.ViewId && hits[1].GetProperty("page").GetInt32() == 1 &&
                hits[0].GetProperty("first").GetInt32() == 0 && hits[0].GetProperty("last").GetInt32() == 1 &&
                search.GetProperty("missing").GetArrayLength() == 2, "multi-document page search");
            Check((await Read(await Search("NEVER_NATIVE", first))).GetProperty("hits").GetArrayLength() == 0,
                "no source text search");
            var pdf = await Pdf(second);
            var bytes = await pdf.Content.ReadAsByteArrayAsync();
            Check(pdf.IsSuccessStatusCode && pdf.Content.Headers.ContentType?.MediaType == "application/pdf" &&
                pdf.Headers.CacheControl?.NoStore == true && pdf.Headers.GetValues("X-Document-Text").Single() == "incomplete" &&
                bytes.AsSpan().StartsWith("%PDF-"u8) && bytes.AsSpan().IndexOf("/ToUnicode"u8) >= 0 &&
                bytes.AsSpan().IndexOf("NEVER_NATIVE"u8) < 0, "derived searchable PDF, missing page signaled");
            foreach (var path in Directory.EnumerateFiles(Folder(first), "*", SearchOption.AllDirectories))
                Check(File.ReadAllBytes(path).AsSpan().IndexOf("Haus"u8) < 0, "no plaintext derivative");
            var cache = Path.Combine(Folder(first), "view", "ocr-1");
            var sealedText = File.ReadAllBytes(cache);
            File.Copy(Path.Combine(Folder(first), "view", "ocr-2"), cache, true);
            Check((await Get(first, 1)).StatusCode == HttpStatusCode.ServiceUnavailable, "page substitution denied");
            File.WriteAllBytes(cache, sealedText);
            Check((await Read(await Get(first, 1))).GetProperty("words").GetArrayLength() == 2, "sealed OCR reload");
            // Even a sealed frame left incomplete by a faulty producer must
            // not yield an export just because it expands to enough samples.
            var vault = app.Services.GetRequiredService<DocumentStorage>();
            using (var entry = vault.Find(second.Id)!)
            {
                var last = Path.Combine(Folder(second), "view", "2");
                var frame = vault.ReadPage(entry, 2);
                var saved = File.ReadAllBytes(last);
                File.Delete(last);
                vault.SaveView(entry, [new(2, 2, 4, 2, frame[..^1])]);
                Check((await Pdf(second)).StatusCode == HttpStatusCode.ServiceUnavailable, "incomplete sealed page");
                Check((await client.GetAsync($"{Documents}/{second.Id}/pages/2")).StatusCode == HttpStatusCode.ServiceUnavailable,
                    "no incomplete raster response");
                Check((await Recognize(second, 2)).StatusCode == HttpStatusCode.ServiceUnavailable, "no OCR of incomplete raster");
                File.WriteAllBytes(last, saved);
            }
            var late = await StartPaused();
            await Deny(second);
            File.Delete(wait);
            Check((await late).StatusCode == HttpStatusCode.NotFound && !File.Exists(Path.Combine(Folder(second), "view", "ocr-2")),
                "revoked during OCR: no publication");
            Check((await Pdf(second)).StatusCode == HttpStatusCode.NotFound &&
                (await Get(second, 1)).StatusCode == HttpStatusCode.NotFound &&
                (await Search("Grün", first, second)).StatusCode == HttpStatusCode.NotFound,
                "revoked: no export, cached text or aggregate");
            await Allow(second, true);
            var employment = await StartPaused();
            await using (var block = db.Command("UPDATE secpal.tenant_membership SET state = 'suspended' WHERE tenant_id = $1", target.Tenant))
            {
                await block.ExecuteNonQueryAsync();
                File.Delete(wait);
                Check((await employment).StatusCode == HttpStatusCode.NotFound &&
                    (await Search("Haus", first)).StatusCode == HttpStatusCode.NotFound, "live employment needed despite releases");
                block.CommandText = "UPDATE secpal.tenant_membership SET state = 'active' WHERE tenant_id = $1";
                await block.ExecuteNonQueryAsync();
            }
            var concurrent = await StartPaused();
            await Erase(second);
            Check((await concurrent).StatusCode == HttpStatusCode.NotFound && !Directory.Exists(Folder(second)),
                "erase drains OCR, no late revival");
            File.Delete(wait);
            File.Delete(cache);
            Check((await Read(await Get(first, 1))).GetProperty("retry").GetBoolean(), "missing derivative after restore");
            Check((await Read(await Recognize(first))).GetProperty("words").GetArrayLength() == 2, "rebuild from raster");
            await Erase(first);
            Directory.CreateDirectory(Path.GetDirectoryName(cache)!);
            File.WriteAllBytes(cache, sealedText);
            Check((await Search("Grün", first)).StatusCode == HttpStatusCode.NotFound, "no hits after ciphertext replay");
            await service.SweepAsync();
            Check(!Directory.Exists(Folder(first)), "sweep removes replayed text");
            Console.WriteLine("Exact releases, T23 peer, copy, multi-document search, PDF, revocation and concurrent erase passed.");
        }
        finally
        {
            File.Delete(wait);
            File.Delete(marker);
            File.Delete(worker);
        }
    }
}
