// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;

internal static partial class PersonalDocumentFixture
{
    private delegate Task<HttpResponseMessage> Send(string url, byte[]? body = null, string? proof = null,
        string origin = Origin, string media = "application/octet-stream", string? cookie = null, string? binding = null);

    private sealed record Selection(Guid Id, Guid ViewId, string Confirmation)
    {
        internal string? Binding { get; init; }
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
        if (page is not null && item.Binding is not null) message.Headers.Add("X-Document-Use", item.Binding);
        if (cookie is not null) message.Headers.Add("Cookie", cookie);
        return await client.SendAsync(message);
    }

    private static Task<HttpResponseMessage> SearchAsync(Send post, string query, params Selection[] documents) =>
        post(Documents + "/search", JsonSerializer.SerializeToUtf8Bytes(new { query, documents }, JsonSerializerOptions.Web),
            media: "application/json", binding: string.Join('.', documents.Select(item => item.Binding)));

    private static async Task<Selection> OpenAsync(HttpClient client, Selection item)
    {
        var use = await Read(await GetUseAsync(client, item));
        Check(use.GetProperty("viewId").GetGuid() == item.ViewId, "same accepted rendition");
        return item with { Binding = use.GetProperty("binding").GetString()! };
    }

    private static async Task<Selection> ReopenAsync(HttpClient client, Selection item)
    {
        var description = await Read(await client.GetAsync($"{Documents}/{item.Id}"));
        return await OpenAsync(client, item with { Confirmation = description.GetProperty("confirmation").GetString()! });
    }

    private static async Task OutputAsync(HttpClient client, NpgsqlConnection db, Send post, string path,
        DocumentCase target, string original, byte[] source, string alternate)
    {
        await Read(await post(path + "/submit", [0], original));
        Check((await post(path + "/resume", proof: original)).StatusCode == HttpStatusCode.UnprocessableEntity,
            "refused first attempt");
        async Task<Selection> Accept(Guid id)
        {
            var url = $"{Documents}/{id}";
            var fresh = await Read(await client.GetAsync(url));
            var proof = fresh.GetProperty("confirmation").GetString()!;
            await Read(await post(url + "/submit", source, proof));
            Check(Status(await Read(await post(url + "/resume", proof: proof))) == "accepted", "accepted for output");
            using var page = await client.GetAsync(url + "/pages/1");
            var view = Guid.Parse(page.Headers.GetValues("X-Document-View").Single());
            var selected = new Selection(id, view, proof);
            await AllowAsync(db, selected, true);
            return await OpenAsync(client, selected);
        }

        var item = await Accept(target.Id);
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", alternate);
        var detail = await Read(await client.SendAsync(request));
        var switched = item with { Confirmation = detail.GetProperty("confirmation").GetString()! };
        var discovered = await Read(await GetUseAsync(client, switched, cookie: alternate));
        Check(discovered.GetProperty("binding").GetString() != item.Binding &&
            (await GetUseAsync(client, switched, 1, alternate)).StatusCode == HttpStatusCode.Conflict,
            "a fresh confirmation in another session cannot inherit the original selection");
        Check((await client.PostAsync(Documents + "/search/check", null)).StatusCode == HttpStatusCode.Forbidden,
            "search check requires CSRF");
        var other = target with { Id = Guid.NewGuid() };
        await IssueAsync(db, other);
        var second = await Accept(other.Id);
        Task<HttpResponseMessage> CheckBatch(Selection first) => post(Documents + "/search/check",
            JsonSerializer.SerializeToUtf8Bytes(new { documents = new[] { first, second } }, JsonSerializerOptions.Web),
            media: "application/json", binding: $"{first.Binding}.{second.Binding}");
        var verified = await Read(await CheckBatch(item));
        Check(verified.GetProperty("binding").GetString() == $"{item.Binding}.{second.Binding}",
            "check the entire search selection in order");

        async Task Denied(Selection stale, string reason)
        {
            Check((await GetUseAsync(client, stale, 1)).StatusCode == HttpStatusCode.Conflict &&
                (await post(stale.Page(1), proof: stale.Confirmation, binding: stale.Binding)).StatusCode == HttpStatusCode.Conflict &&
                (await post(stale.Pdf, proof: stale.Confirmation, binding: stale.Binding)).StatusCode == HttpStatusCode.Conflict &&
                (await SearchAsync(post, "Haus", stale, second)).StatusCode == HttpStatusCode.Conflict &&
                (await CheckBatch(stale)).StatusCode == HttpStatusCode.Conflict, reason);
        }

        Check((await GetUseAsync(client, item with { Confirmation = original })).StatusCode == HttpStatusCode.Conflict,
            "no discovery from a refused attempt");
        await Denied(item with { Confirmation = original }, "old attempt despite current use binding");
        await Denied(item with { Binding = null }, "no use by known view alone");
        Check((await GetUseAsync(client, item with { ViewId = second.ViewId }, 1)).StatusCode == HttpStatusCode.NotFound,
            "changed view");
        Check((await GetUseAsync(client, item, 3)).StatusCode == HttpStatusCode.NotFound, "unknown text page");
        Check((await SearchAsync(post, "  ", item)).StatusCode == HttpStatusCode.BadRequest, "blank query");
        Check((await SearchAsync(post, "word", item, item)).StatusCode == HttpStatusCode.BadRequest, "duplicate selection");
        Check(item == await OpenAsync(client, item), "stable while unchanged");
        await DenyAsync(db, item);
        await AllowAsync(db, item, true);
        var renewed = await OpenAsync(client, item);
        Check(renewed.Binding != item.Binding, "same view and rights but a new decision");
        await Denied(item, "late use after identical regrant");

        await using var change = db.Command("""
            UPDATE secpal.tenant_membership SET state = CASE WHEN state = 'active' THEN 'suspended' ELSE 'active' END
            WHERE tenant_id = $1 AND account_id = $2
            """, target.Tenant, target.Account);
        Check(await change.ExecuteNonQueryAsync() == 1 && await change.ExecuteNonQueryAsync() == 1, "brief suspension");
        Check((await GetUseAsync(client, renewed)).StatusCode == HttpStatusCode.Conflict, "stale USER confirmation");
        second = await ReopenAsync(client, second);
        var current = await ReopenAsync(client, renewed);
        Check(current.Binding != renewed.Binding, "same release, different generation");
        await Denied(renewed with { Binding = current.Binding }, "old generation despite current use binding");
        await Denied(current with { Binding = renewed.Binding }, "new confirmation cannot revive an old operation");
        await Read(await GetUseAsync(client, current, 1));
        await Read(await SearchAsync(post, "Haus", current));
        using var pdf = await post(current.Pdf, proof: current.Confirmation, binding: current.Binding);
        Check(pdf.IsSuccessStatusCode, "fresh USER selection restores authorized output");
        await Read(await CheckBatch(current));
        await DenyAsync(db, current);
        await DenyAsync(db, second);
        Console.WriteLine("Kestrel USER output: attempt, identical regrant, brief suspension and fresh selection passed.");
    }

    private static DocumentConversion UsePages()
    {
        static DocumentPage Make(int page)
        {
            using var buffer = new MemoryStream();
            using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, true))
                zlib.Write([(byte)page, 0, 0, 255, 255, 255, 0, 0, 0, 255, 255, 255, .. new byte[12]]);
            return new(page, 2, 4, 2, buffer.ToArray());
        }
        return new(DocumentConversionStatus.Success, "application/pdf", [Make(1), Make(2)], RecognitionUncertain: false, SourceUseVerified: true);
    }

    private static async Task UseAsync(WebApplication app, NpgsqlConnection db, HttpClient client, ManagedSession session,
        DocumentCase target, Converter converter, string foreign, string alternate, Send post)
    {
        var service = app.Services.GetRequiredService<PersonalDocuments>();
        var root = app.Configuration["SECPAL_DOCUMENT_DIRECTORY"]!;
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
            // Synthetic side cases only. Reserve the HTTP budget for the
            // actual request, the USER handler sequence and transport failures.
            using var entry = app.Services.GetRequiredService<DocumentStorage>().Find(id)!;
            return new(id, entry.ViewId, string.Empty);
        }
        Task<HttpResponseMessage> Get(Selection item, int? page = null, string? cookie = null) =>
            GetUseAsync(client, item, page, cookie);
        Task<HttpResponseMessage> Recognize(Selection item, int page = 1) => post(item.Page(page), proof: item.Confirmation, binding: item.Binding);
        Task<HttpResponseMessage> Search(string query, params Selection[] documents) => SearchAsync(post, query, documents);
        Task<HttpResponseMessage> Pdf(Selection item) => post(item.Pdf, proof: item.Confirmation, binding: item.Binding);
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
        var firstTarget = (await service.RequestsAsync(session, first.Id, default)).Single();
        async Task<bool> NoUseAsync() => StatusCode(await service.UseAsync(session, firstTarget, new DefaultHttpContext())) == 404;
        await Allow(first with { ViewId = second.ViewId });
        Check(await NoUseAsync(), "grant for wrong view");
        await Deny(first);
        await Allow(first);
        await using (var block = db.Command("""
            UPDATE secpal.personal_document_release SET source_permits_use = false WHERE request_id = $1
            """, first.Id))
        {
            await block.ExecuteNonQueryAsync();
            Check(StatusCode(await service.TextAsync(session, new(firstTarget, first.ViewId), 1, true,
                new DefaultHttpContext())) == 404, "no use without source permission");
            block.CommandText = "UPDATE secpal.personal_document_release SET source_permits_use = true, allow_copy = false WHERE request_id = $1";
            await block.ExecuteNonQueryAsync();
            Check(StatusCode(await service.TextAsync(session, new(firstTarget, first.ViewId), 1, false,
                new DefaultHttpContext())) == 404, "no copyable layer without copy right");
        }
        await Deny(first);
        var work = await PrepareUseAsync(app.Services.GetRequiredService<TenantStore>(), service, db, second,
            app.Services.GetRequiredService<IdentityProcess>(), app.Services.GetRequiredService<NpgsqlDataSource>());
        // PrepareUseAsync suspends and restores personal access. Select
        // afresh after that change, even for an unchanged accepted case.
        var list = await Read(await client.GetAsync(Documents));
        string Proof(Guid id) => list.EnumerateArray().Single(row => row.GetProperty("id").GetGuid() == id)
            .GetProperty("confirmation").GetString()!;
        first = first with { Confirmation = Proof(first.Id) };
        second = second with { Confirmation = Proof(second.Id) };
        var issued = await work.ForAsync(db, target.Id);
        var accepted = Value<QualificationUseOption>(await issued.ReadAsync());
        Check(accepted.RequestId == target.Id && accepted.PeriodId == target.Period, "real intake selected");
        await issued.GrantAsync(accepted.ViewId, pdf: false);
        // Additional service-level probes share this installation with the
        // full Kestrel matrix below; keep its normal HTTP request budget.
        using var output = new MemoryStream();
        var http = new DefaultHttpContext();
        http.Response.Body = output;
        await service.UseAsync(session, target, http);
        Check(!JsonDocument.Parse(output.ToArray()).RootElement.GetProperty("export").GetBoolean() &&
            StatusCode(await service.PdfAsync(session, new(target, accepted.ViewId), http)) == 404, "real intake: words without PDF");
        await issued.RevokeAsync();
        Check(StatusCode(await service.UseAsync(session, target, http)) == 404, "real intake: no use after withdrawal");
        var firstWork = await work.ForAsync(db, first.Id);
        var vault = app.Services.GetRequiredService<DocumentStorage>();
        using (var entry = vault.Find(first.Id)!)
        {
            vault.Save(entry with { SourceUseVerified = false });
            Check(StatusCode(await firstWork.ReadAsync()) == 404, "no grant without sealed source evidence");
            vault.Save(entry);
        }
        await firstWork.GrantAsync(first.ViewId, pdf: false);
        var use = await Read(await Get(first));
        first = first with { Binding = use.GetProperty("binding").GetString()! };
        Check(use.GetProperty("viewId").GetGuid() == first.ViewId && !use.GetProperty("export").GetBoolean(), "use grant");
        Check((await Pdf(first)).StatusCode == HttpStatusCode.NotFound, "copy is not export");
        Check((await Get(first, 1, foreign)).StatusCode == HttpStatusCode.NotFound, "another account");
        Check((await Get(first, 1, alternate)).StatusCode == HttpStatusCode.Conflict, "changed session");
        Check((await Recognize(second)).StatusCode == HttpStatusCode.NotFound, "no OCR by view");
        Check((await Search("word", first, second)).StatusCode == HttpStatusCode.NotFound, "no partial result");
        Check((await Search("word", first with { Confirmation = second.Confirmation })).StatusCode == HttpStatusCode.Conflict,
            "no transferable search binding");
        Check((await Read(await Get(first, 1))).GetProperty("retry").GetBoolean(), "missing OCR");
        await work.GrantAsync(second.ViewId);
        second = await OpenAsync(client, second);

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
                if test "$*" = "3 0 2 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18"; then
                    printf '\003\000\002\000\004\000\000\000\000\000\002\000\001\000Case\000\000\001\000'
                    exit
                fi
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
        async Task<Task<T>> Pause<T>(Func<Task<T>> start)
        {
            File.Delete(marker);
            File.WriteAllBytes(wait, []);
            var pending = start();
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            while (!File.Exists(marker)) await Task.Delay(10, limit.Token);
            return pending;
        }
        Task<Task<HttpResponseMessage>> StartPaused() => Pause(() => Recognize(second, 2));
        async Task<Task<IResult>> PauseService(Selection item)
        {
            var assigned = (await service.RequestsAsync(session, item.Id, default)).Single();
            return await Pause(() => service.TextAsync(session, new(assigned, item.ViewId), 2, true, new DefaultHttpContext()));
        }
        try
        {
            File.SetUnixFileMode(worker, UnixFileMode.UserRead | UnixFileMode.UserExecute);
#if SECPAL_ANDROID_WORK_QUALIFICATION
            using (var issuedEntry = vault.Find(target.Id)!)
            {
                var page = Path.Combine(root, "content", issuedEntry.SlotId.ToString("N"), "view", "2");
                // The USER peer opens once after the WORK grant and pins the
                // same decision through OCR, search, PDF and withdrawal.
                var confirmation = Proof(target.Id);
                Selection? selected = null;
                Send user = async (url, body, proof, origin, media, cookie, _) =>
                {
                    selected ??= await OpenAsync(client, new(target.Id, accepted.ViewId, confirmation));
                    return await post(url, body, proof, origin, media, cookie, selected.Binding);
                };
                await AndroidUseAsync(db, issued, target, accepted.ViewId, client, confirmation, user, page);
            }
#endif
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
            var replaced = await PauseService(second);
            await work.RevokeAsync();
            await work.GrantAsync(second.ViewId);
            File.Delete(wait);
            Check(StatusCode(await replaced) == 404 && !File.Exists(Path.Combine(Folder(second), "view", "ocr-2")),
                "same view and rights but a new decision during OCR: no publication");
            second = await OpenAsync(client, second);
            var late = await StartPaused();
            await work.RevokeAsync();
            File.Delete(wait);
            Check((await late).StatusCode == HttpStatusCode.NotFound && !File.Exists(Path.Combine(Folder(second), "view", "ocr-2")),
                "revoked during OCR: no publication");
            Check((await Pdf(second)).StatusCode == HttpStatusCode.NotFound &&
                (await Get(second, 1)).StatusCode == HttpStatusCode.NotFound &&
                (await Search("Grün", first, second)).StatusCode == HttpStatusCode.NotFound,
                "revoked: no export, cached text or aggregate");
            await work.GrantAsync(second.ViewId);
            second = await OpenAsync(client, second);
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
            var transient = await PauseService(second);
            await using (var change = db.Command("""
                UPDATE secpal.tenant_membership SET state = CASE WHEN state = 'active' THEN 'suspended' ELSE 'active' END
                WHERE tenant_id = $1 AND account_id = $2
                """, target.Tenant, target.Account))
            {
                await change.ExecuteNonQueryAsync();
                await change.ExecuteNonQueryAsync();
            }
            File.Delete(wait);
            Check(StatusCode(await transient) == 404, "no late result after brief suspension and regrant");
            list = await Read(await client.GetAsync(Documents));
            second = await OpenAsync(client, second with { Confirmation = Proof(second.Id) });
            first = await OpenAsync(client, first with { Confirmation = Proof(first.Id) });
            var concurrent = await StartPaused();
            await Erase(second);
            Check((await concurrent).StatusCode == HttpStatusCode.NotFound && !Directory.Exists(Folder(second)),
                "erase drains OCR, no late revival");
            File.Delete(wait);
            File.Delete(cache);
            Check((await Read(await Get(first, 1))).GetProperty("retry").GetBoolean(), "missing derivative after restore");
            Check((await Read(await Recognize(first))).GetProperty("words").GetArrayLength() == 2, "rebuild from raster");
            var oldCase = (await service.RequestsAsync(session, first.Id, default)).Single();
            File.Delete(Path.Combine(Folder(first), "view", "ocr-2"));
            var superseded = await PauseService(first);
            Check(StatusCode(await work.Tenants.WorkAsync(work.Staff, work.Member, null, true,
                w => w.AddQualificationEvidenceAsync(work.Employee, firstWork.Qualification, "new evidence"), default, work.Endpoint)) == 204,
                "different qualification evidence");
            File.Delete(wait);
            Check(StatusCode(await superseded) == 404 &&
                StatusCode(await service.UseAsync(session, oldCase, http)) == 404 && StatusCode(await firstWork.ReadAsync()) == 404,
                "replacement during OCR invalidates both use and personnel selection");
            Check(await service.EraseAsync(oldCase), "erase superseded case");
            Directory.CreateDirectory(Path.GetDirectoryName(cache)!);
            File.WriteAllBytes(cache, sealedText);
            Check((await Search("Grün", first)).StatusCode == HttpStatusCode.NotFound, "no hits after ciphertext replay");
            await service.SweepAsync();
            Check(!Directory.Exists(Folder(first)), "sweep removes replayed text");
#if SECPAL_ANDROID_WORK_QUALIFICATION
            await RehireAsync(db, issued, session, target);
#endif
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
