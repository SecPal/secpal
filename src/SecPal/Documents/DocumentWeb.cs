// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using SecPal.Identity;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Documents;

internal static class DocumentWeb
{
    private const int UploadLimit = DocumentLimits.OriginalBytes;
    private const int SearchLimit = 64 << 10;
    private sealed record SelectionProof(string Binding, Guid Attempt, Guid Epoch);
    private sealed record SearchDocument(Guid Id, Guid ViewId, string Confirmation);
    private sealed record SearchRequest(string? Query, SearchDocument[] Documents);

    internal static void AddPersonalDocuments(this WebApplicationBuilder builder, IdentitySettings? identity,
        IDocumentConverter converter, TimeProvider? clock = null)
    {
        var config = builder.Configuration;
        var directory = config["SECPAL_DOCUMENT_DIRECTORY"];
        var keyPath = config["SECPAL_DOCUMENT_KEY_FILE"];
        if (directory is null && keyPath is null)
            return;
        if (identity is null || string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(keyPath))
            throw DocumentVault.InvalidConfiguration();

        builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
        var services = builder.Services;
        var webRoot = builder.Environment.WebRootPath;
        var guard = config["SECPAL_GUARD_ATTACHMENT_DIRECTORY"];
        services.AddSingleton(_ => DocumentVault.Open(directory, keyPath, webRoot, identity, guard));
        services.AddSingleton(provider => new PersonalDocuments(provider.GetRequiredService<NpgsqlDataSource>(),
            provider.GetRequiredService<IdentityProcess>(), provider.GetRequiredService<IdentitySettings>().Origin,
            provider.GetRequiredService<DocumentStorage>(), converter, clock ?? TimeProvider.System,
            provider.GetRequiredService<ILogger<PersonalDocuments>>(), lifetime: provider.GetRequiredService<IHostApplicationLifetime>()));
        services.AddHostedService(provider => provider.GetRequiredService<PersonalDocuments>());
    }

    internal static async Task MapPersonalDocumentsAsync(this WebApplication app, IdentitySettings settings)
    {
        if (app.Services.GetService<PersonalDocuments>() is not { } service)
            return;
        await service.SweepAsync();
        var protector = app.Services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("SecPal.Documents.Confirm.v2").ToTimeLimitedDataProtector();
        var receipts = app.Services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("SecPal.Documents.ReviewPage.v2").ToTimeLimitedDataProtector();
        var uploads = new SemaphoreSlim(2);
        var group = app.MapGroup("/api/identity/documents")
            .RequireAuthorization().RequireRateLimiting("identity-management").ExcludeFromDescription();
        group.AddEndpointFilter(async (invocation, next) =>
        {
            var http = invocation.HttpContext;
            http.Response.Headers.CacheControl = "no-store";
            // Do not let antiforgery fall back to a multipart form reader.
            if (http.Request.HasFormContentType)
                return Results.StatusCode(415);
            try { return await next(invocation); }
            catch (Exception ex) when (ex is NpgsqlException or IOException or CryptographicException
                or UnauthorizedAccessException or OperationCanceledException or InvalidDataException or JsonException)
            {
                if (http.Response.HasStarted)
                {
                    http.Abort();
                    return Results.Empty;
                }
                return Results.StatusCode(503);
            }
        });

        group.MapGet("", async Task<IResult> (HttpContext http) =>
        {
            if (ReadManagedSession(http) is not { } session)
                return Results.Unauthorized();
            var list = new List<DocumentDescription>();
            foreach (var target in await service.RequestsAsync(session, null, http.RequestAborted))
            {
                if (await Describe(session, target, http.RequestAborted) is { } description)
                    list.Add(description);
            }
            return Results.Ok(list);
        });

        group.MapGet("/{id:guid}", (HttpContext http, Guid id) =>
            WithCase(http, id, async (session, target) =>
            {
                var description = await Describe(session, target, http.RequestAborted);
                if (description is null) return Results.NotFound();
                if (http.Request.Headers.TryGetValue("X-Document-Confirmation", out var proof) &&
                    (proof.Count != 1 || !Matches(Confirm(session, target, proof[0]!, description.ReviewId), description)))
                    return Results.Conflict();
                return Results.Ok(description);
            }));

        group.MapGet("/{id:guid}/pages/{page:int}", (HttpContext http, Guid id, int page) =>
            WithCase(http, id, async (session, target) => await service.WritePageAsync(session, target, page, http)
                ? Results.Empty : Results.NotFound()));

        var writes = ProtectWrites(group.MapGroup(""), settings);
        const string review = "/{id:guid}/review/{view:guid}";
        group.MapGet(review + "/pages/{page:int}", (HttpContext http, Guid id, Guid view, int page) =>
            WithReview(http, id, view, async (session, target, proof) =>
                await service.WritePageAsync(session, target, page, http, view, proof, () =>
                    receipts.Protect(PageBinding(session, target, view, proof, page), TimeSpan.FromMinutes(10)))
                    ? Results.Empty : Results.NotFound()));

        writes.MapPost(review + "/discard", (HttpContext http, Guid id, Guid view) =>
            WithReview(http, id, view, async (session, target, proof) =>
                await Outcome(session, target, await service.DecideAsync(session, target, view, false,
                    proof, 0, http.RequestAborted), http.RequestAborted)));

        writes.MapPost(review + "/readable", (HttpContext http, Guid id, Guid view) =>
            WithReview(http, id, view, async (session, target, proof) =>
            {
                var request = http.Request;
                if (!request.HasJsonContentType() || request.Headers.ContentEncoding.Count != 0)
                    return Results.StatusCode(415);
                if (request.ContentLength is not (>= 1 and <= SearchLimit)) return Results.BadRequest();
                string[]? pages;
                try { pages = await request.ReadFromJsonAsync<string[]>(http.RequestAborted); }
                catch (JsonException) { return Results.BadRequest(); }
                if (pages is not { Length: >= 1 and <= DocumentLimits.Pages } || pages.Any(string.IsNullOrEmpty))
                    return Results.BadRequest();
                try
                {
                    for (var i = 0; i < pages.Length; i++)
                    {
                        if (receipts.Unprotect(pages[i], out var expires) != PageBinding(session, target, view, proof, i + 1))
                            return Results.Conflict();
                        if (expires < proof.Expires) proof = proof with { Expires = expires };
                    }
                }
                catch (CryptographicException) { return Results.Conflict(); }
                var state = await service.DecideAsync(session, target, view, true, proof, pages.Length, http.RequestAborted);
                return await Outcome(session, target, state, http.RequestAborted);
            }, body: true)).WithMetadata(new RequestSizeLimitAttribute(SearchLimit));

        writes.MapPost("/{id:guid}/submit", (HttpContext http, Guid id) =>
            WithCase(http, id, async (session, target) =>
            {
                var request = http.Request;
                if (!string.Equals(request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase)
                    || request.Headers.ContentEncoding.Count != 0)
                    return Results.StatusCode(415);
                if (request.ContentLength is not long length || length < 1)
                    return Results.BadRequest();
                if (length > UploadLimit)
                    return Results.StatusCode(413);
                var proof = request.Headers["X-Document-Confirmation"];
                if (proof.Count != 1) return Results.Conflict();
                var description = await Describe(session, target, http.RequestAborted);
                if (description is null) return Results.NotFound();
                var selection = Confirm(session, target, proof[0]!);
                if (!Matches(selection, description))
                    return Results.Conflict();
                if (!await uploads.WaitAsync(0, http.RequestAborted))
                    return Results.StatusCode(429);
                var bytes = new byte[length];
                try
                {
                    await request.Body.ReadExactlyAsync(bytes, http.RequestAborted);
                    var state = await service.SubmitAsync(session, target, bytes, http.RequestAborted, description.Attempt, selection);
                    return await Outcome(session, target, state, http.RequestAborted);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                    uploads.Release();
                }
            })).WithMetadata(new RequestSizeLimitAttribute(UploadLimit));

        writes.MapPost("/{id:guid}/resume", (HttpContext http, Guid id) =>
            WithCase(http, id, async (session, target) =>
            {
                if (http.Request.ContentLength is > 0 || http.Request.Headers.TransferEncoding.Count != 0)
                    return Results.BadRequest();
                var header = http.Request.Headers["X-Document-Confirmation"];
                if (header.Count != 1 || Confirm(session, target, header[0]!) is not { } proof)
                    return Results.Conflict();
                var state = await service.ResumeAsync(session, target, http.RequestAborted, proof);
                return await Outcome(session, target, state, http.RequestAborted);
            }));

        const string use = "/{id:guid}/use";
        const string text = use + "/{viewId:guid}/pages/{page:int}";
        group.MapGet(use, (HttpContext http, Guid id) =>
            WithConfirmation(http, id, (session, target, proof) => service.UseAsync(session, target, http, proof)));
        group.MapGet(text, (HttpContext http, Guid id, Guid viewId, int page) =>
            WithConfirmation(http, id, (session, target, proof) => service.TextAsync(session, new(target, viewId, proof), page, false, http)));
        writes.MapPost(text, (HttpContext http, Guid id, Guid viewId, int page) =>
            WithConfirmation(http, id, (session, target, proof) => service.TextAsync(session, new(target, viewId, proof), page, true, http)));
        writes.MapPost(use + "/{viewId:guid}/pdf", (HttpContext http, Guid id, Guid viewId) =>
            WithConfirmation(http, id, (session, target, proof) => service.PdfAsync(session, new(target, viewId, proof), http)));
        writes.MapPost("/search", async Task<IResult> (HttpContext http) => await Search(http, checkOnly: false))
            .WithMetadata(new RequestSizeLimitAttribute(SearchLimit));
        writes.MapPost("/search/check", async Task<IResult> (HttpContext http) => await Search(http, checkOnly: true))
            .WithMetadata(new RequestSizeLimitAttribute(SearchLimit));

        async Task<IResult> Search(HttpContext http, bool checkOnly)
        {
            if (ReadManagedSession(http) is not { } session) return Results.Unauthorized();
            var request = http.Request;
            if (!request.HasJsonContentType() || request.Headers.ContentEncoding.Count != 0)
                return Results.StatusCode(415);
            if (request.ContentLength is not long length || length < 1) return Results.BadRequest();
            if (length > SearchLimit) return Results.StatusCode(413);
            SearchRequest? search;
            try { search = await JsonSerializer.DeserializeAsync<SearchRequest>(request.Body, JsonSerializerOptions.Web, http.RequestAborted); }
            catch (JsonException) { return Results.BadRequest(); }
            if (search?.Documents is not { Length: >= 1 and <= 16 } ||
                (checkOnly ? search.Query is not null : string.IsNullOrWhiteSpace(search.Query) || search.Query.Length > 128) ||
                search.Documents.Any(d => d is null || string.IsNullOrEmpty(d.Confirmation)) ||
                search.Documents.DistinctBy(d => d.Id).Count() != search.Documents.Length)
                return Results.BadRequest();
            var selection = new List<DocumentSelection>();
            foreach (var document in search.Documents)
            {
                if (await service.RequestsAsync(session, document.Id, http.RequestAborted) is not [var target])
                    return Results.NotFound();
                if (Confirm(session, target, document.Confirmation) is not { } proof) return Results.Conflict();
                selection.Add(new(target, document.ViewId, proof));
            }
            return checkOnly
                ? await service.CheckSearchAsync(session, selection.ToArray(), http)
                : await service.SearchAsync(session, selection.ToArray(), search.Query!, http);
        }

        Task<IResult> WithReview(HttpContext http, Guid id, Guid view,
            Func<ManagedSession, DocumentCase, DocumentProof, Task<IResult>> action, bool body = false) =>
            WithCase(http, id, (session, target) =>
            {
                if (!body && (http.Request.ContentLength is > 0 || http.Request.Headers.TransferEncoding.Count != 0))
                    return Task.FromResult(Results.BadRequest());
                var header = http.Request.Headers["X-Document-Confirmation"];
                return header.Count == 1 && Confirm(session, target, header[0]!, view) is { } proof
                    ? action(session, target, proof) : Task.FromResult(Results.Conflict());
            });

        Task<IResult> WithConfirmation(HttpContext http, Guid id, Func<ManagedSession, DocumentCase, DocumentProof, Task<IResult>> action) =>
            WithCase(http, id, (session, target) =>
            {
                if (http.Request.ContentLength is > 0 || http.Request.Headers.TransferEncoding.Count != 0)
                    return Task.FromResult(Results.BadRequest());
                var header = http.Request.Headers["X-Document-Confirmation"];
                return header.Count == 1 && Confirm(session, target, header[0]!) is { } proof
                    ? action(session, target, proof) : Task.FromResult(Results.Conflict());
            });

        async Task<IResult> WithCase(HttpContext http, Guid id, Func<ManagedSession, DocumentCase, Task<IResult>> action)
        {
            if (ReadManagedSession(http) is not { } session)
                return Results.Unauthorized();
            return await service.RequestsAsync(session, id, http.RequestAborted) is [var target]
                ? await action(session, target) : Results.NotFound();
        }

        Task<DocumentDescription?> Describe(ManagedSession session, DocumentCase target, CancellationToken token) =>
            service.DescribeAsync(session, target, (attempt, view, epoch) =>
                protector.Protect(JsonSerializer.Serialize(new SelectionProof(Binding(session, target, view), attempt, epoch)),
                    TimeSpan.FromMinutes(10)), token);

        async Task<IResult> Outcome(ManagedSession session, DocumentCase target, DocumentStatus state, CancellationToken token)
        {
            if (state == DocumentStatus.Busy)
                return Results.StatusCode(429);
            if (await Describe(session, target, token) is not { } description)
                return Results.NotFound();
            if (state == DocumentStatus.Rejected)
                return Results.UnprocessableEntity();
            return state == DocumentStatus.Unavailable ? Results.Conflict() : Results.Ok(description);
        }

        static string PageBinding(ManagedSession session, DocumentCase target, Guid view, DocumentProof proof, int page) =>
            FormattableString.Invariant($"{Binding(session, target, view)}:{proof.Attempt:N}:{proof.Epoch:N}:{page}");

        static bool Matches(DocumentProof? proof, DocumentDescription item) =>
            proof is not null && proof.Attempt == item.Attempt && proof.Epoch == item.Epoch;

        DocumentProof? Confirm(ManagedSession session, DocumentCase target, string proof, Guid? view = null)
        {
            try
            {
                var issued = JsonSerializer.Deserialize<SelectionProof>(protector.Unprotect(proof, out var expires));
                return issued?.Binding == Binding(session, target, view)
                    ? new(issued.Attempt, issued.Epoch, expires) : null;
            }
            catch (CryptographicException) { return null; }
        }

        static string Binding(ManagedSession session, DocumentCase target, Guid? view = null) =>
            Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { session.Hash, target, view })));
    }
}
