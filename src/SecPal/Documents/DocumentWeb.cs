// SPDX-FileCopyrightText: 2026 SecPal Contributors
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
    private sealed record SearchDocument(Guid Id, Guid ViewId, string Confirmation);
    private sealed record SearchRequest(string Query, SearchDocument[] Documents);

    internal static void AddPersonalDocuments(this IServiceCollection services, IConfiguration config,
        IDocumentConverter converter)
    {
        if (config["SECPAL_DOCUMENT_QUALIFICATION_DIRECTORY"] is not { Length: > 0 } directory ||
            config["SECPAL_DOCUMENT_QUALIFICATION_KEY_FILE"] is not { Length: > 0 } keyPath)
            return;
        if (!Path.IsPathFullyQualified(directory) || !Path.IsPathFullyQualified(keyPath))
            throw new InvalidOperationException("Document qualification needs absolute storage paths.");

        services.AddSingleton(_ =>
        {
            var key = File.ReadAllBytes(keyPath);
            try
            {
                return new DocumentStorage(Path.Combine(directory, "control"), Path.Combine(directory, "content"), key);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        });
        services.AddSingleton(provider => new PersonalDocuments(provider.GetRequiredService<NpgsqlDataSource>(),
            provider.GetRequiredService<IdentityProcess>(), provider.GetRequiredService<IdentitySettings>().Origin,
            provider.GetRequiredService<DocumentStorage>(), converter, TimeProvider.System,
            provider.GetRequiredService<ILogger<PersonalDocuments>>()));
        services.AddHostedService(provider => provider.GetRequiredService<PersonalDocuments>());
    }

    internal static async Task MapPersonalDocumentsAsync(this WebApplication app, IdentitySettings settings)
    {
        if (app.Services.GetService<PersonalDocuments>() is not { } service)
            return;
        await service.SweepAsync();
        var protector = app.Services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("SecPal.Documents.Confirm.v1").ToTimeLimitedDataProtector();
        var receipts = app.Services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("SecPal.Documents.ReviewPage.v1").ToTimeLimitedDataProtector();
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
                    (proof.Count != 1 || !Confirmed(session, target, proof[0]!, description.Attempt, description.ReviewId)))
                    return Results.Conflict();
                return Results.Ok(description);
            }));

        group.MapGet("/{id:guid}/pages/{page:int}", (HttpContext http, Guid id, int page) =>
            WithCase(http, id, async (session, target) => await service.WritePageAsync(session, target, page, http)
                ? Results.Empty : Results.NotFound()));

        var writes = ProtectWrites(group.MapGroup(""), settings);
        const string review = "/{id:guid}/review/{view:guid}";
        group.MapGet(review + "/pages/{page:int}", (HttpContext http, Guid id, Guid view, int page) =>
            WithConfirmation(http, id, async (session, target) =>
                await service.WritePageAsync(session, target, page, http, view, () =>
                    receipts.Protect(PageBinding(session, target, view, page), TimeSpan.FromMinutes(10)))
                    ? Results.Empty : Results.NotFound(), view));

        writes.MapPost(review + "/discard", (HttpContext http, Guid id, Guid view) =>
            WithConfirmation(http, id, async (session, target) =>
                await Outcome(session, target, await service.DecideAsync(session, target, view, false,
                    _ => false, http.RequestAborted), http.RequestAborted), view));

        writes.MapPost(review + "/readable", (HttpContext http, Guid id, Guid view) =>
            WithCase(http, id, async (session, target) =>
            {
                var request = http.Request;
                var proof = request.Headers["X-Document-Confirmation"];
                if (proof.Count != 1 || !Confirmed(session, target, proof[0]!, view: view))
                    return Results.Conflict();
                if (!request.HasJsonContentType() || request.Headers.ContentEncoding.Count != 0)
                    return Results.StatusCode(415);
                if (request.ContentLength is not (>= 1 and <= SearchLimit)) return Results.BadRequest();
                string[]? pages;
                try { pages = await request.ReadFromJsonAsync<string[]>(http.RequestAborted); }
                catch (JsonException) { return Results.BadRequest(); }
                if (pages is not { Length: >= 1 and <= DocumentLimits.Pages } || pages.Any(string.IsNullOrEmpty))
                    return Results.BadRequest();
                bool Shown(int count)
                {
                    if (pages.Length != count) return false;
                    try
                    {
                        for (var i = 0; i < count; i++)
                            if (receipts.Unprotect(pages[i], out _) != PageBinding(session, target, view, i + 1))
                                return false;
                        return true;
                    }
                    catch (CryptographicException) { return false; }
                }
                var state = await service.DecideAsync(session, target, view, true, Shown, http.RequestAborted);
                return await Outcome(session, target, state, http.RequestAborted);
            })).WithMetadata(new RequestSizeLimitAttribute(SearchLimit));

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
                if (!Confirmed(session, target, proof[0]!, description.Attempt))
                    return Results.Conflict();
                if (!await uploads.WaitAsync(0, http.RequestAborted))
                    return Results.StatusCode(429);
                var bytes = new byte[length];
                try
                {
                    await request.Body.ReadExactlyAsync(bytes, http.RequestAborted);
                    var state = await service.SubmitAsync(session, target, bytes, http.RequestAborted, description.Attempt);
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
                var state = await service.ResumeAsync(session, target, http.RequestAborted);
                return await Outcome(session, target, state, http.RequestAborted);
            }));

        const string use = "/{id:guid}/use";
        const string text = use + "/{viewId:guid}/pages/{page:int}";
        group.MapGet(use, (HttpContext http, Guid id) =>
            WithConfirmation(http, id, (session, target) => service.UseAsync(session, target, http)));
        group.MapGet(text, (HttpContext http, Guid id, Guid viewId, int page) =>
            WithConfirmation(http, id, (session, target) => service.TextAsync(session, new(target, viewId), page, false, http)));
        writes.MapPost(text, (HttpContext http, Guid id, Guid viewId, int page) =>
            WithConfirmation(http, id, (session, target) => service.TextAsync(session, new(target, viewId), page, true, http)));
        writes.MapPost(use + "/{viewId:guid}/pdf", (HttpContext http, Guid id, Guid viewId) =>
            WithConfirmation(http, id, (session, target) => service.PdfAsync(session, new(target, viewId), http)));
        writes.MapPost("/search", async Task<IResult> (HttpContext http) =>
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
            if (search?.Documents is not { Length: >= 1 and <= 16 } || string.IsNullOrWhiteSpace(search.Query) ||
                search.Query.Length > 128 || search.Documents.Any(d => d is null || string.IsNullOrEmpty(d.Confirmation)) ||
                search.Documents.DistinctBy(d => d.Id).Count() != search.Documents.Length)
                return Results.BadRequest();
            var selection = new List<DocumentSelection>();
            foreach (var document in search.Documents)
            {
                if (await service.RequestsAsync(session, document.Id, http.RequestAborted) is not [var target])
                    return Results.NotFound();
                if (!Confirmed(session, target, document.Confirmation)) return Results.Conflict();
                selection.Add(new(target, document.ViewId));
            }
            return await service.SearchAsync(session, selection.ToArray(), search.Query, http);
        }).WithMetadata(new RequestSizeLimitAttribute(SearchLimit));

        Task<IResult> WithConfirmation(HttpContext http, Guid id, Func<ManagedSession, DocumentCase, Task<IResult>> action,
            Guid? view = null) =>
            WithCase(http, id, (session, target) =>
            {
                if (http.Request.ContentLength is > 0 || http.Request.Headers.TransferEncoding.Count != 0)
                    return Task.FromResult(Results.BadRequest());
                var proof = http.Request.Headers["X-Document-Confirmation"];
                return proof.Count == 1 && Confirmed(session, target, proof[0]!, view: view)
                    ? action(session, target) : Task.FromResult(Results.Conflict());
            });

        async Task<IResult> WithCase(HttpContext http, Guid id, Func<ManagedSession, DocumentCase, Task<IResult>> action)
        {
            if (ReadManagedSession(http) is not { } session)
                return Results.Unauthorized();
            return await service.RequestsAsync(session, id, http.RequestAborted) is [var target]
                ? await action(session, target) : Results.NotFound();
        }

        Task<DocumentDescription?> Describe(ManagedSession session, DocumentCase target, CancellationToken token) =>
            service.DescribeAsync(session, target, (attempt, view) =>
                protector.Protect(Binding(session, target, view) + attempt.ToString("N"), TimeSpan.FromMinutes(10)), token);

        async Task<IResult> Outcome(ManagedSession session, DocumentCase target, DocumentStatus state, CancellationToken token)
        {
            if (state == DocumentStatus.Busy)
                return Results.StatusCode(429);
            if (state == DocumentStatus.Rejected)
                return Results.UnprocessableEntity();
            if (await Describe(session, target, token) is not { } description)
                return Results.NotFound();
            return state == DocumentStatus.Unavailable ? Results.Conflict() : Results.Ok(description);
        }

        static string PageBinding(ManagedSession session, DocumentCase target, Guid view, int page) =>
            FormattableString.Invariant($"{Binding(session, target)}:{view:N}:{page}");

        bool Confirmed(ManagedSession session, DocumentCase target, string proof, Guid? attempt = null, Guid? view = null)
        {
            try
            {
                var binding = protector.Unprotect(proof, out _);
                var expected = Binding(session, target, view);
                return binding.StartsWith(expected, StringComparison.Ordinal) &&
                    Guid.TryParseExact(binding.AsSpan(expected.Length), "N", out var issued) &&
                    (attempt is null || issued == attempt);
            }
            catch (CryptographicException) { return false; }
        }

        static string Binding(ManagedSession session, DocumentCase target, Guid? view = null) =>
            Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { session.Hash, target, view })));
    }
}
