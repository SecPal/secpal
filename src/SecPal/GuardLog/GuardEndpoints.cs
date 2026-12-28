// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
using SecPal.GuardLog;

namespace SecPal.Tenants;

internal static partial class TenantEndpoints
{
    internal delegate Task<IResult> GuardWork(HttpContext http, TenantStore store, Guid membershipId, Func<TenantWork, Task<IResult>> action);

    internal static void MapGuardLog(RouteGroupBuilder work, RouteGroupBuilder writes, GuardWork run, bool describe)
    {
        var site = work.MapGroup("/sites/{site:guid}/guard-log");
        var write = writes.MapGroup("/sites/{site:guid}/guard-log");
        GuardConstraints(site, describe);
        GuardConstraints(write, describe);
        MapEquipment(site, write, run, describe);
        MapDuty(write, run);
        site.MapGet("/setup", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentStorage storage, Guid membershipId, Guid site) =>
            run(http, store, membershipId, scope => scope.GuardSetupAsync(site, storage))).Produces<GuardSetup>();
        if (describe)
        {
            site.MapGet("/amendment-holds", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
                run(http, store, membershipId, scope => scope.AmendmentHoldsAsync(site, null))).Produces<PrivateCase[]>();
            write.MapPost("/amendment-holds", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, PrivateDecision input) =>
                run(http, store, membershipId, scope => scope.AmendmentHoldsAsync(site, input))).Produces(204);
            site.MapGet("/private-custody", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
                run(http, store, membershipId, scope => scope.PrivateCasesAsync(site, null))).Produces<PrivateCase[]>();
            write.MapPost("/private-custody", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, PrivateDecision input) =>
                run(http, store, membershipId, scope => scope.PrivateCasesAsync(site, input))).Produces(204);
            write.MapPost("/offline-recovery", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardOfflineRecoveryInput input) =>
                run(http, store, membershipId, scope => scope.ApproveOfflineGuardRecoveryAsync(site, input))).Produces<GuardOfflineRecoveryApproval>();
            site.MapGet("/offline-review", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site,
                bool resolved = false, int offset = 0) =>
                run(http, store, membershipId, scope => scope.ListOfflineGuardReviewsAsync(site, resolved, offset)))
                .Produces<GuardOfflineReviewPage>();
            site.MapGet("/offline-review/{entry:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, Guid entry) =>
                run(http, store, membershipId, scope => scope.ReadOfflineGuardReviewAsync(site, entry))).Produces<GuardOfflineReviewDetail>();
            write.MapPost("/offline-review/{entry:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site,
                Guid entry, GuardOfflineReviewInput input, [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage) =>
                run(http, store, membershipId, scope => scope.DecideOfflineGuardReviewAsync(site, entry, input, protection, storage))).Produces<GuardReceipt>();
        }
        write.MapPost("/books", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardBookInput input) =>
            run(http, store, membershipId, scope => scope.SaveGuardBookAsync(site, null, input))).Produces(204);
        write.MapPost("/books/{book:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, Guid book, GuardBookInput input) =>
            run(http, store, membershipId, scope => scope.SaveGuardBookAsync(site, book, input))).Produces(204);
        write.MapPost("/templates", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardTemplateInput input) =>
            run(http, store, membershipId, scope => scope.SaveGuardTemplateAsync(site, input))).Produces<TenantReference>(201);
        site.MapGet("/routes", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
            run(http, store, membershipId, scope => scope.GuardRoutesAsync(site))).Produces<GuardRouteDirectory>();
        write.MapPost("/routes", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardRouteInput input) =>
            run(http, store, membershipId, scope => scope.SaveGuardRoutesAsync(site, input))).Produces(204);
        site.MapGet("/retention", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
            run(http, store, membershipId, scope => scope.GuardRetentionRulesAsync(site, null))).Produces<GuardRetentionRules>();
        write.MapPost("/retention", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardRetentionRule input) =>
            run(http, store, membershipId, scope => scope.GuardRetentionRulesAsync(site, input))).Produces(204);
        write.MapPost("/entries", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardRecord input) =>
            run(http, store, membershipId, scope => scope.RecordGuardEntryAsync(site, input))).Produces<GuardReceipt>(201).Produces<GuardReceipt>();
        write.MapPost("/query", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardQuery input) =>
            run(http, store, membershipId, scope => scope.GuardEntriesAsync(site, input))).Produces<GuardPage>();
        write.MapPost("/change", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardChangeTarget input) =>
            run(http, store, membershipId, scope => input.Change is null ? Task.FromResult(Results.BadRequest())
                : scope.ChangeGuardEntryAsync(site, input.EntryId, input.Change))).Produces<GuardReceipt>();
        write.MapPost("/matter-access", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardMatterAccess input) =>
            run(http, store, membershipId, scope => scope.CheckGuardMatterAsync(site, input.EntryId, input.Confidential))).Produces(204);
        write.MapPost("/history", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardHistoryTarget input) =>
            run(http, store, membershipId, scope => scope.GuardHistoryAsync(site, input.EntryId, input.Version, false))).Produces<GuardHistoryPage>();
        write.MapPost("/proof-access", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardHistoryTarget input) =>
            run(http, store, membershipId, scope => scope.GuardHistoryAsync(site, input.EntryId, input.Version, true, checkOnly: true))).Produces(204);
        write.MapPost("/proof", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, GuardHistoryTarget input) =>
            run(http, store, membershipId, scope => scope.GuardHistoryAsync(site, input.EntryId, input.Version, true))).Produces<GuardProof>();
        write.MapPost("/entries-with-attachments", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            Guid membershipId, Guid site, GuardRecordAttachments input) =>
            WithGuardUploads(input.Attachments, check => input.Record is null ? Task.FromResult(Results.BadRequest())
                : run(http, store, membershipId, scope => scope.WithUploads(check).RecordGuardEntryAsync(site, input.Record, input.Attachments, protection, storage))))
            .WithMetadata(new RequestSizeLimitAttribute(GuardAttachmentLimits.UploadBytes)).RequireRateLimiting("guard-attachments")
            .Produces<GuardReceipt>(201).Produces<GuardReceipt>();
        write.MapPost("/supplement-with-attachments", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            Guid membershipId, Guid site, GuardSupplementAttachments input) =>
            WithGuardUploads(input.Attachments, check => input.Change is null ? Task.FromResult(Results.BadRequest())
                : run(http, store, membershipId, scope => scope.WithUploads(check).ChangeGuardEntryAsync(site, input.EntryId, input.Change, input.Attachments, protection, storage))))
            .WithMetadata(new RequestSizeLimitAttribute(GuardAttachmentLimits.UploadBytes)).RequireRateLimiting("guard-attachments")
            .Produces<GuardReceipt>();
        write.MapPost("/attachment", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            Guid membershipId, Guid site, GuardAttachmentTarget input) =>
            run(http, store, membershipId, scope => scope.ReadGuardAttachmentAsync(site, input, protection, storage, checkOnly: false)))
            .RequireRateLimiting("guard-attachments").Produces<GuardAttachmentContent>();
        write.MapPost("/attachment-page", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            Guid membershipId, Guid site, GuardAttachmentPageTarget input) =>
            GuardPageAsync(input, target => run(http, store, membershipId,
                scope => scope.ReadGuardAttachmentAsync(site, target, protection, storage, checkOnly: false)),
                http.RequestAborted))
            .RequireRateLimiting("guard-attachments").Produces<GuardAttachmentPage>();
        write.MapPost("/attachment-access", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            Guid membershipId, Guid site, GuardAttachmentTarget input) =>
            run(http, store, membershipId, scope => scope.ReadGuardAttachmentAsync(site, input, protection, storage, checkOnly: true)))
            .RequireRateLimiting("guard-attachments").Produces(204);

        var company = work.MapGroup("/guard-log");
        var companyWrite = writes.MapGroup("/guard-log");
        GuardConstraints(company, describe);
        GuardConstraints(companyWrite, describe);
        company.MapGet("/templates", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            run(http, store, membershipId, scope => scope.GuardCatalogAsync())).Produces<GuardCatalog>();
        companyWrite.MapPost("/templates", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, GuardTemplateInput input) =>
            run(http, store, membershipId, scope => scope.SaveGuardTemplateAsync(null, input))).Produces<TenantReference>(201);
        company.MapGet("/retention", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            run(http, store, membershipId, scope => scope.GuardRetentionRulesAsync(null, null))).Produces<GuardRetentionRules>();
        companyWrite.MapPost("/retention", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, GuardRetentionRule input) =>
            run(http, store, membershipId, scope => scope.GuardRetentionRulesAsync(null, input))).Produces(204);
    }

    internal static async Task<IResult> GuardPageAsync(GuardAttachmentPageTarget input,
        Func<GuardAttachmentTarget, Task<IResult>> read,
        CancellationToken token)
    {
        if (input.Page is < 1 or > GuardPageProcessor.MaxPages) return Results.BadRequest();

        var target = new GuardAttachmentTarget(input.EntryId, input.Version, input.AttachmentId, input.OfflineReview);
        var first = await read(target);
        if (first is not IValueHttpResult { Value: GuardAttachmentContent content }) return first;

        GuardPageProcessor.Outcome outcome;
        try
        {
            if (content.Original is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            outcome = await GuardPageProcessor.ProcessAsync(content.Type, content.Bytes, input.Page, validateOnly: false, token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content.Bytes);
        }

        // Re-enter the full session, endpoint, tenant and visibility checks.
        // Re-open and authenticate the same original, even for an invalid page.
        var page = outcome.Page;
        try
        {
            token.ThrowIfCancellationRequested();
            var fresh = await read(target);
            if (fresh is not IValueHttpResult { Value: GuardAttachmentContent verified }) return fresh;
            CryptographicOperations.ZeroMemory(verified.Bytes);
            if (verified.Original != content.Original) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            if (page is null) return Results.StatusCode(outcome.Invalid ? 422 : 503);
            token.ThrowIfCancellationRequested();
            var response = Results.Ok(page);
            page = null;
            return response;
        }
        finally
        {
            if (page is not null) CryptographicOperations.ZeroMemory(page.Bytes);
        }
    }

    private static async Task<IResult> WithGuardUploads(GuardAttachmentInput[]? files, Func<TenantWork.GuardUploadCheck?, Task<IResult>> run)
    {
        if (files is null)
        {
            return Results.BadRequest();
        }
        try
        {
            return await TenantWork.WithGuardValidationAsync(run);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        finally
        {
            foreach (var file in files)
            {
                if (file?.Bytes is { } bytes)
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
        }
    }

    private static void GuardConstraints(RouteGroupBuilder group, bool describe)
    {
        if (!describe)
        {
            group.ExcludeFromDescription();
        }

        group.WithMetadata(new RequestSizeLimitAttribute(262144));
        group.AddEndpointFilter(async (invocation, next) =>
        {
            invocation.HttpContext.Response.Headers.CacheControl = "no-store";
            return await next(invocation);
        });
    }

    private sealed record GuardChangeTarget(Guid EntryId, GuardChange Change);
    private sealed record GuardMatterAccess(Guid EntryId, bool Confidential);
    private sealed record GuardHistoryTarget(Guid EntryId, Guid? Version = null);
}
