// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Work;

internal static class WorkMandates
{
    private sealed record Completion(string Ticket);
    private sealed record Approval(MandateReview Request, JsonElement Assertion);

    private static RouteGroupBuilder Protect(RouteGroupBuilder group)
    {
        group.ExcludeFromDescription();
        group.AddEndpointFilter(async (invocation, next) =>
        {
            invocation.HttpContext.Response.Headers.CacheControl = "no-store";
            try { return await next(invocation); }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                return Results.Conflict();
            }
            catch (Exception ex) when (ex is NpgsqlException or Fido2MetadataException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        return group;
    }

    // Only called below the certificate-bound WorkOAuth filter.
    internal static void MapAndroid(RouteGroupBuilder api)
    {
        var group = Protect(api.MapGroup("/tenants/{membership:guid}/qualification-mandates"))
            .WithMetadata(new RequestSizeLimitAttribute(65536));
        foreach (var kind in new[] { "members", "units", null })
        {
            group.MapGet(kind is null ? "" : "/" + kind,
                (HttpContext http, Guid membership, Guid? after, TenantHardware hardware, CancellationToken token) =>
                {
                    var (session, actor) = Current(http, membership);
                    return hardware.ListMandatesAsync(session, actor, kind, after, token);
                });
        }

        group.MapPost("/preview", async (HttpContext http, Guid membership, MandateTarget target,
            TenantHardware hardware, CancellationToken token) =>
        {
            if (!target.Valid || target.MemberId == membership) return Results.BadRequest();
            var (session, actor) = Current(http, membership);
            return await hardware.PreviewMandateAsync(session, actor, Guid.NewGuid(), target, token) is { } draft
                ? Results.Ok(draft) : TenantStore.Denied("target");
        });
        group.MapPost("/options", async (HttpContext http, Guid membership, MandateAction request,
            TenantHardware hardware, SessionStore store, CancellationToken token) =>
        {
            if (!request.ValidFor(membership)) return Results.BadRequest();
            var (session, actor) = Current(http, membership);
            var change = new MandateChange(actor, request);
            if (!await hardware.MatchesMandateAsync(session, change, token)) return Results.Conflict();
            return await hardware.BeginAuthorityAsync(session, change.Purpose(), change, false, token) is { } options &&
                await WorkMandateProof.BeginAsync(store, session, change, options, token) is { } handoff
                ? Results.Ok(handoff) : TenantStore.Denied("hardware");
        });
        group.MapPost("/verify", async (HttpContext http, Guid membership, Completion request,
            TenantHardware hardware, SessionStore store, CancellationToken token) =>
        {
            var (session, actor) = Current(http, membership);
            if (await WorkMandateProof.TakeAsync(store, request.Ticket, session, actor, token) is not { } proof)
                return Results.Conflict();

            return await hardware.ChangeMandateAsync(session, proof.Change,
                ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion), token) is { } receipt
                ? Results.Ok(new { receipt.RequestId, receipt.Fingerprint }) : TenantStore.Denied("mandate");
        });
    }

    private static (ManagedSession Session, MandateActor Actor) Current(HttpContext http, Guid membership)
    {
        var work = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
        return (work.Session, new(work.Endpoint.Id, membership));
    }

    internal static void MapBrowser(WebApplication app, IdentitySettings settings)
    {
        var bridge = ProtectWrites(Protect(app.MapGroup("/api/identity/work-mandate")
            .AllowAnonymous().RequireRateLimiting("identity-login")), settings);
        bridge.MapPost("/options", WorkMandateProof.OptionsAsync);
        bridge.MapPost("/verify", WorkMandateProof.ReturnAsync);

        var installation = ProtectWrites(Protect(app.MapGroup("/api/identity/tenant-establishment/qualification-mandates")
            .RequireAuthorization(IdentityWeb.SetupPolicy).RequireRateLimiting("identity-management")), settings);
        installation.MapPost("/review", async (HttpContext http, MandateReview request, TenantHardware hardware,
            CancellationToken token) =>
            request.Valid() && ReadManagedSession(http) is { } session &&
            await hardware.ReviewMandateAsync(session, request, token) is { } pending
                ? Results.Ok(pending) : TenantStore.Denied("mandate"));
        installation.MapPost("/options", async (HttpContext http, MandateReview request, TenantHardware hardware,
            CancellationToken token) =>
            request.Checked && request.Valid() && ReadManagedSession(http) is { } session &&
            await hardware.ReviewMandateAsync(session, request, token) is not null &&
            await hardware.BeginAuthorityAsync(session, TenantHardware.ApproveMandate, request, true, token) is { } options
                ? JsonOptions(options) : TenantStore.Denied("mandate"));
        installation.MapPost("/verify", async (HttpContext http, Approval proof, TenantHardware hardware,
            WorkEndpointStore endpoints, CancellationToken token) =>
            proof.Request is { Checked: true } request && request.Valid() && ReadManagedSession(http) is { } session &&
            await hardware.ApproveMandateAsync(session, request, endpoints,
                ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion), token) is not null
                ? Results.NoContent() : TenantStore.Denied("mandate"));
    }
}
#endif
