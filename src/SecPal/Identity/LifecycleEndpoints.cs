// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Claims;
using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;

namespace SecPal.Identity;

internal static partial class IdentityEndpoints
{
    private const string RecoveryCookie = "__Host-secpal-recovery";

    private static void MapLifecycleEndpoints(RouteGroupBuilder identity, IdentitySettings? settings)
    {
        identity.MapGet("/authenticators", ListAuthenticatorsAsync).RequireAuthorization().Produces<AuthenticatorInventory>();
        var changes = ProtectWrites(identity.MapGroup("/authenticators").RequireAuthorization(IdentityWeb.SetupPolicy)
            .RequireRateLimiting("identity-management"), settings);
        changes.MapPost("/options", ChangeOptionsAsync).Produces<JsonElement>();
        changes.MapPost("/verify", ApplyChangeAsync).Produces<AuthenticatorChangeResult>();

        var recovery = identity.MapGroup("/recovery").AllowAnonymous().RequireRateLimiting("identity-recovery");
        recovery.MapGet("/progress", RecoveryProgressAsync).Produces<RecoveryProgress>();
        var writes = ProtectWrites(recovery.MapGroup(""), settings);
        writes.MapPost("/redeem", RedeemRecoveryAsync).Produces<RecoveryProgress>();
        writes.MapPost("/proof/options", (HttpContext http, [FromServices] RecoveryStore store) => RecoveryOptionsAsync(http, store, proof: true))
            .Produces<JsonElement>();
        writes.MapPost("/proof/verify", ProveSurvivorAsync).Produces(StatusCodes.Status204NoContent);
        writes.MapPost("/options", (HttpContext http, [FromServices] RecoveryStore store) => RecoveryOptionsAsync(http, store, proof: false))
            .Produces<JsonElement>();
        writes.MapPost("/register", StageRecoveryAsync).Produces(StatusCodes.Status204NoContent);
    }

    private static async Task<IResult> ListAuthenticatorsAsync(HttpContext context, [FromServices] AuthenticatorManagement management) =>
        ReadManagedSession(context) is { } session
            && await management.ListAsync(session, context.RequestAborted) is { } inventory
                ? Results.Ok(inventory)
                : Results.Unauthorized();

    private static async Task<IResult> ChangeOptionsAsync(HttpContext context, [FromServices] AuthenticatorManagement management,
        AuthenticatorChange request)
    {
        var change = request with { Label = request.Label?.Trim() };
        if (!change.IsValid)
        {
            return Results.BadRequest();
        }

        return ReadManagedSession(context) is { } session
            && await management.BeginAsync(session, change, context.RequestAborted) is { } options
                ? JsonOptions(options)
                : Results.Forbid();
    }

    private static async Task<IResult> ApplyChangeAsync(HttpContext context, [FromServices] AuthenticatorManagement management,
        JsonElement body)
    {
        var browser = IdentitySecrets.Create();
        if (ReadManagedSession(context) is not { } session)
        {
            return Results.Unauthorized();
        }

        var assertion = ReadCredential<AuthenticatorAssertionRawResponse>(body);
        var result = await management.ApplyAsync(session, assertion, IdentitySecrets.Hash(browser)!, context.RequestAborted);
        if (result is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (result.Action == "add")
        {
            context.Response.Cookies.Append(RecoveryCookie, browser, SecureCookie(TimeSpan.FromMinutes(15)));
        }
        else if (result.Action == "revoke")
        {
            context.Response.Cookies.Delete(RecoveryCookie, SecureCookie(null));
            await context.SignOutAsync(IdentityWeb.Scheme);
        }

        return Results.Ok(result);
    }

    internal static ManagedSession? ReadManagedSession(HttpContext context) =>
        Guid.TryParse(context.User.FindFirstValue(ClaimTypes.NameIdentifier), out var account)
        && IdentitySecrets.Hash(context.User.FindFirstValue(IdentityWeb.SessionClaim)) is { } hash
            ? new ManagedSession(account, hash)
            : null;

    private static async Task<IResult> RecoveryProgressAsync(HttpContext context, [FromServices] RecoveryStore store) =>
        ReadCookie(context, RecoveryCookie) is { } browser
            && await store.ProgressAsync(browser, context.RequestAborted) is { } progress
                ? Results.Ok(progress)
                : Results.Unauthorized();

    private static async Task<IResult> RedeemRecoveryAsync(HttpContext context, [FromServices] RecoveryStore store, BootstrapCode request)
    {
        var secret = IdentitySecrets.Create();
        var browser = IdentitySecrets.Hash(secret)!;
        if (IdentitySecrets.Hash(request.Code) is not { } code
            || !await store.RedeemAsync(code, browser, context.RequestAborted)
            || await store.ProgressAsync(browser, context.RequestAborted) is not { } progress)
        {
            return Results.Unauthorized();
        }

        context.Response.Cookies.Append(RecoveryCookie, secret, SecureCookie(TimeSpan.FromMinutes(15)));
        return Results.Ok(progress);
    }

    private static async Task<IResult> RecoveryOptionsAsync(HttpContext context, RecoveryStore store, bool proof) =>
        ReadCookie(context, RecoveryCookie) is { } browser
            && await store.BeginAsync(browser, proof, context.RequestAborted) is { } options
                ? JsonOptions(options)
                : Results.Unauthorized();

    private static async Task<IResult> ProveSurvivorAsync(HttpContext context, [FromServices] RecoveryStore store, JsonElement body) =>
        ReadCookie(context, RecoveryCookie) is { } browser
            && await store.ProveAsync(browser, ReadCredential<AuthenticatorAssertionRawResponse>(body), context.RequestAborted)
                ? Results.NoContent()
                : Results.Unauthorized();

    private static async Task<IResult> StageRecoveryAsync(HttpContext context, [FromServices] RecoveryStore store, JsonElement body) =>
        ReadCookie(context, RecoveryCookie) is { } browser
            && await store.StageAsync(browser, ReadCredential<AuthenticatorAttestationRawResponse>(body), context.RequestAborted)
                ? Results.NoContent()
                : Results.UnprocessableEntity();
}
