// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;

namespace SecPal.Identity;

internal static partial class IdentityEndpoints
{
    private const string UserEnrollmentCookie = "__Host-secpal-user-enrollment";

    private static void MapUserEndpoints(RouteGroupBuilder identity, IdentitySettings? settings)
    {
        var admin = identity.MapGroup("/users").RequireAuthorization(IdentityWeb.SetupPolicy)
            .RequireRateLimiting("identity-management");
        admin.MapGet("", async (HttpContext http, [FromServices] UserAccountStore users) =>
            ReadManagedSession(http) is { } session
                && await users.ListAsync(session, http.RequestAborted) is { } list
                    ? Results.Ok(list) : Results.Forbid()).Produces<UserIdentitySummary[]>();
        MapUserActions(ProtectWrites(admin.MapGroup(""), settings), administration: true);

        var personal = identity.MapGroup("/account").RequireAuthorization().RequireRateLimiting("identity-management");
        personal.MapGet("", async (HttpContext http, [FromServices] UserAccountStore users) =>
            ReadManagedSession(http) is { } session
                && await users.ReadAsync(session, http.RequestAborted) is { } account
                    ? Results.Ok(account) : Results.Forbid()).Produces<PersonalAccount>();
        MapUserActions(ProtectWrites(personal.MapGroup(""), settings), administration: false);
        MapUserEnrollment(personal.MapGroup("/enroll"), settings, "add");

        var admission = identity.MapGroup("/user-enrollment").AllowAnonymous().RequireRateLimiting("identity-user-enrollment");
        MapUserEnrollment(admission.MapGroup("/invite"), settings, "invite");
        MapUserEnrollment(admission.MapGroup("/recover"), settings, "recover");
    }

    private static void MapUserActions(RouteGroupBuilder group, bool administration)
    {
        group.MapPost("/options", async (HttpContext http, [FromServices] UserAccountStore users, UserAction request) =>
        {
            var action = request with { Name = request.Name?.Trim(), Fingerprint = request.Fingerprint?.ToLowerInvariant() };
            if (!action.IsValid(administration))
            {
                return Results.BadRequest();
            }

            return ReadManagedSession(http) is { } session
                && await users.BeginAsync(session, action, administration, http.RequestAborted) is { } options
                    ? JsonOptions(options) : Results.Forbid();
        }).Produces<JsonElement>();

        group.MapPost("/verify", async (HttpContext http, [FromServices] UserAccountStore users, JsonElement body) =>
        {
            var browser = IdentitySecrets.Create();
            if (ReadManagedSession(http) is not { } session
                || await users.ApplyAsync(session, ReadCredential<AuthenticatorAssertionRawResponse>(body),
                    administration, IdentitySecrets.Hash(browser)!, http.RequestAborted) is not { } result)
            {
                return Results.Forbid();
            }

            if (result.Action == "add")
            {
                http.Response.Cookies.Append(UserEnrollmentCookie, browser, SecureCookie(TimeSpan.FromMinutes(15)));
            }
            else if (!administration && result.Action == "revoke")
            {
                http.Response.Cookies.Delete(UserEnrollmentCookie, SecureCookie(null));
                await http.SignOutAsync(IdentityWeb.Scheme);
            }

            return Results.Ok(result);
        }).Produces<UserActionResult>();
    }

    private static void MapUserEnrollment(RouteGroupBuilder group, IdentitySettings? settings, string purpose)
    {
        var writes = ProtectWrites(group.MapGroup(""), settings);
        if (purpose != "add")
        {
            writes.MapPost("/redeem", async (HttpContext http, [FromServices] UserEnrollmentStore store, BootstrapCode request) =>
            {
                var secret = IdentitySecrets.Create();
                var browser = IdentitySecrets.Hash(secret)!;
                if (IdentitySecrets.Hash(request.Code) is not { } code
                    || !await store.RedeemAsync(purpose, code, browser, http.RequestAborted)
                    || await store.ReadAsync(purpose, browser, null, http.RequestAborted) is not { } progress)
                {
                    return Results.Unauthorized();
                }

                http.Response.Cookies.Append(UserEnrollmentCookie, secret, SecureCookie(TimeSpan.FromMinutes(15)));
                return Results.Ok(progress);
            }).Produces<UserEnrollmentProgress>();
        }

        group.MapGet("/progress", async (HttpContext http, [FromServices] UserEnrollmentStore store) =>
            ReadUserEnrollment(http, purpose) is { } browser
                && await store.ReadAsync(purpose, browser.Browser, browser.Session, http.RequestAborted) is { } progress
                    ? Results.Ok(progress) : Results.Unauthorized()).Produces<UserEnrollmentProgress>();

        writes.MapPost("/options", async (HttpContext http, [FromServices] UserEnrollmentStore store) =>
            ReadUserEnrollment(http, purpose) is { } browser
                && await store.BeginAsync(purpose, browser.Browser, browser.Session, http.RequestAborted) is { } options
                    ? JsonOptions(options) : Results.Unauthorized()).Produces<JsonElement>();

        writes.MapPost("/register", async (HttpContext http, [FromServices] UserEnrollmentStore store, JsonElement body) =>
        {
            if (ReadUserEnrollment(http, purpose) is not { } browser)
            {
                return Results.Unauthorized();
            }

            return await store.RegisterAsync(purpose, browser.Browser, browser.Session,
                ReadCredential<AuthenticatorAttestationRawResponse>(body), http.RequestAborted)
                    ? Results.NoContent() : Results.UnprocessableEntity();
        }).Produces(StatusCodes.Status204NoContent);
    }

    private static (byte[] Browser, byte[]? Session)? ReadUserEnrollment(HttpContext http, string purpose)
    {
        var session = purpose == "add" ? ReadManagedSession(http)?.Hash : null;
        return ReadCookie(http, UserEnrollmentCookie) is { } browser && (purpose != "add" || session is not null)
            ? (browser, session) : null;
    }
}
