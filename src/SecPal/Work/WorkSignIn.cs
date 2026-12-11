// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using SecPal.Identity;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Work;

internal static class WorkSignIn
{
    private const string Cookie = "__Host-secpal-work-sign-in";

    internal static void MapWorkSignIn(this WebApplication app, IdentitySettings settings)
    {
        var signIn = ProtectWrites(app.MapGroup("/api/identity/work-sign-in").AllowAnonymous()
            .RequireRateLimiting("identity-login"), settings);
        signIn.MapPost("/options", OptionsAsync).ExcludeFromDescription();
        signIn.MapPost("/verify", VerifyAsync).ExcludeFromDescription();
    }

    private static async Task<IResult> OptionsAsync(HttpContext http, WorkLogin request, SessionStore sessions,
        Passkeys passkeys, IdentityKeyBinding binding, CancellationToken token)
    {
        var secret = IdentitySecrets.Create();
        if (Key(secret, request.Request, "assertion") is not { } key)
        {
            return Results.BadRequest();
        }
        if (!await binding.IsLiveAsync(token))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        var options = passkeys.CreateLogin();
        if (!await sessions.StartLoginAsync(key, options, token))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        // The browser key spans two expiring stages. Only a new start changes it.
        http.Response.Cookies.Append(Cookie, secret, new CookieOptions
        {
            Path = "/", Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, MaxAge = TimeSpan.FromMinutes(4)
        });
        return JsonOptions(options);
    }

    private static async Task<IResult> VerifyAsync(HttpContext http, WorkLogin request, SessionStore sessions,
        Passkeys passkeys, CancellationToken token)
    {
        var secret = http.Request.Cookies[Cookie];
        if (Key(secret, request.Request, "assertion") is not { } key
            || await sessions.TakeLoginAsync(key, token) is not { } options
            || ReadCredential<AuthenticatorAssertionRawResponse>(request.Assertion) is not { } assertion
            || await sessions.AuthenticateAsync(assertion, options, passkeys, null, token,
                ordinary: true, lifetime: TimeSpan.FromMinutes(19)) is not { } opened)
        {
            return Results.Unauthorized();
        }

        // The source is usable only through WORK. Leave the ordinary browser cookie alone.
        var source = new ManagedSession(opened.AccountId, IdentitySecrets.Hash(opened.Secret)!);
        if (!await sessions.StartLoginAsync(Key(secret, request.Request, "continuation")!, JsonSerializer.Serialize(source), token))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        return Results.NoContent();
    }

    internal static async Task<ManagedSession?> TakeAsync(HttpContext http, SessionStore sessions, CancellationToken token)
    {
        if (Key(http.Request.Cookies[Cookie], http.Request.QueryString.Value, "continuation") is not { } key
            || await sessions.TakeLoginAsync(key, token) is not { } proof)
        {
            return null;
        }

        return JsonSerializer.Deserialize<ManagedSession>(proof.Options);
    }

    private static byte[]? Key(string? secret, string? request, string purpose) =>
        request is { Length: > 1 and <= 2048 } && request[0] == '?' && !request.Contains('#')
        && !request.Contains('\r') && !request.Contains('\n') && IdentitySecrets.Hash(secret) is { } browser
            ? SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { work = purpose, browser, request }))
            : null;

    internal sealed record WorkLogin(string? Request, JsonElement Assertion);
}
#endif
