// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Claims;
using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace SecPal.Identity;

internal static partial class IdentityEndpoints
{
    private const string BootstrapCookie = "__Host-secpal-setup";
    private const string LoginCookie = "__Host-secpal-login";

    internal static void MapIdentityEndpoints(this WebApplication app, IdentitySettings? settings)
    {
        var identity = app.MapGroup("/api/identity");
        identity.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                return await next(invocation);
            }
            catch (NpgsqlException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        identity.MapGet("/csrf", (HttpContext context, [FromServices] IAntiforgery antiforgery) =>
            TypedResults.Ok(new CsrfToken(antiforgery.GetAndStoreTokens(context).RequestToken!)))
            .AllowAnonymous();

        var setup = identity.MapGroup("/setup").AllowAnonymous().RequireRateLimiting("identity-setup");
        setup.MapGet("/progress", SetupProgressAsync).Produces<BootstrapProgress>();
        var setupWrites = ProtectWrites(setup.MapGroup(""), settings);
        setupWrites.MapPost("/redeem", RedeemAsync).Produces<BootstrapProgress>();
        setupWrites.MapPost("/options", RegistrationOptionsAsync).Produces<JsonElement>();
        setupWrites.MapPost("/register", RegisterAsync).Produces<BootstrapProgress>();

        var login = ProtectWrites(identity.MapGroup("/login").AllowAnonymous().RequireRateLimiting("identity-login"), settings);
        login.MapPost("/options", LoginOptionsAsync).Produces<JsonElement>();
        login.MapPost("/verify", LoginAsync).Produces(StatusCodes.Status204NoContent);

        MapLifecycleEndpoints(identity, settings);
        MapUserEndpoints(identity, settings);

        identity.MapGet("/administration", () => TypedResults.Ok(new InstallationAccess("installation.identity.setup")))
            .RequireAuthorization(IdentityWeb.SetupPolicy);
        ProtectWrites(identity.MapGroup("").RequireAuthorization(), settings)
            .MapPost("/logout", LogoutAsync).Produces(StatusCodes.Status204NoContent);
    }

    internal static RouteGroupBuilder ProtectWrites(RouteGroupBuilder group, IdentitySettings? settings)
    {
        group.WithMetadata(new RequestSizeLimitAttribute(65536));
        group.AddEndpointFilter(async (invocation, next) =>
        {
            var context = invocation.HttpContext;
            if (context.Request.Headers.Origin.Count != 1
                || !string.Equals(context.Request.Headers.Origin, settings?.Origin, StringComparison.Ordinal)
                || !context.Request.Headers.ContainsKey("X-CSRF-Token"))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            try
            {
                await context.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(context);
            }
            catch (AntiforgeryValidationException)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            return await next(invocation);
        });
        return group;
    }

    private static async Task<IResult> SetupProgressAsync(HttpContext context, [FromServices] BootstrapStore store)
    {
        return ReadCookie(context, BootstrapCookie) is { } browser
            && await store.ReadProgressAsync(browser, context.RequestAborted) is { } progress
            ? Results.Ok(progress)
            : Results.Unauthorized();
    }

    private static async Task<IResult> RedeemAsync(HttpContext context, [FromServices] BootstrapStore store, BootstrapCode request)
    {
        var browser = IdentitySecrets.Create();
        if (IdentitySecrets.Hash(request.Code) is not { } code
            || !await store.RedeemAsync(code, IdentitySecrets.Hash(browser)!, context.RequestAborted))
        {
            return Results.Unauthorized();
        }

        var progress = await store.ReadProgressAsync(IdentitySecrets.Hash(browser)!, context.RequestAborted);
        if (progress is null)
        {
            return Results.Unauthorized();
        }

        context.Response.Cookies.Append(BootstrapCookie, browser, SecureCookie(TimeSpan.FromMinutes(15)));
        return Results.Ok(progress);
    }

    private static async Task<IResult> RegistrationOptionsAsync(HttpContext context, [FromServices] BootstrapStore store, [FromServices] Passkeys passkeys)
    {
        return ReadCookie(context, BootstrapCookie) is { } browser
            && await store.BeginRegistrationAsync(browser, passkeys, context.RequestAborted) is { } options
            ? JsonOptions(options)
            : Results.Unauthorized();
    }

    private static async Task<IResult> RegisterAsync(HttpContext context, [FromServices] BootstrapStore store, [FromServices] Passkeys passkeys, JsonElement body)
    {
        var cancellationToken = context.RequestAborted;
        var browser = ReadCookie(context, BootstrapCookie);
        if (browser is null || await store.TakeRegistrationAsync(browser, cancellationToken) is not { } registration)
        {
            return Results.Unauthorized();
        }

        var response = ReadCredential<AuthenticatorAttestationRawResponse>(body);
        var verified = response is null ? null : await passkeys.RegisterAsync(response, registration.Options, null, cancellationToken);
        if (verified is null)
        {
            return Results.UnprocessableEntity();
        }

        var credential = new PendingCredential(verified.Id, verified.PublicKey, registration.Options, JsonSerializer.Serialize(response));
        var progress = await store.StageAsync(browser, registration, credential, cancellationToken);
        return progress is null ? Results.Conflict() : Results.Ok(progress);
    }

    private static async Task<IResult> LoginOptionsAsync(HttpContext context, [FromServices] SessionStore store,
        [FromServices] Passkeys passkeys, [FromServices] IdentityKeyBinding binding)
    {
        var challenge = IdentitySecrets.Create();
        var options = passkeys.CreateLogin();
        if (!await binding.IsLiveAsync(context.RequestAborted))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        if (!await store.StartLoginAsync(IdentitySecrets.Hash(challenge)!, options, context.RequestAborted))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        context.Response.Cookies.Append(LoginCookie, challenge, SecureCookie(TimeSpan.FromMinutes(2)));
        return JsonOptions(options);
    }

    private static async Task<IResult> LoginAsync(HttpContext context, [FromServices] SessionStore store, [FromServices] Passkeys passkeys, JsonElement body)
    {
        var cancellationToken = context.RequestAborted;
        var challenge = ReadCookie(context, LoginCookie);
        context.Response.Cookies.Delete(LoginCookie, SecureCookie(null));
        if (challenge is null || await store.TakeLoginAsync(challenge, cancellationToken) is not { } options)
        {
            return Results.Unauthorized();
        }

        var response = ReadCredential<AuthenticatorAssertionRawResponse>(body);
        var previousSession = IdentitySecrets.Hash(context.User.FindFirstValue(IdentityWeb.SessionClaim));
        var session = response is null ? null
            : await store.AuthenticateAsync(response, options, passkeys, previousSession, cancellationToken);
        if (session is null)
        {
            return Results.Unauthorized();
        }

        var identity = new ClaimsIdentity([
            new Claim(ClaimTypes.NameIdentifier, session.AccountId.ToString("D")),
            new Claim(IdentityWeb.SessionClaim, session.Secret)
        ], IdentityWeb.Scheme);
        await context.SignInAsync(IdentityWeb.Scheme, new ClaimsPrincipal(identity),
            new AuthenticationProperties { ExpiresUtc = session.ExpiresAt, AllowRefresh = false });
        context.Response.Cookies.Delete(BootstrapCookie, SecureCookie(null));
        context.Response.Cookies.Delete(RecoveryCookie, SecureCookie(null));
        context.Response.Cookies.Delete(UserEnrollmentCookie, SecureCookie(null));
        return Results.NoContent();
    }

    private static async Task<IResult> LogoutAsync(HttpContext context, [FromServices] SessionStore store)
    {
        if (IdentitySecrets.Hash(context.User.FindFirstValue(IdentityWeb.SessionClaim)) is not { } secret)
        {
            return Results.Unauthorized();
        }

        await store.RevokeAsync(secret, context.RequestAborted);
        context.Response.Cookies.Delete(RecoveryCookie, SecureCookie(null));
        context.Response.Cookies.Delete(UserEnrollmentCookie, SecureCookie(null));
        await context.SignOutAsync(IdentityWeb.Scheme);
        return Results.NoContent();
    }

    internal static T? ReadCredential<T>(JsonElement body) where T : class
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        try
        {
            return body.Deserialize<T>();
        }
        catch (Exception exception) when (exception is JsonException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    internal static IResult JsonOptions(string options) => Results.Text(options, "application/json");

    private static byte[]? ReadCookie(HttpContext context, string cookie) =>
        IdentitySecrets.Hash(context.Request.Cookies[cookie]);

    private static CookieOptions SecureCookie(TimeSpan? lifetime) =>
        new() { Path = "/", Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, MaxAge = lifetime };

    internal sealed record BootstrapCode(string Code);
    internal sealed record CsrfToken(string Token);
    internal sealed record InstallationAccess(string Authority);
}
