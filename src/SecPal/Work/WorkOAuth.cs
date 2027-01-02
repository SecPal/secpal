// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using SecPal.Identity;
using SecPal.Tenants;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace SecPal.Work;

internal static class WorkOAuth
{
    private const string ClientId = "secpal-android";
    private const string Scope = "work.android";
    private const string Audience = "urn:secpal:work:android";
    private const string AuthorizationPath = "/work/oauth/authorize";
    private const string TokenPath = "/work/oauth/token";
    private const string EndpointClaim = "secpal_work_endpoint";
    private const string SessionClaim = "secpal_work_session";
    private const string NfcClaim = "secpal_work_nfc";
    private const string CodeClaim = "secpal_work_code_id";
    private const string Subject = Claims.Subject;
    private const string ServerScheme = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;
    private const string ApiScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;

    internal static void AddWorkOAuth(this IServiceCollection services, AndroidWorkPolicy policy, IConfiguration configuration)
    {
        var signingFile = ReadPath(configuration, "SECPAL_ANDROID_WORK_OAUTH_SIGNING_CERTIFICATE");
        var signingPassword = ReadPath(configuration, "SECPAL_ANDROID_WORK_OAUTH_SIGNING_PASSWORD_FILE");
        var signing = X509CertificateLoader.LoadPkcs12FromFile(signingFile, File.ReadAllText(signingPassword).Trim(),
            X509KeyStorageFlags.EphemeralKeySet);
        var encryption = File.ReadAllBytes(ReadPath(configuration, "SECPAL_ANDROID_WORK_OAUTH_ENCRYPTION_KEY_FILE"));
        if (encryption.Length != 32 || !signing.HasPrivateKey)
        {
            throw new InvalidOperationException("The Android qualification preview requires separate OAuth signing and encryption credentials.");
        }

        services.AddOpenIddict().AddServer(options =>
        {
            // There is one public client, an exact claimed HTTPS redirect and no refresh grant.
            // OpenIddict validates the protected code and PKCE. The exchange transaction records
            // redemption before it can create a native session and issue a token.
            options.EnableDegradedMode().AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange()
                .SetIssuer(new Uri(policy.Origin)).SetAuthorizationEndpointUris(AuthorizationPath)
                .SetTokenEndpointUris(TokenPath).SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(2))
                .SetAccessTokenLifetime(TimeSpan.FromMinutes(15)).RegisterScopes(Scope)
                .AddSigningCertificate(signing).AddEncryptionKey(new SymmetricSecurityKey(encryption))
                .UseClientCertificateBoundAccessTokens()
                .Configure(configuration =>
                {
                    configuration.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain);
                    configuration.ResponseModes.Remove(ResponseModes.FormPost);
                    configuration.ResponseModes.Remove(ResponseModes.Fragment);
                });
            options.AddEventHandler<ValidateAuthorizationRequestContext>(handler => handler.UseInlineHandler(context =>
            {
                var request = context.Request;
                if (request.ClientId != ClientId || request.RedirectUri != policy.Origin + WorkOAuthCallback.Path
                    || request.ResponseType != ResponseTypes.Code || request.Scope != Scope
                    || request.CodeChallengeMethod != CodeChallengeMethods.Sha256
                    || request.State is not { Length: > 0 and <= 256 }
                    || !Guid.TryParseExact((string?)request["endpoint"], "D", out _))
                {
                    context.Reject(Errors.InvalidRequest);
                }
                return default;
            }));
            options.AddEventHandler<ValidateTokenRequestContext>(handler => handler.UseInlineHandler(context =>
            {
                if (context.Request.ClientId != ClientId || context.Request.GrantType != GrantTypes.AuthorizationCode
                    || context.Request.RedirectUri != policy.Origin + WorkOAuthCallback.Path
                    || context.Transaction.RemoteCertificate is null)
                {
                    context.Reject(Errors.InvalidGrant);
                }
                return default;
            }));
            options.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough();
        }).AddValidation(options =>
        {
            options.UseLocalServer();
            options.AddAudiences(Audience);
            options.UseAspNetCore();
        });
    }

    private static string ReadPath(IConfiguration configuration, string name) =>
        configuration[name] is { } path && Path.IsPathFullyQualified(path) ? path
            : throw new InvalidOperationException($"Missing Android preview credential file {name}.");

    internal static void MapWorkOAuth(this WebApplication app, AndroidWorkPolicy policy)
    {
        app.MapGet(AuthorizationPath, AuthorizeAsync).AllowAnonymous().RequireRateLimiting("identity-login").ExcludeFromDescription();
        app.MapPost(TokenPath, ExchangeAsync).AllowAnonymous().RequireRateLimiting("identity-login").ExcludeFromDescription();
        app.MapGet(WorkOAuthCallback.Path, (HttpContext http) => WorkOAuthCallback.Render(http, policy))
            .AllowAnonymous().ExcludeFromDescription();
        app.MapGet("/.well-known/assetlinks.json", () => Results.Json(new[]
        {
            new
            {
                relation = new[] { "delegate_permission/common.handle_all_urls" },
                target = new
                {
                    @namespace = "android_app", package_name = AndroidWorkPolicy.ApplicationId,
                    sha256_cert_fingerprints = new[] { string.Join(':', policy.AppSigner.Chunk(2).Select(pair => new string(pair).ToUpperInvariant())) },
                },
            },
        })).AllowAnonymous().ExcludeFromDescription();

        var api = app.MapGroup("/api/work/android").RequireRateLimiting("identity-login").AllowAnonymous();
        api.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                var http = invocation.HttpContext;
                var auth = await http.AuthenticateAsync(ApiScheme);
                var endpoints = http.RequestServices.GetRequiredService<WorkEndpointStore>();
                var token = http.RequestAborted;
                if (!auth.Succeeded || auth.Principal is not { } principal || !principal.HasScope(Scope)
                    || http.Connection.ClientCertificate is not { } certificate
                    || !WorkEndpointWeb.MatchesConfirmation(principal.GetClaim(Claims.Confirmation), certificate)
                    || ReadSession(principal) is not { } session
                    || !Guid.TryParse(principal.GetClaim(EndpointClaim), out var id)
                    || await endpoints.FindAsync(certificate.GetCertHash(HashAlgorithmName.SHA256), token) is not { } endpoint
                    || endpoint.Id != id)
                {
                    return Results.Unauthorized();
                }

                WorkNfcScope? nfc = null;
                if (principal.GetClaim(NfcClaim) == WorkNfcIdentifier.Method)
                {
                    var badges = http.RequestServices.GetRequiredService<WorkNfc>();
                    if (await badges.ScopeAsync(session, endpoint.Id, token) is not { } allowed)
                    {
                        return Results.Unauthorized();
                    }
                    nfc = allowed;
                }
                else if (!await endpoints.IsActiveAsync(session, endpoint.Id, token))
                {
                    return Results.Unauthorized();
                }

                http.Features.Set(new AndroidWorkSession(session, endpoint, nfc));
                return await next(invocation);
            }
            catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                return Results.Conflict();
            }
            catch (NpgsqlException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        api.MapGet("/status", async (HttpContext http, WorkEndpointStore endpoints, CancellationToken token) =>
        {
            var current = http.Features.Get<AndroidWorkSession>()!;
            return Results.Ok(new AndroidEndpointStatus(current.Endpoint.Id, current.Endpoint.Evidence.PublicKeyHash,
                current.Nfc is { } nfc ? [new WorkTenant(nfc.Membership, nfc.LegalName, "approved")]
                    : await endpoints.ListAsync(current.Session, current.Endpoint.Id, token)));
        }).Produces<AndroidEndpointStatus>().ExcludeFromDescription();
        api.MapPost("/tenants/{membership:guid}/select", async (HttpContext http, TenantStore tenants,
            WorkEndpointStore endpoints, Guid membership, CancellationToken token) =>
        {
            var current = http.Features.Get<AndroidWorkSession>()!;
            if (current.Nfc is { } nfc)
            {
                return nfc.Membership == membership ? Results.NoContent() : TenantStore.Denied("work_endpoint");
            }
            return (await endpoints.ListAsync(current.Session, current.Endpoint.Id, token))
                .Any(tenant => tenant.MembershipId == membership && tenant.Approval == "approved")
                && await tenants.SelectAsync(current.Session, membership, token)
                ? Results.NoContent() : TenantStore.Denied("work_endpoint");
        }).ExcludeFromDescription();
        api.MapGet("/tenants/{membership:guid}/sites", (HttpContext http, TenantStore tenants, Guid membership, int? offset) =>
            offset is < 0 or > 10000 ? Task.FromResult(Results.BadRequest()) : RunWorkAsync(http, tenants, membership,
                work => work.SitesAsync("", null, null, "active", offset ?? 0), siteList: true)).Produces<SiteDirectory>().ExcludeFromDescription();
        api.MapGet("/tenants/{membership:guid}/sites/{site:guid}", (HttpContext http, TenantStore tenants, Guid membership, Guid site) =>
            RunWorkAsync(http, tenants, membership, work => work.SiteAsync(site))).Produces<SiteDetails>().ExcludeFromDescription();
        var guard = api.MapGroup("/tenants/{membershipId:guid}");
        TenantEndpoints.MapGuardLog(guard, guard, RunWorkAsync, describe: false);
        api.MapPost("/logout", async (HttpContext http, SessionStore sessions, WorkNfc badges, CancellationToken token) =>
        {
            var current = http.Features.Get<AndroidWorkSession>()!;
            if (current.Nfc is null)
            {
                await sessions.RevokeAsync(current.Session.Hash, token);
            }
            else
            {
                await badges.EndAsync(current.Session, current.Endpoint.Id, token);
            }
            return Results.NoContent();
        }).ExcludeFromDescription();
    }

    private static Task<IResult> RunWorkAsync(HttpContext http, TenantStore tenants, Guid membership, Func<TenantWork, Task<IResult>> read) =>
        RunWorkAsync(http, tenants, membership, read, siteList: false);

    private static Task<IResult> RunWorkAsync(HttpContext http, TenantStore tenants, Guid membership,
        Func<TenantWork, Task<IResult>> read, bool siteList)
    {
        var current = http.Features.Get<AndroidWorkSession>()!;
        if (current.Nfc is { } nfc && (membership != nfc.Membership || !siteList
            && (!Guid.TryParse(http.Request.RouteValues["site"]?.ToString(), out var site) || site != nfc.Site)))
        {
            return Task.FromResult(TenantStore.Denied("work_endpoint"));
        }
        return tenants.WorkAsync(current.Session, membership, null, false, read, http.RequestAborted, current.Endpoint.Id, current.Nfc?.Site);
    }

    private static async Task<IResult> AuthorizeAsync(HttpContext http, WorkEndpointStore endpoints, SessionStore sessions,
        WorkNfc badges, CancellationToken token)
    {
        var request = http.GetOpenIddictServerRequest()!;
        if (!Guid.TryParseExact((string?)request["endpoint"], "D", out var endpointId)
            || await endpoints.FindAsync(endpointId, token) is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (request.HasParameter("nfc"))
        {
            var receipt = (string?)request["nfc"];
            if (badges.ReadAuthorization(receipt) is not { } proof || proof.Endpoint != endpointId
                || proof.CodeChallenge != request.CodeChallenge || proof.State != request.State)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }
            var scoped = new ManagedSession(proof.Account, SHA256.HashData(proof.Code.ToByteArray(bigEndian: true)));
            return Results.SignIn(CreatePrincipal(scoped, endpointId, accessToken: false, proof.Code, receipt), authenticationScheme: ServerScheme);
        }

        if (await WorkSignIn.TakeAsync(http, sessions, token) is not { } session
            || !await sessions.IsActiveAsync(session.Hash, session.AccountId, token))
        {
            return Results.Redirect(QueryHelpers.AddQueryString("/work/sign-in", "request", http.Request.QueryString.Value ?? ""));
        }

        return Results.SignIn(CreatePrincipal(session, endpointId, accessToken: false), authenticationScheme: ServerScheme);
    }

    private static async Task<IResult> ExchangeAsync(HttpContext http, WorkEndpointStore endpoints, WorkNfc badges, CancellationToken token)
    {
        var request = http.GetOpenIddictServerRequest()!;
        var auth = await http.AuthenticateAsync(ServerScheme);
        if (request.Code is null || !auth.Succeeded || auth.Principal is not { } principal
            || !Guid.TryParseExact(principal.GetClaim(CodeClaim), "D", out var code)
            || ReadSession(principal) is not { } source || !Guid.TryParse(principal.GetClaim(EndpointClaim), out var endpointId)
            || http.Connection.ClientCertificate is not { } certificate
            || await endpoints.FindAsync(certificate.GetCertHash(HashAlgorithmName.SHA256), token) is not { } endpoint
            || endpoint.Id != endpointId)
        {
            return InvalidGrant();
        }

        var receipt = principal.GetClaim(NfcClaim);
        ManagedSession? session;
        if (receipt is not null)
        {
            if (badges.ReadAuthorization(receipt) is not { } proof || proof.Endpoint != endpointId
                || proof.Account != source.AccountId || proof.Code != code)
            {
                return InvalidGrant();
            }
            session = await badges.RedeemAsync(proof, token);
        }
        else
        {
            session = await endpoints.RedeemAsync(code, source, endpointId, token);
        }
        return session is null ? InvalidGrant()
            : Results.SignIn(CreatePrincipal(session, endpointId, accessToken: true,
                nfc: receipt is null ? null : WorkNfcIdentifier.Method), authenticationScheme: ServerScheme);
    }

    private static IResult InvalidGrant() => Results.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
    {
        [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
    }), authenticationSchemes: [ServerScheme]);

    private static ClaimsPrincipal CreatePrincipal(ManagedSession session, Guid endpoint, bool accessToken, Guid? code = null, string? nfc = null)
    {
        var identity = new ClaimsIdentity([new Claim(Subject, session.AccountId.ToString()),
            new Claim(EndpointClaim, endpoint.ToString()), new Claim(SessionClaim, Convert.ToHexString(session.Hash))], ServerScheme);
        if (nfc is not null)
        {
            identity.AddClaim(new Claim(NfcClaim, nfc));
        }
        if (accessToken)
        {
            identity.SetDestinations(_ => [Destinations.AccessToken]);
        }
        else
        {
            identity.AddClaim(new Claim(CodeClaim, (code ?? Guid.NewGuid()).ToString()));
        }
        return new ClaimsPrincipal(identity).SetScopes(Scope).SetResources(Audience);
    }

    private static ManagedSession? ReadSession(ClaimsPrincipal principal) =>
        Guid.TryParse(principal.GetClaim(Subject), out var account) && principal.GetClaim(SessionClaim) is { Length: 64 } hash
        && hash.All(Uri.IsHexDigit) ? new ManagedSession(account, Convert.FromHexString(hash)) : null;

    private sealed record AndroidWorkSession(ManagedSession Session, WorkEndpoint Endpoint, WorkNfcScope? Nfc);
}
#endif
