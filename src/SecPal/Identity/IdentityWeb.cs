// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net;
using System.Net.Sockets;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Npgsql;

namespace SecPal.Identity;

internal static class IdentityWeb
{
    internal const string Scheme = "SecPal.Identity";
    internal const string SetupPolicy = "installation.identity.setup";
    internal const string SessionClaim = "secpal.session";

    internal static void AddIdentityWeb(this IServiceCollection services, IdentitySettings settings)
    {
        IdentityKeyBinding.AddKeyRing(services, settings);
        services.AddSingleton<SecPal.GuardLog.GuardAttachmentProtection>();
        services.AddSingleton<SecPal.GuardLog.GuardAttachmentStorage>();
        services.AddSingleton(settings);
        services.AddSingleton(new IdentityProcess());
        services.AddSingleton(new Passkeys(settings.Origin, settings.RpId));
        services.AddSingleton<BootstrapStore>();
        services.AddSingleton<SessionStore>();
        services.AddSingleton<IdentityKeyBinding>();
        services.AddSingleton<AuthenticatorManagement>();
        services.AddSingleton<RecoveryStore>();
        services.AddSingleton<UserAccountStore>();
        services.AddSingleton<UserEnrollmentStore>();
        services.AddSingleton<IAuthorizationHandler, InstallationAuthorityHandler>();
        services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-CSRF-Token";
            options.Cookie.Name = "__Host-secpal-csrf";
            options.Cookie.Path = "/";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
        });
        services.AddAuthentication(Scheme).AddCookie(Scheme, options =>
        {
            options.Cookie.Name = "__Host-secpal-session";
            options.Cookie.Path = "/";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.ExpireTimeSpan = TimeSpan.FromHours(8);
            options.SlidingExpiration = false;
            options.Events.OnRedirectToLogin = context => WriteStatus(context, StatusCodes.Status401Unauthorized);
            options.Events.OnRedirectToAccessDenied = context => WriteStatus(context, StatusCodes.Status403Forbidden);
            options.Events.OnValidatePrincipal = ValidateSessionAsync;
        });
        services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder(Scheme).RequireAuthenticatedUser().Build())
            .AddPolicy(SetupPolicy, policy => policy.RequireAuthenticatedUser().AddRequirements(new InstallationAuthority()));
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy("identity-login", context => FixedWindow(ClientAddress(context), 90));
            options.AddPolicy("identity-setup", context => FixedWindow(ClientAddress(context), 45));
            options.AddPolicy("identity-recovery", context => FixedWindow(ClientAddress(context), 90));
            options.AddPolicy("identity-user-enrollment", context => FixedWindow(ClientAddress(context), 90));
            // Authorization and the server-side session check precede this policy.
            options.AddPolicy("identity-management", context =>
                FixedWindow(context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown", 90));
            options.AddPolicy("guard-attachments", _ => RateLimitPartition.GetConcurrencyLimiter("guard-attachments",
                _ => new ConcurrencyLimiterOptions { PermitLimit = 4, QueueLimit = 0 }));
        });
    }

    private static RateLimitPartition<string> FixedWindow(string key, int limit) =>
        RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = limit,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });

    private static string ClientAddress(HttpContext context)
    {
        if (context.Connection.RemoteIpAddress is not { } address)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // Privacy addresses in the same IPv6 subnet share an allowance.
            Span<byte> bytes = stackalloc byte[16];
            address.TryWriteBytes(bytes, out _);
            bytes[8..].Clear();
            address = new IPAddress(bytes);
        }

        return address.ToString();
    }

    private static Task WriteStatus(RedirectContext<CookieAuthenticationOptions> context, int status)
    {
        context.Response.StatusCode = status;
        return Task.CompletedTask;
    }

    private static async Task ValidateSessionAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        var store = context.HttpContext.RequestServices.GetRequiredService<SessionStore>();
        try
        {
            if (Guid.TryParse(principal?.FindFirstValue(ClaimTypes.NameIdentifier), out var accountId)
                && IdentitySecrets.Hash(principal?.FindFirstValue(SessionClaim)) is { } secret
                && await store.IsActiveAsync(secret, accountId, context.HttpContext.RequestAborted))
            {
                return;
            }
        }
        catch (NpgsqlException)
        {
            // Access fails closed when the session registry is unavailable.
        }

        context.RejectPrincipal();
    }

    private sealed class InstallationAuthority : IAuthorizationRequirement;

    private sealed class InstallationAuthorityHandler(SessionStore store) : AuthorizationHandler<InstallationAuthority>
    {
        protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, InstallationAuthority requirement)
        {
            try
            {
                if (context.Resource is HttpContext http
                    && Guid.TryParse(context.User.FindFirstValue(ClaimTypes.NameIdentifier), out var accountId)
                    && IdentitySecrets.Hash(context.User.FindFirstValue(SessionClaim)) is { } secret
                    && await store.CanAdministerAsync(secret, accountId, http.RequestAborted))
                {
                    context.Succeed(requirement);
                }
            }
            catch (NpgsqlException)
            {
                // Access fails closed when authorization cannot be checked.
            }
        }
    }
}
