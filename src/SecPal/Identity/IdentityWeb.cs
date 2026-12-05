using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using Npgsql;

namespace SecPal.Identity;

internal static class IdentityWeb
{
    internal const string Scheme = "SecPal.Identity";
    internal const string SetupPolicy = "installation.identity.setup";
    internal const string SessionClaim = "secpal.session";

    internal static void AddIdentityWeb(this IServiceCollection services, IdentitySettings settings)
    {
        if (!Directory.Exists(settings.KeyDirectory))
        {
            throw new InvalidOperationException("The persistent identity key directory is unavailable.");
        }

        var certificate = X509CertificateLoader.LoadPkcs12FromFile(settings.KeyCertificate,
            settings.KeyPasswordFile is { } path ? File.ReadAllText(path).TrimEnd('\r', '\n') : null,
            X509KeyStorageFlags.EphemeralKeySet);
        using var privateKey = certificate.GetRSAPrivateKey();
        if (privateKey is not { KeySize: >= 2048 })
        {
            certificate.Dispose();
            throw new InvalidOperationException("Identity needs an RSA key encryption certificate with a private key.");
        }

        services.AddDataProtection()
            .SetApplicationName($"SecPal.Identity:{settings.Origin}")
            .PersistKeysToFileSystem(new DirectoryInfo(settings.KeyDirectory))
            .ProtectKeysWithCertificate(certificate);
        services.AddSingleton(settings);
        services.AddSingleton(new IdentityProcess());
        services.AddSingleton(new Passkeys(settings.Origin, settings.RpId));
        services.AddSingleton<BootstrapStore>();
        services.AddSingleton<SessionStore>();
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
            options.AddFixedWindowLimiter("identity-login", limiter =>
            {
                limiter.PermitLimit = 90;
                limiter.Window = TimeSpan.FromMinutes(1);
                limiter.QueueLimit = 0;
            });
            options.AddFixedWindowLimiter("identity-setup", limiter =>
            {
                limiter.PermitLimit = 45;
                limiter.Window = TimeSpan.FromMinutes(1);
                limiter.QueueLimit = 0;
            });
        });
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
