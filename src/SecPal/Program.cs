// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.HttpOverrides;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Installation;
using SecPal.Tenants;
using SecPal.Work;

if (args is ["--migrate"])
{
    try
    {
        await using var database = OpenDatabase("SECPAL_MIGRATION_CONNECTION_FILE");
        await InstallationMigration.ApplyAsync(database);
        return 0;
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException or ArgumentException)
    {
        Console.Error.WriteLine("SecPal migration failed. Verify the migration credential, database availability and permissions.");
        return 1;
    }
}

if (args is ["--refresh-fido-metadata"])
{
    try
    {
        await using var database = OpenDatabase("SECPAL_FIDO_UPDATER_CONNECTION_FILE");
        return await FidoMetadataRefresh.RunAsync(database);
    }
    catch (Exception exception) when (exception is NpgsqlException || FidoMetadataRefresh.IsRefreshFailure(exception))
    {
        Console.Error.WriteLine("SecPal FIDO metadata refresh could not use the installation database.");
        return 1;
    }
}

if (args is ["--bootstrap", .. var bootstrapArgs])
{
    try
    {
        var rpId = Environment.GetEnvironmentVariable("SECPAL_IDENTITY_RP_ID");
        var origin = IdentitySettings.ValidateOrigin(Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN"), rpId);
        await using var database = OpenDatabase("SECPAL_MIGRATION_CONNECTION_FILE");
#if SECPAL_NFC64
        await InstallationMigration.RequireNfc64Async(database);
#endif
        return await BootstrapCommand.RunAsync(bootstrapArgs, database, origin, rpId!);
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException
        or ArgumentException or FormatException or HttpRequestException or OperationCanceledException
        or Fido2NetLib.Fido2VerificationException or Fido2NetLib.Fido2MetadataException
        or Microsoft.IdentityModel.Tokens.SecurityTokenException or System.Security.Cryptography.CryptographicException
        or System.Text.Json.JsonException)
    {
        Console.Error.WriteLine("SecPal setup failed. Verify local deployment authorization, database availability and FIDO metadata access.");
        return 1;
    }
}

if (args is ["--recovery", .. var recoveryArgs])
{
    try
    {
        var settings = IdentitySettings.Read(new ConfigurationBuilder().AddEnvironmentVariables().Build())
            ?? throw new InvalidOperationException("The installation identity settings are required.");
        await using var database = OpenDatabase("SECPAL_MIGRATION_CONNECTION_FILE");
#if SECPAL_NFC64
        await InstallationMigration.RequireNfc64Async(database);
#endif
        var binding = new IdentityKeyBinding(database, settings, IdentityKeyBinding.OpenKeyRing(settings));
        return await RecoveryCommand.RunAsync(recoveryArgs, database, settings, binding);
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException
        or ArgumentException or FormatException or HttpRequestException or OperationCanceledException
        or Fido2NetLib.Fido2VerificationException or Fido2NetLib.Fido2MetadataException
        or Microsoft.IdentityModel.Tokens.SecurityTokenException or System.Security.Cryptography.CryptographicException
        or System.Text.Json.JsonException)
    {
        Console.Error.WriteLine("SecPal recovery failed. Verify the local deployment authority, matching key material and current FIDO metadata.");
        return 1;
    }
}

if (args is ["--verify-duty" or "--verify-equipment" or "--verify-guard-attachments" or "--prune-guard-attachments", var tenantArgument])
{
    try
    {
        var config = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var prune = args[0] == "--prune-guard-attachments";
        GuardAttachmentProtection? protection = null;
        if (!prune)
        {
            var settings = IdentitySettings.Read(config)
                ?? throw new InvalidOperationException("The installation identity settings are required.");
            var keys = IdentityKeyBinding.OpenKeyRing(settings);
            if (args[0] == "--verify-duty")
            {
                await using var backup = OpenDatabase("SECPAL_GUARD_BACKUP_CONNECTION_FILE");
                Console.WriteLine(await TenantWork.VerifyDutyAsync(backup, keys, Guid.Parse(tenantArgument)));
                return 0;
            }
            if (args[0] == "--verify-equipment")
            {
                await using var backup = OpenDatabase("SECPAL_GUARD_BACKUP_CONNECTION_FILE");
                var signatures = await TenantWork.VerifyEquipmentAsync(backup, keys, Guid.Parse(tenantArgument));
                Console.WriteLine($"Verified equipment custody and {signatures} original receipts.");
                return 0;
            }
            protection = new GuardAttachmentProtection(keys);
        }
        await using var database = OpenDatabase("SECPAL_GUARD_BACKUP_CONNECTION_FILE");
        var count = await GuardAttachmentRecovery.VerifyAsync(database, protection, new GuardAttachmentStorage(config), Guid.Parse(tenantArgument), prune);
        Console.WriteLine(prune ? $"Removed {count} unreferenced encrypted guard objects."
            : $"Verified {count} protected guard attachment originals.");
        return 0;
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or UnauthorizedAccessException or InvalidOperationException or FormatException
        or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException)
    {
        Console.Error.WriteLine("Protected evidence could not be verified. Check the restored database and its protected key generations.");
        return 1;
    }
}

var builder = WebApplication.CreateBuilder(args);
var unixSocket = builder.Configuration["SECPAL_HTTP_SOCKET"];
if (!string.IsNullOrEmpty(unixSocket))
{
    builder.WebHost.ConfigureKestrel(options => options.ListenUnixSocket(unixSocket));
}

builder.Services.AddSingleton(_ => OpenDatabase("SECPAL_RUNTIME_CONNECTION_FILE"));
builder.Services.AddSingleton<InstallationStatusStore>();
builder.Services.AddSingleton<FidoMetadataStore>();
builder.Services.AddOpenApi(options =>
    options.OpenApiVersion = Microsoft.OpenApi.OpenApiSpecVersion.OpenApi3_1);
var identitySettings = IdentitySettings.Read(builder.Configuration);
if (identitySettings is not null)
{
    builder.Services.AddIdentityWeb(identitySettings);
    builder.Services.AddMemoryCache();
    builder.Services.AddSingleton<TenantStore>();
    builder.Services.AddSingleton<TenantHardware>();
}

var androidWork = AndroidWorkPolicy.Read(builder.Configuration, identitySettings?.Origin);
if (androidWork is not null)
{
    if (identitySettings?.ProxyTerminatesHttps != true || string.IsNullOrEmpty(unixSocket))
    {
        throw new InvalidOperationException("The Android qualification preview requires its authenticated TLS proxy socket.");
    }
    builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
    // ASP.NET Core logs the complete Location value when executing a redirect.
    builder.Logging.AddFilter("Microsoft.AspNetCore.Http.Result.RedirectResult", LogLevel.Warning);
    // OpenIddict's request diagnostics can include the PKCE verifier.
    builder.Logging.AddFilter("OpenIddict", LogLevel.None);
    builder.Services.AddWorkEndpoints(androidWork);
#if SECPAL_ANDROID_WORK_QUALIFICATION
    builder.Services.AddWorkOAuth(androidWork, builder.Configuration);
    builder.Services.AddSingleton<WorkOffline>();
    builder.Services.AddSingleton<WorkNfcIdentifier>();
    builder.Services.AddSingleton<WorkNfc>();
#endif
}

var app = builder.Build();

#if SECPAL_NFC64
if (androidWork is null)
{
    throw new InvalidOperationException("The isolated Android qualification requires its exact policy and origin.");
}
await InstallationMigration.RequireNfc64Async(app.Services.GetRequiredService<NpgsqlDataSource>());
#endif

#if SECPAL_ANDROID_WORK_QUALIFICATION
if (androidWork is not null)
{
    var expectedHost = new Uri(androidWork.Origin).Authority;
    app.Use(async (http, next) =>
    {
        if (http.Request.Host.Value != expectedHost)
        {
            http.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
#if SECPAL_NFC64
        // Require a live match before browser identity and hardware-authorized
        // management. Native WORK, card presentation and OAuth do not consult MDS.
        var path = http.Request.Path;
        if ((path.StartsWithSegments("/health/fido-metadata") || path.StartsWithSegments("/api/work/tenants")
            || (path.StartsWithSegments("/api/identity") && !path.StartsWithSegments("/api/identity/work-sign-in")))
            && !await Nfc64Fido.IsCurrentAsync(http.RequestServices.GetRequiredService<NpgsqlDataSource>(), http.RequestAborted))
        {
            http.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
#endif
        await next();
    });
}
#endif

app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers.ContentSecurityPolicy = "default-src 'self'; img-src 'self' blob:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    if (!context.Request.Path.StartsWithSegments("/assets"))
    {
        headers.CacheControl = "no-store";
    }

    await next();
});

app.UseStaticFiles();
if (identitySettings is not null)
{
    if (identitySettings.ProxyTerminatesHttps)
    {
        var forwarding = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor,
            ForwardLimit = 1
        };
        forwarding.KnownIPNetworks.Clear();
        forwarding.KnownProxies.Clear();
        if (!string.IsNullOrEmpty(unixSocket))
        {
            // The socket permissions authenticate the proxy on this listener.
            app.UseWhen(context => context.Features.Get<IConnectionSocketFeature>()?.Socket.LocalEndPoint
                    is UnixDomainSocketEndPoint local && local.ToString() == unixSocket,
                branch => branch.UseForwardedHeaders(forwarding));
        }
        else
        {
            if (identitySettings.TrustedProxy is { } proxy)
            {
                forwarding.KnownProxies.Add(proxy);
            }
            else
            {
                forwarding.KnownProxies.Add(IPAddress.Loopback);
                forwarding.KnownProxies.Add(IPAddress.IPv6Loopback);
            }

            app.UseForwardedHeaders(forwarding);
        }

        // This listener must only be reachable through the installation's trusted HTTPS proxy.
        // In particular, do not accept scheme, host or RP identity from forwarding headers.
        app.Use(async (context, next) =>
        {
            context.Request.Scheme = Uri.UriSchemeHttps;
            await next();
        });
    }

    if (androidWork is not null)
    {
        app.UseWorkClientCertificate(unixSocket!);
    }
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseRateLimiter();
}
else
{
    app.Use(async (context, next) =>
    {
        if (context.Request.Path.StartsWithSegments("/api/identity")
            || context.Request.Path.StartsWithSegments("/api/work"))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        await next();
    });
}

app.MapIdentityEndpoints(identitySettings);
app.MapTenantEndpoints(identitySettings, androidWork);
if (androidWork is not null)
{
    app.MapWorkEndpointEnrollment();
    app.MapWorkEndpointApproval(identitySettings!);
#if SECPAL_ANDROID_WORK_QUALIFICATION
    app.MapWorkOAuth(androidWork);
    app.MapWorkSignIn(identitySettings!);
    app.MapWorkOfflineApproval(identitySettings!);
    WorkOffline.Map(app);
    WorkNfc.Map(app);
    app.MapWorkNfcManagement(identitySettings!);
#endif
}
app.MapGet("/health/live", () => TypedResults.NoContent()).AllowAnonymous().ExcludeFromDescription();
app.MapGet("/health/ready", async (HttpContext context) =>
{
    var status = await ReadStatus(context);
    if (status is null)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }

    try
    {
        if (!status.IdentitySetupRequired && identitySettings is not null
            && !await context.RequestServices.GetRequiredService<IdentityKeyBinding>().IsLiveAsync(context.RequestAborted))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
    catch (NpgsqlException)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }

    return Results.NoContent();
}).AllowAnonymous().ExcludeFromDescription();
app.MapGet("/health/fido-metadata", async (HttpContext context, FidoMetadataStore store) =>
{
    if (identitySettings is null)
    {
        return Results.NotFound();
    }

    try
    {
        var health = await store.ReadHealthAsync(context.RequestAborted);
        return Results.Json(health, statusCode: health.Healthy ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable);
    }
    catch (NpgsqlException)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
}).AllowAnonymous().ExcludeFromDescription();
app.MapGet("/api/installation", async Task<Results<Ok<InstallationStatus>, StatusCodeHttpResult>> (HttpContext context) =>
{
    var status = await ReadStatus(context);
    return status is null
        ? TypedResults.StatusCode(StatusCodes.Status503ServiceUnavailable)
        : TypedResults.Ok(status);
})
.AllowAnonymous()
.WithName("GetInstallation")
.Produces(StatusCodes.Status503ServiceUnavailable);

app.MapFallbackToFile("index.html").AllowAnonymous();
app.MapFallback("/api/{**path}", () => Results.NotFound()).AllowAnonymous().ExcludeFromDescription();

await app.RunAsync();
return 0;

static async Task<InstallationStatus?> ReadStatus(HttpContext context)
{
    try
    {
        return await context.RequestServices.GetRequiredService<InstallationStatusStore>()
            .ReadAsync(context.RequestAborted);
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException or ArgumentException)
    {
        return null;
    }
}

static NpgsqlDataSource OpenDatabase(string variable)
{
    var path = Environment.GetEnvironmentVariable(variable)
        ?? throw new InvalidOperationException("The database credential file is required.");
    var settings = new NpgsqlConnectionStringBuilder(File.ReadAllText(path).Trim())
    {
        IncludeErrorDetail = false,
        LogParameters = false,
        Timeout = 3,
        CommandTimeout = 5
    };
    return NpgsqlDataSource.Create(settings.ConnectionString);
}
