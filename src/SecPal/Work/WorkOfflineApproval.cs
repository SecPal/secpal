// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Text.Json;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Work
{
    internal sealed record WorkOfflineApproval(Guid EndpointId, string Fingerprint, Guid ActorMembershipId, Guid SiteId, int Seconds)
    {
        internal const string Purpose = "configure-offline-work";

        internal bool IsValid() => EndpointId != Guid.Empty && ActorMembershipId != Guid.Empty && SiteId != Guid.Empty
            && Fingerprint is { Length: 64 } && Fingerprint.All(Uri.IsHexDigit) && Seconds is >= 0 and <= 86400;
    }

    internal sealed record WorkOfflineApprovalAssertion(WorkOfflineApproval Request, JsonElement Assertion);

    internal static class WorkOfflineApprovalWeb
    {
        internal static void MapWorkOfflineApproval(this WebApplication app, IdentitySettings settings)
        {
            var group = ProtectWrites(app.MapGroup("/api/identity/tenants/work-endpoints/offline").RequireAuthorization(), settings);
            group.RequireRateLimiting("identity-management");
            group.AddEndpointFilter(async (invocation, next) =>
            {
                try
                {
                    return await next(invocation);
                }
                catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation)
                {
                    return Results.Conflict();
                }
                catch (Exception exception) when (exception is NpgsqlException or Fido2MetadataException)
                {
                    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                }
            });
            group.MapPost("/options", async (HttpContext http, WorkOfflineApproval request, TenantHardware hardware,
                WorkEndpointStore endpoints, CancellationToken token) =>
            {
                if (!request.IsValid() || ReadManagedSession(http) is not { } session
                    || request.Seconds > 0 && (await endpoints.FindAsync(request.EndpointId, token) is not { } endpoint
                        || !string.Equals(endpoint.Evidence.PublicKeyHash, request.Fingerprint, StringComparison.OrdinalIgnoreCase)))
                {
                    return TenantStore.Denied("work_endpoint");
                }

                return await hardware.BeginAuthorityAsync(session, WorkOfflineApproval.Purpose, request, false, token) is { } options
                    ? JsonOptions(options) : TenantStore.Denied("work_endpoint");
            }).ExcludeFromDescription();
            group.MapPost("/verify", async (HttpContext http, WorkOfflineApprovalAssertion proof, TenantHardware hardware,
                WorkEndpointStore endpoints, TenantStore tenants, CancellationToken token) =>
                proof.Request?.IsValid() == true && ReadManagedSession(http) is { } session
                && (proof.Request.Seconds == 0 || await endpoints.FindAsync(proof.Request.EndpointId, token) is not null)
                && await hardware.ConfigureOfflineWorkAsync(session, proof.Request,
                    ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion), tenants, token)
                    ? Results.NoContent() : TenantStore.Denied("work_endpoint")).ExcludeFromDescription();
        }
    }
}

namespace SecPal.Tenants
{
    using SecPal.Work;

    internal sealed partial class TenantHardware
    {
        internal async Task<bool> ConfigureOfflineWorkAsync(ManagedSession session, WorkOfflineApproval request,
            AuthenticatorAssertionRawResponse? assertion, TenantStore tenants, CancellationToken cancellationToken) =>
            await CompleteAuthorityAsync(session, WorkOfflineApproval.Purpose, request, false, assertion, async connection =>
            {
                if (!await tenants.CanManageOfflineWorkAsync(connection, session, request.ActorMembershipId, request.SiteId,
                    request.Seconds == 0, cancellationToken))
                {
                    return null;
                }

                await using var command = connection.Command("SELECT secpal.configure_work_offline($1, $2, $3, $4, $5, $6, $7, $8)",
                    session.Hash, process.Id, settings.Origin, request.ActorMembershipId, request.EndpointId,
                    Convert.FromHexString(request.Fingerprint), request.SiteId, request.Seconds);
                return await command.ExecuteScalarAsync(cancellationToken) is true ? request : null;
            }, cancellationToken) is not null;
    }

    internal sealed partial class TenantStore
    {
        internal async Task<bool> CanManageOfflineWorkAsync(NpgsqlConnection connection, ManagedSession session,
            Guid membership, Guid site, bool withdrawing, CancellationToken cancellationToken, Guid? expectedTenant = null)
        {
            var tenant = await ResolveAsync(connection, session, membership, cancellationToken);
            if (tenant is null || expectedTenant.HasValue && tenant != expectedTenant
                || !await SetContextAsync(connection, session, tenant.Value, cancellationToken))
            {
                return false;
            }

            var work = await ReadAuthorityAsync(connection, session, tenant.Value, membership, cancellationToken);
            return work.HardwareVerified && (work.Permissions & (long)TenantPermission.ManageMemberships) != 0
                && (withdrawing || await work.CanApproveOfflineSiteAsync(site));
        }
    }

    internal sealed partial class TenantWork
    {
        internal Task<bool> CanApproveOfflineSiteAsync(Guid site) => CanChangeSiteAsync(site, TenantPermission.ManageSites);
    }
}
#endif
