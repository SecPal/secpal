// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Work;

internal sealed record WorkApproval(Guid EndpointId, Guid MembershipId, string Fingerprint, Guid ActorMembershipId, string Action)
{
    internal bool IsValid(bool installation) => EndpointId != Guid.Empty && MembershipId != Guid.Empty
        && Fingerprint is { Length: 64 } && Fingerprint.All(Uri.IsHexDigit)
        && (installation ? ActorMembershipId == Guid.Empty && Action == "approved"
            : ActorMembershipId != Guid.Empty && Action is "approved" or "suspended" or "revoked");

    internal bool IsInstallationRevocation => Action == "revoke-installation" && EndpointId != Guid.Empty
        && ActorMembershipId == Guid.Empty && MembershipId == Guid.Empty
        && Fingerprint is { Length: 64 } && Fingerprint.All(Uri.IsHexDigit);

    internal string Purpose(bool installation) => IsInstallationRevocation ? "revoke-work-endpoint"
        : installation ? "bootstrap-work-endpoint" : "manage-work-endpoint";

    internal bool Allows(bool installation) => IsValid(installation) || (installation && IsInstallationRevocation);
}
internal sealed record WorkApprovalAssertion(WorkApproval Request, JsonElement Assertion);

internal static class WorkApprovalWeb
{
    internal static void MapWorkEndpointApproval(this WebApplication app, IdentitySettings settings)
    {
        var installation = app.MapGroup("/api/identity/tenant-establishment/work-endpoints")
            .RequireAuthorization(IdentityWeb.SetupPolicy);
        var tenant = app.MapGroup("/api/identity/tenants/work-endpoints").RequireAuthorization();
        MapApproval(ProtectWrites(installation, settings), bootstrap: true);
        MapApproval(ProtectWrites(tenant, settings), bootstrap: false);
    }

    private static void MapApproval(RouteGroupBuilder group, bool bootstrap)
    {
        group.RequireRateLimiting("identity-management");
        group.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                return await next(invocation);
            }
            catch (Exception exception) when (exception is NpgsqlException or Fido2MetadataException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        group.MapPost("/options", async (HttpContext http, WorkApproval request, TenantHardware hardware,
            WorkEndpointStore endpoints, CancellationToken token) =>
        {
            if (!request.Allows(bootstrap) || ReadManagedSession(http) is not { } session)
            {
                return TenantStore.Denied("work_endpoint");
            }
            if (request.Action == "approved" && (await endpoints.FindAsync(request.EndpointId, token) is not { } endpoint
                || !string.Equals(endpoint.Evidence.PublicKeyHash, request.Fingerprint, StringComparison.OrdinalIgnoreCase)))
            {
                return TenantStore.Denied("work_endpoint");
            }

            return await hardware.BeginAuthorityAsync(session, request.Purpose(bootstrap), request, bootstrap, token) is { } options
                ? JsonOptions(options) : TenantStore.Denied("work_endpoint");
        }).Produces<JsonElement>().ExcludeFromDescription();
        group.MapPost("/verify", async (HttpContext http, WorkApprovalAssertion proof, TenantHardware hardware,
            TenantStore tenants, WorkEndpointStore endpoints, CancellationToken token) =>
            proof.Request?.Allows(bootstrap) == true && ReadManagedSession(http) is { } session
            && (proof.Request.Action != "approved" || await endpoints.FindAsync(proof.Request.EndpointId, token) is not null)
            && await hardware.ChangeEndpointApprovalAsync(session, proof.Request, bootstrap,
                ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion), tenants, token)
                ? Results.NoContent() : TenantStore.Denied("work_endpoint")).ExcludeFromDescription();

        if (bootstrap)
        {
            group.MapPost("/evidence", async (EndpointReference reference, WorkEndpointStore endpoints, CancellationToken token) =>
                await endpoints.FindAsync(reference.Id, token) is { } endpoint
                && string.Equals(reference.Fingerprint, endpoint.Evidence.PublicKeyHash, StringComparison.OrdinalIgnoreCase)
                    ? Results.Ok(new
                    {
                        endpoint.Id,
                        endpoint.Evidence.PublicKeyHash,
                        endpoint.Evidence.AttestationSecurityLevel,
                        endpoint.Evidence.KeyMintSecurityLevel,
                        endpoint.Evidence.KeyOrigin,
                        endpoint.Evidence.VerifiedBootState,
                        endpoint.Evidence.DeviceLocked,
                        endpoint.Evidence.ApplicationId,
                        endpoint.Evidence.BootKey,
                        endpoint.Evidence.ApplicationSigner,
                        endpoint.Evidence.ApplicationVersion,
                        endpoint.Evidence.OsVersion,
                        endpoint.Evidence.OsPatch,
                        endpoint.Evidence.VendorPatch,
                        endpoint.Evidence.BootPatch,
                        endpoint.Evidence.ExpiresAt,
                    }) : TenantStore.Denied("work_endpoint")).ExcludeFromDescription();
        }
    }
}
