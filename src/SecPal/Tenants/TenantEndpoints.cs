// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using SecPal.Identity;
using SecPal.Work;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Tenants;

internal static partial class TenantEndpoints
{
    internal static void MapTenantEndpoints(this WebApplication app, IdentitySettings? settings, AndroidWorkPolicy? androidWork)
    {
        var personal = Configure(app.MapGroup("/api/identity/tenants"));
        personal.MapGet("", async (HttpContext http, [FromServices] TenantStore tenants) =>
            ReadManagedSession(http) is { } session
                ? Results.Ok(await tenants.PersonalAsync(session, http.RequestAborted)) : Results.Unauthorized())
            .Produces<PersonalTenant[]>();
        ProtectWrites(personal.MapGroup(""), settings).MapPost("/select", async (
            HttpContext http, [FromServices] TenantStore tenants, TenantSelection request) =>
            ReadManagedSession(http) is { } session
            && await tenants.SelectAsync(session, request.MembershipId, http.RequestAborted)
                ? Results.NoContent() : TenantStore.Denied("membership")).Produces(StatusCodes.Status204NoContent);
        MapPersonalEmployment(personal);
        MapHardware(personal.MapGroup("/hardware"), settings, installation: false);

        var establishment = Configure(app.MapGroup("/api/identity/tenant-establishment"))
            .RequireAuthorization(IdentityWeb.SetupPolicy);
        var installationApprovals = ProtectWrites(establishment.MapGroup("/approval"), settings);
        MapApproval(installationApprovals.MapGroup("/hardware"), "approve-set", installation: true,
            (hardware, session, request, assertion, token) => hardware.ApproveSetAsync(session, request, true, assertion, token));
        MapApproval(installationApprovals.MapGroup("/recovery"), "approve-tenant-recovery", installation: true,
            (hardware, session, request, assertion, token) => hardware.ApproveRecoveryAsync(session, request, assertion, token));
        MapRecoveryRequest(ProtectWrites(personal.MapGroup("/recovery"), settings));
        MapHardware(establishment.MapGroup("/hardware"), settings, installation: true);
        var provisioning = ProtectWrites(establishment.MapGroup(""), settings);
        provisioning.MapPost("/options", async (HttpContext http, [FromServices] TenantHardware hardware,
            TenantEstablishment request) =>
        {
            if (request.Normalize() is not { } normalized)
            {
                return Results.BadRequest();
            }

            return ReadManagedSession(http) is { } session
                && await hardware.BeginEstablishmentAsync(session, normalized.Binding(), http.RequestAborted) is { } options
                    ? JsonOptions(options) : TenantStore.Denied("establishment");
        }).Produces<JsonElement>();
        provisioning.MapPost("", async (HttpContext http, [FromServices] TenantStore tenants, TenantEstablishmentProof proof) =>
        {
            if (proof.Request?.Normalize() is not { } normalized)
            {
                return Results.BadRequest();
            }

            return ReadManagedSession(http) is { } session && await tenants.EstablishAsync(session, normalized,
                ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion), http.RequestAborted) is Guid id
                ? Results.Created("", new TenantReference(id)) : TenantStore.Denied("establishment");
        }).Produces<TenantReference>(StatusCodes.Status201Created);

        var work = Configure(app.MapGroup("/api/work/tenants/{membershipId:guid}"));
        work.AddEndpointFilter((invocation, next) => WorkClient.IsQualified(settings, androidWork)
            ? next(invocation) : ValueTask.FromResult<object?>(TenantStore.Denied("work_endpoint")));
        var writes = ProtectWrites(work.MapGroup(""), settings);
        MapPersonnel(work, writes);
        MapOperations(work, writes);
        MapGuardLog(work, writes, (http, store, membership, action) =>
            Run(http, store, membership, null, false, action), describe: true);
        work.MapGet("/effective", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, null, false, scope => scope.EffectiveAsync()))
            .Produces<EffectiveTenantPermission>();
        work.MapGet("/profile", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ReadProfile, false, scope => scope.ProfileAsync()))
            .Produces<TenantProfile>();
        writes.MapPost("/profile", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, TenantProfile request) =>
            request.Normalize() is { } profile
                ? Run(http, store, membershipId, TenantPermission.UpdateProfile, true, scope => scope.UpdateProfileAsync(profile))
                : Task.FromResult(Results.BadRequest())).Produces(StatusCodes.Status204NoContent);

        work.MapGet("/memberships", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ManageMemberships, true, scope => scope.ListMembershipsAsync()))
            .Produces<TenantMembership[]>();
        writes.MapPost("/memberships", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            AddTenantMembership request) => Run(http, store, membershipId, TenantPermission.ManageMemberships, true,
                scope => scope.AddMembershipAsync(request.AccountId))).Produces(StatusCodes.Status204NoContent);
        writes.MapPost("/memberships/{target:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid target, TenantMembershipState request) =>
                request.State is "active" or "suspended" or "revoked"
                    ? Run(http, store, membershipId, TenantPermission.ManageMemberships, true,
                        scope => scope.ChangeMembershipAsync(target, request.State))
                    : Task.FromResult(Results.BadRequest())).Produces(StatusCodes.Status204NoContent);

        work.MapGet("/roles", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ManageRoles, true, scope => scope.ListRolesAsync()))
            .Produces<TenantRole[]>();
        writes.MapPost("/roles", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, DefineTenantRole request) =>
            TenantProfile.Label(request.Name, 80) is { } name && request.Permissions is >= 0 and <= (long)TenantPermission.BaseCatalog
                && request.DutyPermissions is >= 0 and <= 32767 && (request.Combined > 0 || request.Actions != 0)
                && (request.Actions == 0 || request.Combined is not (31 or 65535 or 16777215))
                ? Run(http, store, membershipId, TenantPermission.ManageRoles, true,
                    scope => scope.DefineRoleAsync(name, request.Combined, request.Actions))
                : Task.FromResult(Results.BadRequest())).Produces(StatusCodes.Status204NoContent);
        writes.MapPost("/roles/{target:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid target, RenameTenantRole request) =>
                TenantProfile.Label(request.Name, 80) is { } name
                    ? Run(http, store, membershipId, TenantPermission.ManageRoles, true,
                        scope => scope.RenameRoleAsync(target, name))
                    : Task.FromResult(Results.BadRequest())).Produces(StatusCodes.Status204NoContent);

        work.MapGet("/assignments", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ManageAssignments, true, scope => scope.ListAssignmentsAsync()))
            .Produces<TenantAssignmentDirectory>();
        writes.MapPost("/assignments", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            CreateTenantAssignment request) => Run(http, store, membershipId, TenantPermission.ManageAssignments, true,
                scope => scope.AssignAsync(request))).Produces(StatusCodes.Status204NoContent);
        writes.MapPost("/assignments/{target:guid}/revoke", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid target) => Run(http, store, membershipId, TenantPermission.ManageAssignments, true,
                scope => scope.RevokeAssignmentAsync(target))).Produces(StatusCodes.Status204NoContent);
    }

    private static RouteGroupBuilder Configure(RouteGroupBuilder group)
    {
        group.RequireAuthorization().RequireRateLimiting("identity-management");
        group.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                return await next(invocation);
            }
            catch (PostgresException exception) when (exception.SqlState is PostgresErrorCodes.UniqueViolation
                or PostgresErrorCodes.ExclusionViolation)
            {
                return Results.Conflict();
            }
            catch (Exception exception) when (exception is NpgsqlException or Fido2MetadataException)
            {
#if SECPAL_SYNTHETIC_WORK_INTEGRATION
                if (invocation.HttpContext.Request.Path.Value?.EndsWith("/equipment-admin", StringComparison.Ordinal) == true)
                {
                    var cause = exception switch
                    {
                        PostgresException server => server.SqlState,
                        NpgsqlException { InnerException: TimeoutException } => "timeout",
                        NpgsqlException => "connector",
                        _ => "metadata"
                    };
                    Console.Error.WriteLine($"::notice::Synthetic equipment administration unavailable ({cause})");
                }
#endif
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        return group;
    }

    private static Task<IResult> Run(HttpContext http, TenantStore store, Guid membershipId, TenantPermission? permission,
        bool requireHardware, Func<TenantWork, Task<IResult>> operation) =>
        ReadManagedSession(http) is { } session
            ? store.WorkAsync(session, membershipId, permission, requireHardware, operation, http.RequestAborted)
            : Task.FromResult(Results.Unauthorized());

    private static void MapHardware(RouteGroupBuilder group, IdentitySettings? settings, bool installation)
    {
        group.MapGet("", async (HttpContext http, [FromServices] TenantHardware hardware) =>
            ReadManagedSession(http) is { } session
            && await hardware.StatusAsync(session, installation, http.RequestAborted) is { } status
                ? Results.Ok(status) : TenantStore.Denied("hardware")).Produces<TenantHardwareStatus>();
        if (installation)
        {
            return;
        }

        var writes = ProtectWrites(group.MapGroup(""), settings);
        writes.MapPost("/set", async (HttpContext http, [FromServices] TenantHardware hardware,
            TenantHardwareSetSelection selection) => ReadManagedSession(http) is { } session
            && await hardware.StageSetAsync(session, selection, http.RequestAborted) is { } request
                ? Results.Ok(request) : TenantStore.Denied("hardware")).Produces<TenantHardwareSetRequest>();
        MapApproval(writes.MapGroup("/replace/retain"), "verify-replacement-survivor", installation: false,
            (hardware, session, request, assertion, token) => hardware.VerifyReplacementSurvivorAsync(session, request, assertion, token));
        MapApproval(writes.MapGroup("/replace"), "approve-replacement", installation: false,
            (hardware, session, request, assertion, token) => hardware.ApproveSetAsync(session, request, false, assertion, token));
        writes.MapPost("/proof/options", async (HttpContext http, [FromServices] TenantHardware hardware) =>
            ReadManagedSession(http) is { } session
            && await hardware.BeginAsync(session, registration: false, http.RequestAborted) is { } options
                ? JsonOptions(options) : TenantStore.Denied("hardware")).Produces<JsonElement>();
        writes.MapPost("/proof/verify", async (HttpContext http, [FromServices] TenantHardware hardware, JsonElement body) =>
            ReadManagedSession(http) is { } session && await hardware.ProveAsync(session,
                ReadCredential<AuthenticatorAssertionRawResponse>(body), http.RequestAborted)
                ? Results.NoContent() : TenantStore.Denied("hardware")).Produces(StatusCodes.Status204NoContent);

        writes.MapPost("/enroll/options", async (HttpContext http, [FromServices] TenantHardware hardware) =>
            ReadManagedSession(http) is { } session
            && await hardware.BeginAsync(session, registration: true, http.RequestAborted) is { } options
                ? JsonOptions(options) : TenantStore.Denied("hardware")).Produces<JsonElement>();
        writes.MapPost("/enroll/verify", async (HttpContext http, [FromServices] TenantHardware hardware, JsonElement body) =>
            ReadManagedSession(http) is { } session && await hardware.EnrollmentOptionsAsync(session,
                ReadCredential<AuthenticatorAssertionRawResponse>(body), http.RequestAborted) is { } options
                ? JsonOptions(options) : TenantStore.Denied("hardware")).Produces<JsonElement>();
        writes.MapPost("/enroll/register", async (HttpContext http, [FromServices] TenantHardware hardware, JsonElement body) =>
            ReadManagedSession(http) is { } session && await hardware.RegisterAsync(session,
                ReadCredential<AuthenticatorAttestationRawResponse>(body), http.RequestAborted)
                ? Results.NoContent() : Results.UnprocessableEntity()).Produces(StatusCodes.Status204NoContent);
    }
    private static void MapApproval(RouteGroupBuilder group, string purpose, bool installation,
        Func<TenantHardware, ManagedSession, TenantAuthorityApproval, AuthenticatorAssertionRawResponse?,
            CancellationToken, Task<bool>> complete)
    {
        group.MapPost("/options", async (HttpContext http, [FromServices] TenantHardware hardware, TenantAuthorityApproval request) =>
            request.Normalize() is { } normalized && ReadManagedSession(http) is { } session
            && await hardware.BeginAuthorityAsync(session, purpose, normalized, installation, http.RequestAborted) is { } options
                ? JsonOptions(options) : TenantStore.Denied("authority_approval")).Produces<JsonElement>();
        group.MapPost("/verify", async (HttpContext http, [FromServices] TenantHardware hardware, TenantAuthorityApprovalProof proof) =>
            proof.Request?.Normalize() is { } normalized && ReadManagedSession(http) is { } session
            && await complete(hardware, session, normalized, ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion),
                http.RequestAborted) ? Results.NoContent() : TenantStore.Denied("authority_approval"))
            .Produces(StatusCodes.Status204NoContent);
    }

    private static void MapRecoveryRequest(RouteGroupBuilder group)
    {
        group.MapPost("/options", async (HttpContext http, [FromServices] TenantHardware hardware, TenantRecoveryTarget request) =>
            request.MembershipId != Guid.Empty && ReadManagedSession(http) is { } session
            && await hardware.BeginAuthorityAsync(session, "request-tenant-recovery", request, false, http.RequestAborted) is { } options
                ? JsonOptions(options) : TenantStore.Denied("authority_approval")).Produces<JsonElement>();
        group.MapPost("/request", async (HttpContext http, [FromServices] TenantHardware hardware, TenantRecoveryProof proof) =>
            proof.Request is { } request && request.MembershipId != Guid.Empty && ReadManagedSession(http) is { } session
            && await hardware.RequestRecoveryAsync(session, request, ReadCredential<AuthenticatorAssertionRawResponse>(proof.Assertion),
                http.RequestAborted) is { } result ? Results.Ok(result) : TenantStore.Denied("authority_approval"))
            .Produces<TenantRecoveryRequest>();
    }

}
