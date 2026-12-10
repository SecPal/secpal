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
    internal sealed record WorkNfcAction(Guid EndpointId, Guid ActorMembershipId, Guid SiteId, string Action,
        Guid? MembershipId, Guid? CredentialId)
    {
        internal const string Purpose = "manage-work-nfc";

        internal bool IsValid() => EndpointId != Guid.Empty && ActorMembershipId != Guid.Empty && SiteId != Guid.Empty
            && (Action switch
            {
                "enable" or "disable" => MembershipId is null && CredentialId is null,
                "assign" => MembershipId.HasValue && MembershipId != Guid.Empty && CredentialId is null,
                "suspend" or "resume" or "revoke" => MembershipId.HasValue && MembershipId != Guid.Empty
                    && CredentialId.HasValue && CredentialId != Guid.Empty,
                _ => false,
            });
    }

    internal sealed record WorkNfcActionProof(WorkNfcAction Request, JsonElement Assertion);
    internal sealed record WorkNfcOption(Guid Id, string Name);
    internal sealed record WorkNfcEmployee(Guid MembershipId, string Name, Guid? CredentialId, string? Status);

    internal static class WorkNfcManagement
    {
        internal static void MapWorkNfcManagement(this WebApplication app, IdentitySettings settings)
        {
            var group = ProtectWrites(app.MapGroup("/api/identity/tenants/work-endpoints/nfc").RequireAuthorization(), settings);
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
            group.MapGet("/{membership:guid}", (HttpContext http, Guid membership, TenantStore tenants) =>
                ReadManagedSession(http) is { } session
                    ? tenants.WorkAsync(session, membership, TenantPermission.ManageMemberships, false,
                        work => work.NfcSettingsOptionsAsync(), http.RequestAborted)
                    : Task.FromResult(Results.Unauthorized())).ExcludeFromDescription();
            group.MapGet("/available", () => Results.NoContent()).ExcludeFromDescription();
            group.MapGet("/{membership:guid}/{endpoint:guid}", (HttpContext http, Guid membership, Guid endpoint, TenantStore tenants) =>
                ReadManagedSession(http) is { } session
                    ? tenants.WorkAsync(session, membership, TenantPermission.ManageMemberships, false,
                        work => work.NfcSettingsAsync(endpoint), http.RequestAborted)
                    : Task.FromResult(Results.Unauthorized())).ExcludeFromDescription();
            group.MapPost("/options", async (HttpContext http, WorkNfcAction request, TenantHardware hardware, CancellationToken token) =>
                request.IsValid() && ReadManagedSession(http) is { } session
                && await hardware.BeginAuthorityAsync(session, WorkNfcAction.Purpose, request, false, token) is { } options
                    ? JsonOptions(options) : TenantStore.Denied("work_endpoint")).ExcludeFromDescription();
            group.MapPost("/verify", async (HttpContext http, WorkNfcActionProof proof, TenantHardware hardware,
                WorkEndpointStore endpoints, TenantStore tenants, CancellationToken token) =>
                proof.Request?.IsValid() == true && ReadManagedSession(http) is { } session
                && (proof.Request.Action is not ("enable" or "assign") || await endpoints.FindAsync(proof.Request.EndpointId, token) is not null)
                && await hardware.ManageWorkNfcAsync(session, proof.Request,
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
        internal async Task<bool> ManageWorkNfcAsync(ManagedSession session, WorkNfcAction request,
            AuthenticatorAssertionRawResponse? assertion, TenantStore tenants, CancellationToken token) =>
            await CompleteAuthorityAsync(session, WorkNfcAction.Purpose, request, false, assertion, async connection =>
            {
                if (!await tenants.CanManageOfflineWorkAsync(connection, session, request.ActorMembershipId, request.SiteId,
                    request.Action is "disable" or "suspend" or "revoke", token))
                {
                    return null;
                }

                if (request.Action == "disable")
                {
                    await using var disable = connection.Command("""
                        UPDATE secpal.work_nfc_policy SET enabled = false, authority = gen_random_uuid(),
                            decided_by = $3, decided_at = statement_timestamp()
                        WHERE tenant_id = secpal.tenant_context() AND endpoint_id = $1 AND site_id = $2 AND enabled
                        """, request.EndpointId, request.SiteId, request.ActorMembershipId);
                    return await disable.ExecuteNonQueryAsync(token) == 1 ? request : null;
                }

                await using var command = request.Action switch
                {
                    "enable" => connection.Command("""
                        INSERT INTO secpal.work_nfc_policy AS old (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, enabled, decided_by)
                        SELECT e.id, e.installation_id, t.id, t.authority_epoch, s.id, true, $3
                        FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id = t.id
                        JOIN secpal.work_endpoint_by_id($4, $1) e ON e.installation_id = t.installation_id
                        WHERE t.id = secpal.tenant_context() AND s.id = $2 AND s.deactivated_at IS NULL
                        ON CONFLICT (endpoint_id) DO UPDATE SET site_id = excluded.site_id, tenant_epoch = excluded.tenant_epoch,
                            enabled = excluded.enabled, authority = gen_random_uuid(), decided_by = excluded.decided_by,
                            decided_at = statement_timestamp()
                        WHERE old.tenant_id = excluded.tenant_id
                        """, request.EndpointId, request.SiteId, request.ActorMembershipId, settings.Origin),
                    "assign" => connection.Command("""
                        INSERT INTO secpal.work_nfc_enrollment AS previous (endpoint_id, tenant_id, policy_authority, membership_id,
                            identity_epoch, assignment, issued_by, issued_session, issued_process, expires_at)
                        SELECT p.endpoint_id, p.tenant_id, p.authority, m.id, u.authority_epoch, employee.id,
                            $4, $6, $7, statement_timestamp() + interval '2 minutes'
                        FROM secpal.work_nfc_active_policy($5, $1) p
                        JOIN secpal.tenant_membership m ON (m.tenant_id, m.tenant_epoch) = (p.tenant_id, p.tenant_epoch)
                        JOIN secpal.live_user_identity u ON u.account_id = m.account_id AND u.state IN ('active', 'pending')
                        JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.membership_id) = (m.tenant_id, m.id)
                            AND employee.unlinked_at IS NULL
                        WHERE p.tenant_id = secpal.tenant_context() AND p.site_id = $2 AND m.id = $3 AND m.state = 'active'
                            AND NOT EXISTS (SELECT FROM secpal.work_nfc_credential c WHERE (c.tenant_id, c.membership_id) = (m.tenant_id, m.id)
                                AND c.revoked_at IS NULL)
                        ON CONFLICT (endpoint_id) DO UPDATE SET id = gen_random_uuid(), policy_authority = excluded.policy_authority,
                            membership_id = excluded.membership_id, identity_epoch = excluded.identity_epoch, assignment = excluded.assignment,
                            issued_by = excluded.issued_by, issued_session = excluded.issued_session, issued_process = excluded.issued_process,
                            expires_at = excluded.expires_at
                        WHERE previous.tenant_id = excluded.tenant_id
                        """, request.EndpointId, request.SiteId, request.MembershipId!.Value, request.ActorMembershipId,
                        settings.Origin, session.Hash, process.Id),
                    _ => connection.Command("""
                        WITH changed AS (
                            UPDATE secpal.work_nfc_credential c SET
                                suspended_at = CASE WHEN $5 = 'suspend' THEN statement_timestamp()
                                    WHEN $5 = 'resume' THEN NULL ELSE c.suspended_at END,
                                revoked_at = CASE WHEN $5 = 'revoke' THEN statement_timestamp() ELSE NULL END,
                                lookup = CASE WHEN $5 = 'revoke' THEN NULL ELSE c.lookup END,
                                protected_identifier = CASE WHEN $5 = 'revoke' THEN NULL ELSE c.protected_identifier END,
                                authority = gen_random_uuid()
                            FROM secpal.work_nfc_policy p
                            WHERE (p.tenant_id, p.endpoint_id, p.site_id) = (c.tenant_id, $1, $2)
                                AND c.membership_id = $3 AND c.id = $6 AND c.revoked_at IS NULL
                                AND ($5 = 'revoke' OR ($5 = 'resume') = (c.suspended_at IS NOT NULL))
                            RETURNING c.tenant_id, c.id
                        )
                        INSERT INTO secpal.work_nfc_credential_event (tenant_id, credential_id, actor, action)
                        SELECT tenant_id, id, $4, CASE $5 WHEN 'suspend' THEN 'suspended' WHEN 'resume' THEN 'resumed' ELSE 'revoked' END
                        FROM changed
                        """, request.EndpointId, request.SiteId, request.MembershipId!.Value, request.ActorMembershipId,
                        request.Action, request.CredentialId!.Value),
                };
                if (await command.ExecuteNonQueryAsync(token) != 1)
                {
                    return null;
                }
                if (request.Action == "assign")
                {
                    await using var verify = connection.Command("SELECT EXISTS (SELECT FROM secpal.work_nfc_pending($1, $2))",
                        settings.Origin, request.EndpointId);
                    if (await verify.ExecuteScalarAsync(token) is not true)
                    {
                        return null;
                    }
                }
                return request;
            }, token) is not null;
    }

    internal sealed partial class TenantWork
    {
        internal async Task<IResult> NfcSettingsOptionsAsync()
        {
            await using var sites = connection.Command("""
                SELECT id, name FROM secpal.customer_site WHERE tenant_id = $1 AND deactivated_at IS NULL ORDER BY name, id
                """, tenant);
            var allowed = new List<WorkNfcOption>();
            foreach (var site in await TenantStore.ReadAsync(sites, row => new WorkNfcOption(row.GetGuid(0), row.GetString(1)), cancellationToken))
            {
                if (await CanApproveOfflineSiteAsync(site.Id))
                {
                    allowed.Add(site);
                }
            }
            await using var endpoints = connection.Command("SELECT id, label FROM secpal.work_nfc_admin_endpoints($1)", tenant);
            return Results.Ok(new { endpoints = await TenantStore.ReadAsync(endpoints,
                row => new WorkNfcOption(row.GetGuid(0), row.GetString(1)), cancellationToken), sites = allowed });
        }

        internal async Task<IResult> NfcSettingsAsync(Guid endpoint)
        {
            Guid? site = null;
            var enabled = false;
            await using (var policy = connection.Command("SELECT site_id, enabled FROM secpal.work_nfc_policy WHERE tenant_id = $1 AND endpoint_id = $2", tenant, endpoint))
            await using (var row = await policy.ExecuteReaderAsync(cancellationToken))
            {
                if (await row.ReadAsync(cancellationToken))
                {
                    site = row.GetGuid(0);
                    enabled = row.GetBoolean(1);
                }
            }
            if (site is null)
            {
                return Results.Ok(new { enabled = false, site = (Guid?)null, employees = Array.Empty<WorkNfcEmployee>() });
            }
            await using var query = connection.Command("""
                SELECT m.id, u.display_name, c.id, CASE WHEN c.suspended_at IS NOT NULL THEN 'suspended' ELSE 'assigned' END
                FROM secpal.tenant_membership m JOIN secpal.live_user_identity u ON u.account_id = m.account_id
                LEFT JOIN secpal.employee_membership e ON (e.tenant_id, e.membership_id) = (m.tenant_id, m.id) AND e.unlinked_at IS NULL
                LEFT JOIN secpal.work_nfc_credential c ON (c.tenant_id, c.membership_id) = (m.tenant_id, m.id) AND c.revoked_at IS NULL
                WHERE m.tenant_id = $1 AND (c.id IS NOT NULL OR (m.state = 'active' AND u.state IN ('active', 'pending') AND e.id IS NOT NULL))
                ORDER BY u.display_name, m.id
                """, tenant);
            var employees = await TenantStore.ReadAsync(query, row => new WorkNfcEmployee(row.GetGuid(0), row.GetString(1),
                row.IsDBNull(2) ? null : row.GetGuid(2), row.IsDBNull(2) ? null : row.GetString(3)), cancellationToken);
            return Results.Ok(new { enabled, site, employees });
        }
    }
}
#endif
