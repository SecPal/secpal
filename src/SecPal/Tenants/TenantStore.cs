// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Microsoft.Extensions.Caching.Memory;
using Npgsql;
using SecPal.Identity;
using SecPal.Work;

namespace SecPal.Tenants;

internal sealed partial class TenantStore(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings,
    SessionStore sessions, Passkeys passkeys, IMemoryCache attempts)
{
    internal async Task<PersonalTenant[]> PersonalAsync(ManagedSession session, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT * FROM secpal.personal_tenants($1, $2, $3)",
            session.Hash, process.Id, settings.Origin);
        return await ReadAsync(command, row => new PersonalTenant(row.GetGuid(0), row.GetString(1), row.GetString(2),
            row.GetBoolean(3), row.GetBoolean(4), row.GetBoolean(5), row.GetBoolean(6)), cancellationToken);
    }

    internal async Task<bool> SelectAsync(ManagedSession session, Guid membershipId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        await LockAsync(connection, "selection", session.Hash, cancellationToken);
        await using var command = connection.Command("SELECT secpal.select_tenant($1, $2, $3, $4)",
            session.Hash, process.Id, settings.Origin, membershipId);
        attempts.Remove(ReceiptSlot(session));
        var selected = await command.ExecuteScalarAsync(cancellationToken) is true;
        await transaction.CommitAsync(cancellationToken);
        return selected;
    }

    internal async Task<Guid?> EstablishAsync(ManagedSession session, TenantEstablishment request,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TenantHardware.TakeAsync(connection, session, "establish", cancellationToken, request.Binding());
        if (assertion is null || challenge is null)
        {
            return null;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await sessions.CanAdministerAsync(connection, session.Hash, session.AccountId, cancellationToken)
            || await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, challenge, cancellationToken,
                session.AccountId) is null)
        {
            return null;
        }

        await using (var verified = connection.Command("""
            INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, expires_at)
            VALUES ($1, $2, statement_timestamp() + interval '30 seconds')
            ON CONFLICT (session_hash) DO UPDATE SET credential_id = excluded.credential_id, expires_at = excluded.expires_at
            """, session.Hash, assertion.RawId))
        {
            await verified.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var command = connection.Command("""
            SELECT secpal.establish_tenant($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            """, [session.Hash, process.Id, settings.Origin, request.FirstAdministrator, .. request.Profile.Parameters(), request.AdministratorRole]);
        if (await command.ExecuteScalarAsync(cancellationToken) is not Guid created)
        {
            return null;
        }

        await transaction.CommitAsync(cancellationToken);
        return created;
    }

    internal async Task<IResult> WorkAsync(ManagedSession session, Guid intendedMembership, TenantPermission? permission,
        bool requireHardware, Func<TenantWork, Task<IResult>> operation, CancellationToken cancellationToken, Guid? endpoint = null,
        Guid? staticNfcSite = null)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        await LockAsync(connection, "selection", session.Hash, cancellationToken);
        if (staticNfcSite.HasValue && endpoint is { } nativeEndpoint)
        {
            await using var native = connection.Command("SELECT set_config('secpal.static_nfc_endpoint', $1, true)", nativeEndpoint.ToString("N"));
            await native.ExecuteNonQueryAsync(cancellationToken);
        }
        var tenant = await ResolveAsync(connection, session, intendedMembership, cancellationToken);
        if (tenant is null)
        {
            return Denied("membership");
        }

        // Serialize authorization and writes for the same tenant. Locks are taken
        // before evaluating permissions, using Read Committed after every wait.
        await LockAsync(connection, "tenant", tenant.Value.ToByteArray(bigEndian: true), cancellationToken);
        if (!await SetContextAsync(connection, session, tenant.Value, cancellationToken))
        {
            return Denied("membership");
        }

        if (endpoint is Guid nfcEndpoint && staticNfcSite is Guid allowedSite)
        {
            await using var scope = connection.Command("""
                SELECT EXISTS (SELECT FROM secpal.work_nfc_scope($1, $2, $3, $4)
                    WHERE (account_id, tenant_id, membership_id, site_id) = ($5, $6, $7, $8))
                """, settings.Origin, nfcEndpoint, session.Hash, process.Id, session.AccountId, tenant.Value, intendedMembership, allowedSite);
            if (await scope.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return Results.Unauthorized();
            }
        }
        else if (endpoint is Guid workEndpoint)
        {
            if (!await WorkEndpointStore.IsActiveAsync(connection, session, workEndpoint, process.Id, settings.Origin, cancellationToken))
            {
                return Results.Unauthorized();
            }
            await using var approval = connection.Command("SELECT secpal.work_endpoint_approved($1, $2, $3, $4, $5)",
                session.Hash, process.Id, settings.Origin, workEndpoint, intendedMembership);
            if (await approval.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return Denied("work_endpoint");
            }
        }

        var authority = await ReadAuthorityAsync(connection, session, tenant.Value, intendedMembership, cancellationToken, staticNfcSite.HasValue);
        authority.WorkEndpoint = endpoint;
        authority.StaticNfcSite = staticNfcSite;
        authority.ReceiptSlot = ReceiptSlot(session);
        if (permission is { } required && (authority.Permissions & (long)required) == 0)
        {
            return Denied("permission");
        }

        if (requireHardware && !authority.HardwareVerified)
        {
            return Denied("hardware");
        }

        var result = await operation(authority);
        if (result is IStatusCodeHttpResult { StatusCode: >= 400 })
        {
            return result;
        }

        await transaction.CommitAsync(cancellationToken);
        return result;
    }

    private static string ReceiptSlot(ManagedSession session) =>
        "equipment-receipt:" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(session.Hash));

    internal static IResult Denied(string reason) =>
        Results.Json(new TenantDenial(reason), statusCode: StatusCodes.Status403Forbidden);

    private async Task<Guid?> ResolveAsync(NpgsqlConnection connection, ManagedSession session, Guid expected,
        CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT tenant_id FROM secpal.selected_tenant($1, $2, $3) WHERE membership_id = $4
            """, session.Hash, process.Id, settings.Origin, expected);
        return await command.ExecuteScalarAsync(cancellationToken) is Guid tenant ? tenant : null;
    }

    private async Task<bool> SetContextAsync(NpgsqlConnection connection, ManagedSession session, Guid tenant,
        CancellationToken cancellationToken)
    {
        await using (var context = connection.Command("""
            SELECT set_config('secpal.tenant', $1::uuid::text, true), set_config('secpal.session', encode($2, 'hex'), true),
                set_config('secpal.process', replace($3::uuid::text, '-', ''), true), set_config('secpal.origin', $4, true)
            """, tenant, session.Hash, process.Id, settings.Origin))
        {
            await context.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var check = connection.Command("SELECT secpal.tenant_context() = $1", tenant);
        return await check.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal static async Task<TenantWork> ReadAuthorityAsync(NpgsqlConnection connection, ManagedSession session, Guid tenant,
        Guid membership, CancellationToken cancellationToken, bool staticNfc = false)
    {
        DateTime now;
        DateOnly today;
        bool hardware;
        await using (var command = connection.Command("""
            SELECT statement_timestamp(), secpal.business_date(t.business_time_zone, statement_timestamp()),
                secpal.has_tenant_hardware_proof($1, $2, false)
            FROM secpal.tenant t WHERE t.id = $3
            """, session.Hash, session.AccountId, tenant))
        await using (var row = await command.ExecuteReaderAsync(cancellationToken))
        {
            await row.ReadAsync(cancellationToken);
            now = row.GetDateTime(0);
            today = row.GetFieldValue<DateOnly>(1);
            hardware = row.GetBoolean(2);
        }

        await using var authority = connection.Command("""
            SELECT r.permissions, a.valid_from, a.valid_until, a.establishment_id, a.employment_period_id,
                secpal.employment_assignment_active(a, $5), a.site_id, r.duty_actions
            FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            JOIN secpal.live_user_identity u ON u.account_id = $3 AND u.authority_epoch = a.identity_epoch
                AND (u.state = 'active' OR ($6 AND u.state = 'pending'))
            JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (a.tenant_id, a.tenant_epoch)
            WHERE a.tenant_id = $1 AND a.membership_id = $2 AND a.scope_tenant_id = $1 AND a.revoked_at IS NULL
                AND (a.valid_until IS NULL OR a.valid_until > $4)
                AND (a.site_id IS NULL OR EXISTS (SELECT 1 FROM secpal.customer_site s
                    WHERE (s.tenant_id, s.id) = (a.tenant_id, a.site_id) AND s.deactivated_at IS NULL))
            """, tenant, membership, session.AccountId, now, today, staticNfc);
        var permissionMask = staticNfc ? (long)TenantWork.OrdinaryBadgePermissions : -1L;
        var grants = await ReadAsync(authority, row => new TenantGrant(row.GetInt64(0) & permissionMask, row.GetDateTime(1),
            row.IsDBNull(2) ? null : row.GetDateTime(2), row.IsDBNull(3) ? null : row.GetGuid(3),
            row.IsDBNull(4) ? null : row.GetGuid(4), row.GetBoolean(5), row.IsDBNull(6) ? null : row.GetGuid(6),
            staticNfc ? 0 : (DutyAction)row.GetInt32(7)), cancellationToken);
        return new TenantWork(connection, tenant, membership, session.AccountId, now, today, !staticNfc && hardware, grants, cancellationToken);
    }

    internal static async Task LockAsync(NpgsqlConnection connection, string resource, byte[] key,
        CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT pg_advisory_xact_lock(hashtextextended('secpal.' || $1 || ':' || encode($2, 'hex'), 0))
            """, resource, key);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task<T[]> ReadAsync<T>(NpgsqlCommand command, Func<NpgsqlDataReader, T> map,
        CancellationToken cancellationToken)
    {
        var items = new List<T>();
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        while (await rows.ReadAsync(cancellationToken))
        {
            items.Add(map(rows));
        }

        return items.ToArray();
    }
}
