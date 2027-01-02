// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork(NpgsqlConnection connection, Guid tenant, Guid membershipId, Guid actor, DateTime now, DateOnly today, bool hardware,
    TenantGrant[] grants, CancellationToken cancellationToken)
{
    internal long Permissions { get; } = grants.Where(grant => grant.EstablishmentId is null && grant.SiteId is null && grant.IsActive(now))
        .Aggregate(0L, (mask, grant) => mask | grant.Permissions);

    // A JSON number can carry at most 53 independent bits in the WebView.
    private static long BaseRights(long mask) => mask & (long)TenantPermission.BaseCatalog;
    private static int DutyRights(long mask, DutyAction actions) => (int)(mask >> 53) | ((int)actions << 9);

    private DutyAction CompanyActions { get; } = grants.Where(g => g.EstablishmentId is null && g.SiteId is null && g.IsActive(now))
        .Aggregate((DutyAction)0, (mask, grant) => mask | grant.Actions);

    private static (long Permissions, DutyAction Actions) Masks(IEnumerable<TenantGrant> source) =>
        source.Aggregate((Permissions: 0L, Actions: (DutyAction)0),
            (mask, grant) => (mask.Permissions | grant.Permissions, mask.Actions | grant.Actions));

    internal bool HardwareVerified => hardware;
    internal Guid? WorkEndpoint { get; set; }

    private static IResult Changed() => Results.Conflict();
    private static IResult TargetUnavailable() => TenantStore.Denied("target");

    internal async Task<IResult> EffectiveAsync()
    {
        var next = grants.Select(grant => grant.ValidFrom > now ? grant.ValidFrom : grant.ValidUntil).Min();
        var scopeMasks = grants.Where(grant => grant.EstablishmentId.HasValue && grant.IsActive(now))
            .GroupBy(grant => grant.EstablishmentId!.Value)
            .ToDictionary(group => group.Key, group => Masks(group));
        var scopes = scopeMasks.Count == 0 ? [] : (await EstablishmentsAsync(scopeMasks.Keys.ToArray()))
            .Select(unit => Scope(unit.Id, unit.Name, scopeMasks[unit.Id])).ToArray();
        var siteMasks = grants.Where(grant => grant.SiteId.HasValue && grant.IsActive(now))
            .GroupBy(grant => grant.SiteId!.Value)
            .ToDictionary(group => group.Key, group => Masks(group));
        var siteScopes = siteMasks.Count == 0 ? [] : (await SiteOptionsAsync(siteMasks.Keys.ToArray()))
            .Select(site => Scope(site.Id, site.Name, siteMasks[site.Id])).ToArray();
        return Results.Ok(new EffectiveTenantPermission(BaseRights(Permissions), hardware, next, scopes, siteScopes, DutyRights(Permissions, CompanyActions)));

        static PersonnelScope Scope(Guid id, string name, (long Permissions, DutyAction Actions) mask) =>
            new(id, name, BaseRights(mask.Permissions), DutyRights(mask.Permissions, mask.Actions));
    }

    internal async Task<IResult> ProfileAsync()
    {
        await using var command = connection.Command("""
            SELECT legal_name, legal_form, trading_name, street, postal_code, city, country FROM secpal.tenant WHERE id = $1
            """, tenant);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? Results.Ok(new TenantProfile(row.GetString(0), row.GetString(1), row.IsDBNull(2) ? null : row.GetString(2),
                row.GetString(3), row.GetString(4), row.GetString(5), row.GetString(6)))
            : TargetUnavailable();
    }

    internal async Task<IResult> UpdateProfileAsync(TenantProfile profile)
    {
        await using var command = connection.Command("""
            UPDATE secpal.tenant SET legal_name = $2, legal_form = $3, trading_name = $4, street = $5,
                postal_code = $6, city = $7, country = $8 WHERE id = $1
            """, [tenant, .. profile.Parameters()]);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    private async Task<TenantMembership[]> MembershipsAsync(bool activeOnly = false, bool includePendingBadge = false)
    {
        await using var command = connection.Command("""
            SELECT m.id, m.account_id, u.display_name,
                CASE WHEN m.state = 'active' AND m.tenant_epoch <> t.authority_epoch THEN 'review' ELSE m.state END
            FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id
            JOIN secpal.tenant t ON t.id = m.tenant_id
            WHERE m.tenant_id = $1 AND (NOT $2 OR (m.state = 'active' AND m.tenant_epoch = t.authority_epoch
                AND (u.state = 'active' OR ($3 AND u.state = 'pending'))))
            ORDER BY u.display_name, m.id
            """, tenant, activeOnly, includePendingBadge && await CanPrepareBadgeMembershipAsync());
        return await TenantStore.ReadAsync(command, row => new TenantMembership(row.GetGuid(0), row.GetGuid(1),
            row.GetString(2), row.GetString(3)), cancellationToken);
    }

    internal async Task<IResult> ListMembershipsAsync() => Results.Ok(await MembershipsAsync());

    internal async Task<IResult> AddMembershipAsync(Guid target)
    {
        if (target == actor)
        {
            return TargetUnavailable();
        }

        await using var command = connection.Command("""
            INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
            SELECT t.installation_id, t.id, u.account_id, t.authority_epoch FROM secpal.tenant t JOIN secpal.user_identity u ON u.installation_id = t.installation_id
            WHERE t.id = $1 AND u.account_id = $2 AND (u.state = 'active' OR ($3 AND u.state = 'pending'))
            ON CONFLICT DO NOTHING
            """, tenant, target, await CanPrepareBadgeMembershipAsync());
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> ChangeMembershipAsync(Guid target, string state)
    {
        var found = await FindMembershipAsync(target);
        if (found is not { } membership || membership.Account == actor || (state == "active" && !membership.AccountActive))
        {
            return TargetUnavailable();
        }

        if (state != "active")
        {
            await using var assignments = connection.Command("""
                SELECT r.permissions, a.valid_from, a.valid_until, a.establishment_id, a.employment_period_id, a.site_id, r.duty_actions
                FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
                JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (a.tenant_id, a.tenant_epoch)
                JOIN secpal.user_identity u ON u.account_id = $4 AND u.authority_epoch = a.identity_epoch
                WHERE a.tenant_id = $1 AND a.membership_id = $2 AND a.revoked_at IS NULL
                    AND (a.valid_until IS NULL OR a.valid_until > $3)
                """, tenant, target, now, membership.Account);
            var held = await TenantStore.ReadAsync(assignments, row => new TenantGrant(row.GetInt64(0), row.GetDateTime(1),
                row.IsDBNull(2) ? null : row.GetDateTime(2), row.IsDBNull(3) ? null : row.GetGuid(3),
                row.IsDBNull(4) ? null : row.GetGuid(4), true, row.IsDBNull(5) ? null : row.GetGuid(5), (DutyAction)row.GetInt32(6)), cancellationToken);
            if (held.Any(grant => !MayDelegate(TenantPermission.ManageMemberships, grant.Permissions,
                    grant.ValidFrom > now ? grant.ValidFrom : now, grant.ValidUntil, grant.Actions)))
            {
                return TenantStore.Denied("delegation");
            }
        }

        await using var command = connection.Command("""
            UPDATE secpal.tenant_membership m SET state = $3,
                tenant_epoch = CASE WHEN $3 = 'active' THEN t.authority_epoch ELSE m.tenant_epoch END
            FROM secpal.tenant t WHERE m.tenant_id = $1 AND t.id = m.tenant_id AND m.id = $2
                AND m.state <> 'revoked'
                AND (m.state <> $3 OR ($3 = 'active' AND m.tenant_epoch <> t.authority_epoch))
            """, tenant, target, state);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Changed();
        }

        if (state != "active")
        {
            await using var revoke = connection.Command("""
                UPDATE secpal.tenant_assignment SET revoked_at = $3
                WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL
                    AND (valid_until IS NULL OR valid_until > $3)
                """, tenant, target, now);
            await revoke.ExecuteNonQueryAsync(cancellationToken);
        }

        return Results.NoContent();
    }

    private async Task<TenantRole[]> RolesAsync()
    {
        await using var command = connection.Command("""
            SELECT id, name, permissions, duty_actions FROM secpal.tenant_role WHERE tenant_id = $1 ORDER BY name, id
            """, tenant);
        return await TenantStore.ReadAsync(command, row => new TenantRole(row.GetGuid(0), row.GetString(1), BaseRights(row.GetInt64(2)), DutyRights(row.GetInt64(2), (DutyAction)row.GetInt32(3))),
            cancellationToken);
    }

    internal async Task<IResult> ListRolesAsync() => Results.Ok(await RolesAsync());

    private async Task<(long Permissions, DutyAction Actions)?> RoleMaskAsync(Guid role)
    {
        await using var command = connection.Command("""
            SELECT permissions, duty_actions FROM secpal.tenant_role WHERE tenant_id = $1 AND id = $2
            """, tenant, role);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? (row.GetInt64(0), (DutyAction)row.GetInt32(1)) : null;
    }

    internal async Task<IResult> DefineRoleAsync(string name, long permissions, DutyAction actions)
    {
        if (!MayDelegate(TenantPermission.ManageRoles, permissions, now, now, actions))
        {
            return TenantStore.Denied("delegation");
        }

        await using var command = connection.Command("""
            INSERT INTO secpal.tenant_role (tenant_id, name, permissions, duty_actions)
            VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
            """, tenant, name, permissions, (int)actions);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    internal async Task<IResult> RenameRoleAsync(Guid target, string name)
    {
        if (await RoleMaskAsync(target) is not { } role) return TargetUnavailable();
        if (!MayDelegate(TenantPermission.ManageRoles, role.Permissions, now, now, role.Actions))
        {
            return TenantStore.Denied("delegation");
        }

        await using var command = connection.Command("""
            UPDATE secpal.tenant_role SET name = $3 WHERE tenant_id = $1 AND id = $2
                AND NOT EXISTS (SELECT 1 FROM secpal.tenant_role WHERE tenant_id = $1 AND name = $3 AND id <> $2)
            """, tenant, target, name);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> ListAssignmentsAsync()
    {
        var roles = (await RolesAsync()).Where(role => MayDelegate(TenantPermission.ManageAssignments, role.Combined, now, now, role.Actions))
            .ToArray();
        var sites = roles.Any(role => (role.Combined & ~(long)TenantPermission.SiteScoped) == 0)
            ? await ReadableSiteOptionsAsync() : [];
        await using var command = connection.Command("""
            SELECT a.id, a.membership_id, a.role_id, u.display_name, r.name, a.valid_from, a.valid_until,
                CASE WHEN a.revoked_at IS NOT NULL THEN 'revoked'
                    WHEN a.valid_until <= $2 THEN 'expired'
                    WHEN a.identity_epoch <> u.authority_epoch OR a.tenant_epoch <> t.authority_epoch
                        OR m.tenant_epoch <> t.authority_epoch OR m.state <> 'active' OR u.state <> 'active' THEN 'inactive'
                    WHEN a.site_id IS NOT NULL AND site.deactivated_at IS NOT NULL THEN 'inactive'
                    WHEN a.valid_from > $2 THEN 'future'
                    WHEN NOT secpal.employment_assignment_active(a, $3) THEN 'employment'
                    ELSE 'active' END, a.establishment_id, a.employment_period_id, a.site_id, r.permissions, r.duty_actions
            FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (a.tenant_id, a.membership_id)
            JOIN secpal.user_identity u ON u.account_id = m.account_id
            JOIN secpal.tenant t ON t.id = a.tenant_id
            LEFT JOIN secpal.customer_site site ON (site.tenant_id, site.id) = (a.tenant_id, a.site_id)
            WHERE a.tenant_id = $1 AND (a.site_id IS NULL OR a.site_id = ANY($4)) ORDER BY a.valid_from DESC, a.id
            """, tenant, now, today, sites.Select(site => site.Id).ToArray());
        var rows = await TenantStore.ReadAsync(command, row => (Grant: new TenantAssignment(row.GetGuid(0), row.GetGuid(1),
            row.GetGuid(2), row.GetString(3), row.GetString(4), row.GetDateTime(5),
            row.IsDBNull(6) ? null : row.GetDateTime(6), row.GetString(7), row.IsDBNull(8) ? null : row.GetGuid(8),
            row.IsDBNull(9) ? null : row.GetGuid(9), row.IsDBNull(10) ? null : row.GetGuid(10)), Mask: row.GetInt64(11), Actions: (DutyAction)row.GetInt32(12)), cancellationToken);
        var assignments = rows.Where(row => row.Grant.SiteId is null || MayReviewSiteAssignment(row.Grant, row.Mask, row.Actions))
            .Select(row => row.Grant).ToArray();
        var historicalSites = assignments.Where(grant => grant.SiteId.HasValue).Select(grant => grant.SiteId!.Value).ToHashSet();
        return Results.Ok(new TenantAssignmentDirectory(await MembershipsAsync(activeOnly: true, includePendingBadge: true), roles,
            assignments, await EstablishmentsAsync(null), sites.Where(site => site.Active || historicalSites.Contains(site.Id)).ToArray()));
    }

    private bool MayReviewSiteAssignment(TenantAssignment grant, long permissions, DutyAction actions) =>
        grant.Status is "revoked" or "expired"
            ? MayDelegate(TenantPermission.ManageAssignments, permissions, now, now, actions)
            : MayDelegate(TenantPermission.ManageAssignments, permissions,
                grant.ValidFrom < now ? now : grant.ValidFrom, grant.ValidUntil, actions);

    internal async Task<IResult> AssignAsync(CreateTenantAssignment assignment)
    {
        var from = assignment.ValidFrom?.UtcDateTime ?? now;
        var until = assignment.ValidUntil?.UtcDateTime;
        if (from < now || until <= from || assignment.EstablishmentId.HasValue && assignment.SiteId.HasValue)
        {
            return Results.BadRequest();
        }

        var found = await FindMembershipAsync(assignment.MembershipId, allowPendingBadge: assignment.SiteId.HasValue);
        if (found is not { } membership || membership.Account == actor || !membership.Active)
        {
            return TargetUnavailable();
        }

        if (await RoleMaskAsync(assignment.RoleId) is not { } role) return TargetUnavailable();
        var permissions = role.Permissions;
        if ((!membership.AccountActive && ((permissions & ~(long)OrdinaryBadgePermissions) != 0 || role.Actions != 0))
            || !MayDelegate(TenantPermission.ManageAssignments, permissions, from, until, role.Actions))
        {
            return TenantStore.Denied("delegation");
        }

        if (assignment.EstablishmentId is { } unit
            && ((permissions & ~(long)TenantPermission.EstablishmentScoped) != 0
                || (await EstablishmentsAsync([unit])).Length != 1))
        {
            return TargetUnavailable();
        }

        if (assignment.SiteId is { } site
            && ((permissions & ~(long)TenantPermission.SiteScoped) != 0 || !await CanChangeSiteAsync(site, TenantPermission.ReadSites)))
        {
            return TargetUnavailable();
        }

        AssignmentEmployment? employment = null;
        if (assignment.EmploymentPeriodId is { } period)
        {
            if (!Has(TenantPermission.LinkPersonnel | TenantPermission.ReadEmployment)
                || (permissions & ~(long)TenantPermission.EmploymentDependent) != 0)
            {
                return TenantStore.Denied("delegation");
            }

            employment = await FindAssignmentEmploymentAsync(assignment.MembershipId, period, from);
            if (employment is null)
            {
                return TargetUnavailable();
            }
        }

        await using var insert = connection.Command("""
            INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id,
                identity_epoch, tenant_epoch, valid_from, valid_until, establishment_id,
                employment_employee_id, employment_period_id, employment_link_id, site_id)
            SELECT $1, $2, $3, $1, $4, authority_epoch, $5, $6, $7, $8, $9, $10, $11 FROM secpal.tenant WHERE id = $1
            """, tenant, assignment.MembershipId, assignment.RoleId, membership.IdentityEpoch, from,
            (object?)until ?? DBNull.Value, (object?)assignment.EstablishmentId ?? DBNull.Value,
            (object?)employment?.EmployeeId ?? DBNull.Value, (object?)assignment.EmploymentPeriodId ?? DBNull.Value,
            (object?)employment?.LinkId ?? DBNull.Value, (object?)assignment.SiteId ?? DBNull.Value);
        return await insert.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    private async Task<AssignmentEmployment?> FindAssignmentEmploymentAsync(Guid targetMembership, Guid period, DateTime from)
    {
        await using var command = connection.Command("""
            SELECT p.employee_id, link.id FROM secpal.employee_membership link
            JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (link.tenant_id, link.employee_id)
            JOIN secpal.tenant t ON t.id = link.tenant_id
            WHERE link.tenant_id = $1 AND link.membership_id = $2 AND p.id = $3 AND link.unlinked_at IS NULL
                AND (p.ends_before IS NULL OR secpal.business_date(t.business_time_zone, $4) < p.ends_before)
            """, tenant, targetMembership, period, from);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new AssignmentEmployment(row.GetGuid(0), row.GetGuid(1)) : null;
    }

    private sealed record AssignmentEmployment(Guid EmployeeId, Guid LinkId);

    internal async Task<IResult> RevokeAssignmentAsync(Guid id)
    {
        await using var lookup = connection.Command("""
            SELECT m.account_id, r.permissions, greatest(a.valid_from, $3), a.valid_until, a.site_id, r.duty_actions
            FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (a.tenant_id, a.membership_id)
            WHERE a.tenant_id = $1 AND a.id = $2 AND a.revoked_at IS NULL AND (a.valid_until IS NULL OR a.valid_until > $3)
            """, tenant, id, now);
        Guid? siteId;
        bool canDelegate;
        await using (var row = await lookup.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken) || row.GetGuid(0) == actor)
            {
                return TargetUnavailable();
            }

            canDelegate = MayDelegate(TenantPermission.ManageAssignments, row.GetInt64(1), row.GetDateTime(2),
                row.IsDBNull(3) ? null : row.GetDateTime(3), (DutyAction)row.GetInt32(5));
            siteId = row.IsDBNull(4) ? null : row.GetGuid(4);
        }

        if (siteId is Guid site && (!canDelegate || await SiteAuthorityAsync(site) is not { } access ||
            (access.Permissions & (long)TenantPermission.ReadSites) == 0))
        {
            return TargetUnavailable();
        }

        if (!canDelegate)
        {
            return TenantStore.Denied("delegation");
        }

        await using var revoke = connection.Command("""
            UPDATE secpal.tenant_assignment SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2
            """, tenant, id, now);
        return await revoke.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    private async Task<(Guid Account, Guid IdentityEpoch, bool Active, bool AccountActive)?> FindMembershipAsync(
        Guid membership, bool allowPendingBadge = false)
    {
        await using var command = connection.Command("""
            SELECT m.account_id, u.authority_epoch, m.state = 'active' AND m.tenant_epoch = t.authority_epoch
                AND (u.state = 'active' OR ($3 AND u.state = 'pending')),
                u.state = 'active'
            FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id
            JOIN secpal.tenant t ON t.id = m.tenant_id
            WHERE m.tenant_id = $1 AND m.id = $2
            """, tenant, membership, allowPendingBadge && await CanPrepareBadgeMembershipAsync());
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? (row.GetGuid(0), row.GetGuid(1), row.GetBoolean(2), row.GetBoolean(3)) : null;
    }

    // This is a ceiling for ordinary WORK, not a role. Keep administrative,
    // release, evidence export, custody and recovery authority out of it.
    internal const TenantPermission OrdinaryBadgePermissions = TenantPermission.ReadSites
        | TenantPermission.ReadGuardLog | TenantPermission.CreateGuardEntry | TenantPermission.ReadGuardHistory
        | TenantPermission.CorrectOwnGuardEntry | TenantPermission.CorrectOtherGuardEntry
        | TenantPermission.CancelGuardEntry | TenantPermission.FlagGuardEntry | TenantPermission.ManageGuardMatters
        | TenantPermission.CreateConfidentialGuardEntry | TenantPermission.ReadConfidentialGuardEntry
        | TenantPermission.ReadEquipment | TenantPermission.IssueEquipment | TenantPermission.ReceiveEquipment
        | TenantPermission.DocumentEquipment | TenantPermission.EquipmentHistory
        | TenantPermission.ReadDuty | TenantPermission.DeclareDuty | TenantPermission.WriteDutyNotice | TenantPermission.AmendDuty;

#if SECPAL_ANDROID_WORK_QUALIFICATION
    private async Task<bool> CanPrepareBadgeMembershipAsync()
    {
        await using var query = connection.Command("""
            SELECT EXISTS (SELECT FROM secpal.work_nfc_policy WHERE tenant_id = $1 AND enabled)
            """, tenant);
        return await query.ExecuteScalarAsync(cancellationToken) is true;
    }
#else
    private static Task<bool> CanPrepareBadgeMembershipAsync() => Task.FromResult(false);
#endif

    private bool MayDelegate(TenantPermission required, long permissions, DateTime from, DateTime? until, DutyAction actions = 0) =>
        grants.Any(grant => grant.IsActive(now) && grant.Covers(required, permissions, from, until, actions));
}
