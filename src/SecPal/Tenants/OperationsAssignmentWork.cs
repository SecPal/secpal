// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    internal async Task<IResult> SiteResponsibilityOptionsAsync(Guid site)
    {
        if (!await CanChangeSiteAsync(site, TenantPermission.ManageOperationalAssignments))
        {
            return TargetUnavailable();
        }

        var members = await MembershipsAsync(activeOnly: true);
        return Results.Ok(new SiteResponsibilityOptions(await OperationalEstablishmentsAsync(),
            members.Select(member => new SiteResponsibilityMember(member.Id, member.DisplayName)).ToArray()));
    }

    private async Task<OperationalHistory[]> SiteEstablishmentHistoryAsync(Guid site)
    {
        await using var query = connection.Command("""
            SELECT e.id, e.name, p.starts_on, p.ends_before
            FROM secpal.site_establishment p JOIN secpal.establishment e ON (e.tenant_id, e.id) = (p.tenant_id, p.establishment_id)
            WHERE p.tenant_id = $1 AND p.site_id = $2 ORDER BY p.starts_on DESC
            """, tenant, site);
        return await TenantStore.ReadAsync(query, ReadOperationalHistory, cancellationToken);
    }

    private async Task<OperationalHistory[]> SiteResponsibilityHistoryAsync(Guid site)
    {
        await using var query = connection.Command("""
            SELECT m.id, u.display_name, p.starts_on, p.ends_before
            FROM secpal.site_responsibility p JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (p.tenant_id, p.membership_id)
            JOIN secpal.user_identity u ON u.account_id = m.account_id
            WHERE p.tenant_id = $1 AND p.site_id = $2 ORDER BY p.starts_on DESC
            """, tenant, site);
        return await TenantStore.ReadAsync(query, ReadOperationalHistory, cancellationToken);
    }

    internal async Task<IResult> ChangeSiteEstablishmentAsync(Guid id, OperationalTarget request)
    {
        if (request.StartsOn < today)
        {
            return Results.BadRequest();
        }

        if (!await CanChangeSiteAsync(id, TenantPermission.ManageOperationalAssignments)
            || request.TargetId is { } unit && (await EstablishmentsAsync([unit])).Length != 1)
        {
            return TargetUnavailable();
        }

        var last = (await SiteEstablishmentHistoryAsync(id)).FirstOrDefault();
        if (!await CloseOperationalAssignmentAsync("site_establishment", "site_id", id, last, request))
        {
            return Changed();
        }

        if (request.TargetId is { } target)
        {
            await AddSiteEstablishmentAsync(id, target, request.StartsOn, initialAccessBoundary: false);
        }

        return Results.NoContent();
    }

    private const string WithdrawableSiteEstablishmentAccess = """
        assignment.tenant_id = $1 AND assignment.site_id = $2
        AND (assignment.ends_before IS NULL OR assignment.ends_before > $3)
        """;

    private async Task<bool> HasWithdrawableSiteEstablishmentAccessAsync(Guid id)
    {
        await using var query = connection.Command($"""
            SELECT EXISTS (SELECT 1 FROM secpal.site_establishment assignment
                WHERE {WithdrawableSiteEstablishmentAccess} AND {SiteAccessBoundary})
            """, tenant, id, today);
        return await query.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<IResult> WithdrawSiteEstablishmentAccessAsync(Guid id)
    {
        if (!MaySetSiteEstablishmentAccess() || !await CanChangeSiteAsync(id, TenantPermission.ReadSites))
        {
            return TargetUnavailable();
        }

        await using var update = connection.Command($"""
            UPDATE secpal.site_establishment assignment SET access_withdrawn_at = $4, access_withdrawn_by = $5
            WHERE {WithdrawableSiteEstablishmentAccess} AND {SiteAccessBoundary}
            """, tenant, id, today, now, membershipId);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    private async Task AddSiteEstablishmentAsync(Guid id, Guid unit, DateOnly startsOn, bool initialAccessBoundary)
    {
        await using var insert = connection.Command("""
            INSERT INTO secpal.site_establishment (tenant_id, site_id, site_key, establishment_id, starts_on, initial_access_boundary)
            SELECT $1,$2,range_key,$3,$4,$5 FROM secpal.customer_site WHERE tenant_id=$1 AND id=$2
            """, tenant, id, unit, startsOn, initialAccessBoundary);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    internal async Task<IResult> ChangeSiteResponsibilityAsync(Guid id, OperationalTarget request)
    {
        if (request.StartsOn < today)
        {
            return Results.BadRequest();
        }

        if (!await CanChangeSiteAsync(id, TenantPermission.ManageOperationalAssignments)
            || request.TargetId is { } member && await FindMembershipAsync(member) is not { Active: true })
        {
            return TargetUnavailable();
        }

        var last = (await SiteResponsibilityHistoryAsync(id)).FirstOrDefault();
        if (!await CloseOperationalAssignmentAsync("site_responsibility", "site_id", id, last, request))
        {
            return Changed();
        }

        if (request.TargetId is { } target)
        {
            await using var insert = connection.Command("""
                INSERT INTO secpal.site_responsibility (tenant_id, site_id, site_key, membership_id, starts_on)
                SELECT $1,$2,range_key,$3,$4 FROM secpal.customer_site WHERE tenant_id=$1 AND id=$2
                """, tenant, id, target, request.StartsOn);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        return Results.NoContent();
    }

    internal async Task<IResult> EmployeeHomeSitesAsync(Guid employee)
    {
        if (!Has(TenantPermission.ReadSites) || await EmployeeHomeAsync(employee, TenantPermission.ReadPersonnel) is null)
        {
            return TargetUnavailable();
        }

        return Results.Ok(new EmployeeHomeSites(await HomeSiteHistoryAsync(employee), await SiteOptionsAsync(null), today));
    }

    internal async Task<IResult> ChangeEmployeeHomeSiteAsync(Guid employee, OperationalTarget request)
    {
        if (request.StartsOn < today)
        {
            return Results.BadRequest();
        }

        if (!Has(TenantPermission.ReadSites) || await EmployeeHomeAsync(employee, TenantPermission.ReadPersonnel) is null
            || request.TargetId is { } site && (await SiteOptionsAsync([site])).Length != 1)
        {
            return TargetUnavailable();
        }

        var last = (await HomeSiteHistoryAsync(employee)).FirstOrDefault();
        if (!await CloseOperationalAssignmentAsync("employee_home_site", "employee_id", employee, last, request))
        {
            return Changed();
        }

        if (request.TargetId is { } target)
        {
            await using var insert = connection.Command("""
                INSERT INTO secpal.employee_home_site (tenant_id, employee_id, employee_key, site_id, starts_on)
                SELECT $1,$2,range_key,$3,$4 FROM secpal.employee WHERE tenant_id=$1 AND id=$2
                """, tenant, employee, target, request.StartsOn);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        return Results.NoContent();
    }

    private async Task<OperationalHistory[]> HomeSiteHistoryAsync(Guid employee)
    {
        await using var query = connection.Command("""
            SELECT s.id, s.name, p.starts_on, p.ends_before
            FROM secpal.employee_home_site p JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (p.tenant_id, p.site_id)
            WHERE p.tenant_id = $1 AND p.employee_id = $2 ORDER BY p.starts_on DESC
            """, tenant, employee);
        return await TenantStore.ReadAsync(query, ReadOperationalHistory, cancellationToken);
    }

    // Only the three fixed relation and key names above reach this statement.
    private async Task<bool> CloseOperationalAssignmentAsync(string relation, string key, Guid id, OperationalHistory? last,
        OperationalTarget request)
    {
        if (last is null || last.EndsBefore is not null)
        {
            return request.TargetId.HasValue && (last is null || last.EndsBefore <= request.StartsOn);
        }

        if (last.TargetId == request.TargetId || request.StartsOn <= last.StartsOn)
        {
            return false;
        }

        await using var update = connection.Command($"""
            UPDATE secpal.{relation} SET ends_before = $3 WHERE tenant_id = $1 AND {key} = $2
                AND starts_on = $4 AND ends_before IS NULL
            """, tenant, id, request.StartsOn, last.StartsOn);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private static OperationalHistory ReadOperationalHistory(NpgsqlDataReader row) => new(row.GetGuid(0), row.GetString(1),
        row.GetFieldValue<DateOnly>(2), Date(row, 3));
}
