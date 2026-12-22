// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    internal Guid? StaticNfcSite { get; set; }

    internal async Task<IResult> CustomersAsync(string search, bool includeInactive, int offset)
    {
        await using var query = connection.Command("""
            SELECT id, reference, legal_name, deactivated_at IS NULL FROM secpal.customer
            WHERE tenant_id = $1 AND ($3 OR deactivated_at IS NULL)
                AND strpos(lower(reference || ' ' || legal_name || ' ' || coalesce(trading_name, '')), lower($2)) > 0
            ORDER BY legal_name, id LIMIT 51 OFFSET $4
            """, tenant, search, includeInactive, offset);
        var rows = await TenantStore.ReadAsync(query, ReadCustomerOption, cancellationToken);
        return Results.Ok(new CustomerDirectory(rows.Take(50).ToArray(), rows.Length > 50));
    }

    private static CustomerOption ReadCustomerOption(NpgsqlDataReader row) =>
        new(row.GetGuid(0), row.GetString(1), row.GetString(2), row.GetBoolean(3));

    internal async Task<IResult> CustomerAsync(Guid id)
    {
        await using var query = connection.Command("""
            SELECT reference, legal_name, trading_name, street, postal_code, city, country,
                contact_name, email, phone, deactivated_at IS NULL
            FROM secpal.customer WHERE tenant_id = $1 AND id = $2
            """, tenant, id);
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? Results.Ok(new CustomerDetails(id, new CustomerInput(row.GetString(0), row.GetString(1), Text(row, 2),
                ReadOperationsAddress(row, 3), Text(row, 7), Text(row, 8), Text(row, 9)), row.GetBoolean(10)))
            : TargetUnavailable();
    }

    internal async Task<IResult> SaveCustomerAsync(Guid? id, CustomerInput input)
    {
        object[] data = [tenant, input.Reference, input.LegalName, PersonnelInput.Db(input.TradingName),
            .. input.Address.Parameters(), PersonnelInput.Db(input.ContactName), PersonnelInput.Db(input.Email), PersonnelInput.Db(input.Phone)];
        if (id is null)
        {
            await using var insert = connection.Command("""
                INSERT INTO secpal.customer
                    (tenant_id, reference, legal_name, trading_name, street, postal_code, city, country, contact_name, email, phone)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING RETURNING id
                """, data);
            return await insert.ExecuteScalarAsync(cancellationToken) is Guid customer
                ? Results.Created("", new TenantReference(customer)) : Changed();
        }

        if (!input.SameContractingParty)
        {
            return Results.BadRequest();
        }

        await using var update = connection.Command("""
            UPDATE secpal.customer SET legal_name = $3, trading_name = $4, street = $5, postal_code = $6,
                city = $7, country = $8, contact_name = $9, email = $10, phone = $11
            WHERE tenant_id = $1 AND id = $12 AND reference = $2 AND deactivated_at IS NULL
            """, [.. data, id.Value]);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> DeactivateCustomerAsync(Guid id)
    {
        await using var query = connection.Command("""
            UPDATE secpal.customer c SET deactivated_at = $3
            WHERE c.tenant_id = $1 AND c.id = $2 AND c.deactivated_at IS NULL
                AND NOT EXISTS (SELECT 1 FROM secpal.customer_site s
                    WHERE (s.tenant_id, s.customer_id) = (c.tenant_id, c.id) AND s.deactivated_at IS NULL)
            """, tenant, id, now);
        return await query.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    private const string SiteRows = """
        FROM secpal.customer_site s JOIN secpal.customer c ON (c.tenant_id, c.id) = (s.tenant_id, s.customer_id)
        LEFT JOIN secpal.site_establishment assignment ON (assignment.tenant_id, assignment.site_id) = (s.tenant_id, s.id)
            AND assignment.starts_on <= $2 AND (assignment.ends_before IS NULL OR $2 < assignment.ends_before)
        LEFT JOIN secpal.establishment unit ON (unit.tenant_id, unit.id) = (assignment.tenant_id, assignment.establishment_id)
        WHERE s.tenant_id = $1
        """;

    private const string SiteSummaryColumns = """
        s.id, s.reference, s.name, s.city, c.legal_name, s.deactivated_at IS NULL, unit.id, unit.name
        """;

    private const string SiteAccessBoundary = "assignment.initial_access_boundary AND assignment.access_withdrawn_at IS NULL";

    private const string VisibleSiteRows = SiteRows + $"""

            AND ($3 OR (s.deactivated_at IS NULL AND (s.id = ANY($4)
                OR {SiteAccessBoundary} AND unit.id = ANY($5))))
        """;

    private Guid[] DirectSiteScopes(TenantPermission permission) => grants
        .Where(grant => grant.SiteId.HasValue && grant.IsActive(now) && (grant.Permissions & (long)permission) == (long)permission)
        .Select(grant => grant.SiteId!.Value).Distinct().ToArray();

    private (long Permissions, DutyAction Actions, bool Active) SitePermissions(Guid id, Guid? approvedEstablishment, bool active)
    {
        if (!active) return (Permissions, CompanyActions, false);
        var scoped = Masks(grants.Where(grant => grant.IsActive(now)
            && (grant.SiteId == id || approvedEstablishment.HasValue && grant.EstablishmentId == approvedEstablishment)));
        return (Permissions | scoped.Permissions, CompanyActions | scoped.Actions, true);
    }

    private async Task<(long Permissions, DutyAction Actions, bool Active)?> SiteAuthorityAsync(Guid id)
    {
        await using var query = connection.Command($"""
            SELECT s.deactivated_at IS NULL, CASE WHEN {SiteAccessBoundary} THEN unit.id END
            {SiteRows} AND s.id = $3
            """, tenant, today, id);
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken))
        {
            return null;
        }

        var active = row.GetBoolean(0);
        return SitePermissions(id, row.IsDBNull(1) ? null : row.GetGuid(1), active);
    }

    private async Task<bool> CanChangeSiteAsync(Guid id, TenantPermission permission) =>
        await SiteAuthorityAsync(id) is { Active: true } access && (access.Permissions & (long)permission) == (long)permission;

    private bool MaySetSiteEstablishmentAccess() =>
        MayDelegate(TenantPermission.ManageAssignments, (long)TenantPermission.SiteOperations, now, null);

    private (bool All, Guid[] Sites, Guid[] Establishments) SiteVisibility() => (Has(TenantPermission.ReadSites),
        DirectSiteScopes(TenantPermission.ReadSites), Scopes(TenantPermission.ReadSites) ?? []);

    internal async Task<IResult> SitesAsync(string search, Guid? customer, Guid? establishment, string? state, int offset)
    {
        if (customer.HasValue && !Has(TenantPermission.ReadCustomers))
        {
            return TenantStore.Denied("permission");
        }

        var (all, sites, units) = SiteVisibility();
        if (!all && units.Length == 0 && sites.Length == 0)
        {
            return TenantStore.Denied("permission");
        }

        object[] visibility = [tenant, today, all, sites, units, PersonnelInput.Db(customer), PersonnelInput.Db(StaticNfcSite)];
        const string filtersForSite = "AND ($6::uuid IS NULL OR s.customer_id = $6) AND ($7::uuid IS NULL OR s.id = $7)";
        await using var query = connection.Command($"""
            SELECT {SiteSummaryColumns}
            {VisibleSiteRows} {filtersForSite}
                AND ($8::uuid IS NULL OR unit.id = $8)
                AND ($9::text IS NULL OR (s.deactivated_at IS NULL) = ($9 = 'active'))
                AND strpos(lower(s.reference || ' ' || s.name || ' ' || s.city || ' ' || c.legal_name), lower($10)) > 0
            ORDER BY s.name, s.id LIMIT 51 OFFSET $11
            """, [.. visibility, PersonnelInput.Db(establishment), PersonnelInput.Db(state), search, offset]);
        var rows = await TenantStore.ReadAsync(query, ReadSiteSummary, cancellationToken);

        await using var filters = connection.Command($"""
            SELECT DISTINCT unit.id, unit.name
            {VisibleSiteRows} {filtersForSite} AND unit.id IS NOT NULL ORDER BY unit.name, unit.id
            """, visibility);
        var establishments = await TenantStore.ReadAsync(filters, row => new OperationsEstablishmentOption(row.GetGuid(0),
            row.GetString(1)), cancellationToken);
        return Results.Ok(new SiteDirectory(rows.Take(50).ToArray(), establishments, rows.Length > 50, today));
    }

    private static SiteSummary ReadSiteSummary(NpgsqlDataReader row) => new(row.GetGuid(0), row.GetString(1),
        row.GetString(2), row.GetString(3), row.GetString(4), row.GetBoolean(5),
        row.IsDBNull(6) ? null : row.GetGuid(6), Text(row, 7));

    internal async Task<IResult> SiteAsync(Guid id)
    {
        await using var query = connection.Command($"""
            SELECT {SiteSummaryColumns}, s.customer_id, s.location, s.street, s.postal_code, s.city, s.country,
                CASE WHEN {SiteAccessBoundary} THEN unit.id END
            {SiteRows} AND s.id = $3
            """, tenant, today, id);
        SiteSummary summary;
        SiteInput site;
        Guid? customer;
        long permissions;
        DutyAction actions;
        await using (var row = await query.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return TargetUnavailable();
            }

            summary = ReadSiteSummary(row);
            (permissions, actions, _) = SitePermissions(id, row.IsDBNull(14) ? null : row.GetGuid(14), summary.Active);
            if ((permissions & (long)TenantPermission.ReadSites) == 0)
            {
                return TargetUnavailable();
            }

            customer = Has(TenantPermission.ReadCustomers) ? row.GetGuid(8) : null;
            site = new SiteInput(summary.Reference, summary.Name, Text(row, 9), ReadOperationsAddress(row, 10));
        }

        return Results.Ok(new SiteDetails(summary, customer, site, BaseRights(permissions), DutyRights(permissions, actions),
            await SiteActivitiesAsync(id), await SiteEstablishmentHistoryAsync(id), await SiteResponsibilityHistoryAsync(id), today,
            summary.Active && MaySetSiteEstablishmentAccess() && await HasWithdrawableSiteEstablishmentAccessAsync(id)));
    }

    internal async Task<IResult> SiteSetupOptionsAsync()
    {
        if (!Has(TenantPermission.ReadCustomers))
        {
            return TenantStore.Denied("permission");
        }

        await using var query = connection.Command("""
            SELECT id, reference, legal_name, true FROM secpal.customer
            WHERE tenant_id = $1 AND deactivated_at IS NULL ORDER BY legal_name, id
            """, tenant);
        var customers = await TenantStore.ReadAsync(query, ReadCustomerOption, cancellationToken);
        return Results.Ok(new SiteSetupOptions(customers,
            Has(TenantPermission.ManageOperationalAssignments) ? await OperationalEstablishmentsAsync() : []));
    }

    private async Task<OperationsEstablishmentOption[]> OperationalEstablishmentsAsync() => (await EstablishmentsAsync(null))
        .Select(unit => new OperationsEstablishmentOption(unit.Id, unit.Name)).ToArray();

    private async Task<SiteOption[]> SiteOptionsAsync(Guid[]? ids)
    {
        await using var query = connection.Command("""
            SELECT id, reference, name, deactivated_at IS NULL FROM secpal.customer_site
            WHERE tenant_id = $1 AND ($2::uuid[] IS NULL OR id = ANY($2)) AND deactivated_at IS NULL
            ORDER BY name, id
            """, tenant, PersonnelInput.Db(ids));
        return await TenantStore.ReadAsync(query, ReadSiteOption, cancellationToken);
    }

    private async Task<SiteOption[]> ReadableSiteOptionsAsync()
    {
        var (all, sites, units) = SiteVisibility();
        await using var query = connection.Command($"""
            SELECT s.id, s.reference, s.name, s.deactivated_at IS NULL
            {VisibleSiteRows} ORDER BY s.name, s.id
            """, tenant, today, all, sites, units);
        return await TenantStore.ReadAsync(query, ReadSiteOption, cancellationToken);
    }

    private static SiteOption ReadSiteOption(NpgsqlDataReader row) =>
        new(row.GetGuid(0), row.GetString(1), row.GetString(2), row.GetBoolean(3));

    internal async Task<IResult> CreateSiteAsync(NewSite request, SiteInput site)
    {
        if (!Has(TenantPermission.ReadCustomers) || request.EstablishmentId.HasValue &&
            (!Has(TenantPermission.ManageOperationalAssignments) || (await EstablishmentsAsync([request.EstablishmentId.Value])).Length != 1))
        {
            return TargetUnavailable();
        }

        if (request.EstablishmentAccess && !MaySetSiteEstablishmentAccess())
        {
            return TenantStore.Denied("delegation");
        }

        await using var insert = connection.Command("""
            INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, location, street, postal_code, city, country)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9 FROM secpal.customer WHERE tenant_id = $1 AND id = $2 AND deactivated_at IS NULL
            ON CONFLICT DO NOTHING RETURNING id
            """, [tenant, request.CustomerId, site.Reference, site.Name, PersonnelInput.Db(site.Location), .. site.Address.Parameters()]);
        if (await insert.ExecuteScalarAsync(cancellationToken) is not Guid id)
        {
            return Changed();
        }

        if (request.EstablishmentId is { } unit)
        {
            await AddSiteEstablishmentAsync(id, unit, request.StartsOn ?? today, request.EstablishmentAccess);
        }

        return Results.Created("", new TenantReference(id));
    }

    internal async Task<IResult> SaveSiteAsync(Guid id, SiteInput site)
    {
        if (!await CanChangeSiteAsync(id, TenantPermission.ManageSites))
        {
            return TargetUnavailable();
        }

        await using var update = connection.Command("""
            UPDATE secpal.customer_site SET name=$4, location=$5, street=$6, postal_code=$7, city=$8, country=$9
            WHERE tenant_id=$1 AND id=$2 AND reference=$3 AND deactivated_at IS NULL
            """, [tenant, id, site.Reference, site.Name, PersonnelInput.Db(site.Location), .. site.Address.Parameters()]);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> DeactivateSiteAsync(Guid id)
    {
        await using var update = connection.Command("""
            UPDATE secpal.customer_site SET deactivated_at = $3 WHERE tenant_id = $1 AND id = $2 AND deactivated_at IS NULL
            """, tenant, id, now);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return TargetUnavailable();
        }

        await using var end = connection.Command("""
            UPDATE secpal.site_activity SET disabled_at = $3 WHERE tenant_id = $1 AND site_id = $2 AND disabled_at IS NULL
            """, tenant, id, now);
        await end.ExecuteNonQueryAsync(cancellationToken);
        return Results.NoContent();
    }

    private static OperationsAddress ReadOperationsAddress(NpgsqlDataReader row, int field) =>
        new(row.GetString(field), row.GetString(field + 1), row.GetString(field + 2), row.GetString(field + 3));
}
