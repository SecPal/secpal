// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private DateOnly Today => DateOnly.FromDateTime(now);

    private bool Has(TenantPermission permission) => (Permissions & (int)permission) == (int)permission;

    private Guid[]? Scopes(TenantPermission permission) => Has(permission) ? null : grants
        .Where(grant => grant.EstablishmentId.HasValue && grant.IsActive(now)
            && (grant.Permissions & (int)permission) == (int)permission)
        .Select(grant => grant.EstablishmentId!.Value).Distinct().ToArray();

    private bool InScope(TenantPermission permission, Guid establishment) =>
        Scopes(permission) is not { } allowed || allowed.Contains(establishment);

    private async Task<EstablishmentSummary[]> EstablishmentsAsync(Guid[]? scopes)
    {
        await using var query = connection.Command("""
            SELECT id, name, location, is_default FROM secpal.establishment
            WHERE tenant_id = $1 AND ($2::uuid[] IS NULL OR id = ANY($2))
            ORDER BY is_default DESC, name, id
            """, tenant, PersonnelInput.Db(scopes));
        return await TenantStore.ReadAsync(query, row => new EstablishmentSummary(row.GetGuid(0), row.GetString(1),
            Text(row, 2), row.GetBoolean(3)), cancellationToken);
    }

    internal async Task<IResult> ListEstablishmentsAsync()
    {
        var allowed = Scopes(TenantPermission.ReadOrganization);
        return allowed is { Length: 0 } ? TenantStore.Denied("permission") : Results.Ok(await EstablishmentsAsync(allowed));
    }

    internal async Task<IResult> SaveEstablishmentAsync(Guid? id, EstablishmentInput input)
    {
        if (id is null ? !Has(TenantPermission.ManageOrganization)
            : !InScope(TenantPermission.ManageOrganization, id.Value))
        {
            return TargetUnavailable();
        }

        await using var query = id is null
            ? connection.Command("""
                INSERT INTO secpal.establishment (tenant_id, name, location) VALUES ($1, $2, $3)
                ON CONFLICT DO NOTHING
                """, tenant, input.Name, PersonnelInput.Db(input.Location))
            : connection.Command("""
                UPDATE secpal.establishment SET name = CASE WHEN $5 THEN $2 ELSE name END, location = $3
                WHERE tenant_id = $1 AND id = $4 AND (NOT $5 OR NOT EXISTS (SELECT 1 FROM secpal.establishment
                    WHERE tenant_id = $1 AND id <> $4 AND lower(name) = lower($2)))
                """, tenant, input.Name, PersonnelInput.Db(input.Location), id.Value, Has(TenantPermission.ManageOrganization));
        return await query.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    private const string DirectorySql = """
        SELECT e.id AS employee_id, e.reference, e.given_name, e.family_name,
            unit.id AS establishment_id, unit.name AS establishment_name,
            CASE WHEN ($3::uuid[] IS NULL OR unit.id = ANY($3)) THEN
                CASE WHEN EXISTS (SELECT 1 FROM secpal.employment_period p
                    WHERE p.tenant_id = e.tenant_id AND p.employee_id = e.id AND p.starts_on <= $4
                        AND (p.ends_before IS NULL OR p.ends_before > $4)) THEN 'current'
                    WHEN EXISTS (SELECT 1 FROM secpal.employment_period p
                        WHERE p.tenant_id = e.tenant_id AND p.employee_id = e.id AND p.starts_on > $4) THEN 'planned'
                    WHEN EXISTS (SELECT 1 FROM secpal.employment_period p
                        WHERE p.tenant_id = e.tenant_id AND p.employee_id = e.id) THEN 'completed'
                    ELSE 'none' END
            ELSE NULL END AS employment_state, e.email, e.phone
        FROM secpal.employee e
        JOIN secpal.employee_home home ON (home.tenant_id, home.employee_id) = (e.tenant_id, e.id)
        JOIN secpal.establishment unit ON (unit.tenant_id, unit.id) = (home.tenant_id, home.establishment_id)
        WHERE e.tenant_id = $1 AND ($2::uuid[] IS NULL OR unit.id = ANY($2))
        """;

    internal async Task<IResult> ListEmployeesAsync(string search, Guid? unit, string? state, int offset)
    {
        var allowed = Scopes(TenantPermission.ReadPersonnel);
        if (allowed is { Length: 0 })
        {
            return TenantStore.Denied("permission");
        }

        await using var query = connection.Command($"""
            SELECT * FROM ({DirectorySql}
                AND ($5::uuid IS NULL OR unit.id = $5)
                AND strpos(lower(e.reference || ' ' || e.given_name || ' ' || e.family_name), lower($6)) > 0) directory
            WHERE $7::text IS NULL OR employment_state = $7
            ORDER BY family_name, given_name, employee_id LIMIT 51 OFFSET $8
            """, tenant, PersonnelInput.Db(allowed), PersonnelInput.Db(Scopes(TenantPermission.ReadEmployment)),
            Today, PersonnelInput.Db(unit), search, PersonnelInput.Db(state), offset);
        var employees = await TenantStore.ReadAsync(query, ReadEmployeeSummary, cancellationToken);
        var creation = Scopes(TenantPermission.ManagePersonnel);
        var units = allowed is null || creation is null ? null : allowed.Union(creation).ToArray();
        return Results.Ok(new PersonnelDirectory(employees.Take(50).ToArray(), await EstablishmentsAsync(units),
            employees.Length > 50, offset));
    }

    internal async Task<IResult> EmployeeAsync(Guid id)
    {
        var allowed = Scopes(TenantPermission.ReadPersonnel);
        await using var query = connection.Command($"""
            {DirectorySql} AND e.id = $5
            """, tenant, PersonnelInput.Db(allowed), PersonnelInput.Db(Scopes(TenantPermission.ReadEmployment)), Today, id);
        EmployeeSummary summary;
        EmployeeInput employee;
        await using (var row = await query.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return TargetUnavailable();
            }

            summary = ReadEmployeeSummary(row);
            employee = new EmployeeInput(summary.Reference, summary.GivenName, summary.FamilyName, Text(row, 7), Text(row, 8));
        }

        var scopeMask = grants.Where(grant => grant.EstablishmentId == summary.EstablishmentId && grant.IsActive(now))
            .Aggregate(Permissions, (mask, grant) => mask | grant.Permissions);
        return Results.Ok(new EmployeeDetails(summary, employee, scopeMask,
            await PlacementsAsync(id, allowed),
            InScope(TenantPermission.ReadEmployment, summary.EstablishmentId) ? await EmploymentAsync(id) : null,
            InScope(TenantPermission.ReadQualifications, summary.EstablishmentId) ? await QualificationsAsync(id) : null,
            hardware && Has(TenantPermission.LinkPersonnel) ? await EmployeeLinkAsync(id) : null,
            await EstablishmentsAsync(Scopes(TenantPermission.ManagePersonnel))));
    }

    internal async Task<IResult> CreateEmployeeAsync(NewEmployee request, EmployeeInput employee)
    {
        if (!Has(TenantPermission.ManagePersonnel) || (await EstablishmentsAsync([request.EstablishmentId])).Length != 1)
        {
            return TargetUnavailable();
        }

        await using var query = connection.Command("""
            INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name, email, phone)
            VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING id
            """, [tenant, .. employee.Parameters()]);
        if (await query.ExecuteScalarAsync(cancellationToken) is not Guid id)
        {
            return Changed();
        }

        await AddPlacementAsync(id, request.EstablishmentId, request.PlacementStartsOn);
        return Results.Created("", new TenantReference(id));
    }

    internal async Task<IResult> UpdateEmployeeAsync(Guid id, EmployeeInput input)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.ManagePersonnel) is null)
        {
            return TargetUnavailable();
        }

        await using var query = connection.Command("""
            UPDATE secpal.employee SET reference = CASE WHEN $8 THEN $3 ELSE reference END,
                given_name = $4, family_name = $5, email = $6, phone = $7
            WHERE tenant_id = $1 AND id = $2
                AND (NOT $8 OR NOT EXISTS (SELECT 1 FROM secpal.employee
                    WHERE tenant_id = $1 AND id <> $2 AND lower(reference) = lower($3)))
            """, [tenant, id, .. input.Parameters(), Has(TenantPermission.ManagePersonnel)]);
        return await query.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    internal async Task<IResult> TransferAsync(Guid id, TransferEmployee request)
    {
        if (request.StartsOn < Today)
        {
            return Results.BadRequest();
        }

        if (await EmployeeHomeAsync(id, TenantPermission.ManagePersonnel) is null
            || !InScope(TenantPermission.ManagePersonnel, request.EstablishmentId)
            || await IsOwnEmployeeAsync(id) || (await EstablishmentsAsync([request.EstablishmentId])).Length != 1)
        {
            return TargetUnavailable();
        }

        var latest = (await PlacementsAsync(id, null)).FirstOrDefault();
        if (latest is null || !InScope(TenantPermission.ManagePersonnel, latest.EstablishmentId))
        {
            return TargetUnavailable();
        }

        if (latest.EstablishmentId == request.EstablishmentId || latest.StartsOn >= request.StartsOn)
        {
            return Changed();
        }

        await using var close = connection.Command("""
            UPDATE secpal.employee_placement SET ends_before = $3 WHERE tenant_id = $1 AND id = $2 AND ends_before IS NULL
            """, tenant, latest.Id, request.StartsOn);
        if (await close.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Changed();
        }

        await AddPlacementAsync(id, request.EstablishmentId, request.StartsOn);
        return Results.NoContent();
    }

    private async Task AddPlacementAsync(Guid employeeId, Guid unitId, DateOnly date)
    {
        await using var query = connection.Command("""
            INSERT INTO secpal.employee_placement (tenant_id, employee_id, employee_key, establishment_id, starts_on)
            SELECT $1, $2, range_key, $3, $4 FROM secpal.employee WHERE tenant_id = $1 AND id = $2
            """, tenant, employeeId, unitId, date);
        await query.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<PlacementSummary[]> PlacementsAsync(Guid employeeId, Guid[]? scopes)
    {
        await using var query = connection.Command("""
            SELECT p.id, e.id, e.name, p.starts_on, p.ends_before FROM secpal.employee_placement p
            JOIN secpal.establishment e ON (e.tenant_id, e.id) = (p.tenant_id, p.establishment_id)
            WHERE p.tenant_id = $1 AND p.employee_id = $2 AND ($3::uuid[] IS NULL OR e.id = ANY($3))
            ORDER BY p.starts_on DESC
            """, tenant, employeeId, PersonnelInput.Db(scopes));
        return await TenantStore.ReadAsync(query, row => new PlacementSummary(row.GetGuid(0), row.GetGuid(1),
            row.GetString(2), row.GetFieldValue<DateOnly>(3), Date(row, 4)), cancellationToken);
    }

    private async Task<Guid?> EmployeeHomeAsync(Guid employeeId, TenantPermission permission)
    {
        var allowed = Scopes(permission);
        if (allowed is { Length: 0 })
        {
            return null;
        }

        await using var query = connection.Command("""
            SELECT establishment_id FROM secpal.employee_home WHERE tenant_id = $1 AND employee_id = $2
                AND ($3::uuid[] IS NULL OR establishment_id = ANY($3))
            """, tenant, employeeId, PersonnelInput.Db(allowed));
        return await query.ExecuteScalarAsync(cancellationToken) is Guid id ? id : null;
    }

    private async Task<Guid?> EmployeeLinkAsync(Guid employeeId)
    {
        await using var query = connection.Command("""
            SELECT membership_id FROM secpal.employee_membership
            WHERE tenant_id = $1 AND employee_id = $2 AND unlinked_at IS NULL
            """, tenant, employeeId);
        return await query.ExecuteScalarAsync(cancellationToken) is Guid id ? id : null;
    }

    private async Task<bool> IsOwnEmployeeAsync(Guid employeeId) => await EmployeeLinkAsync(employeeId) == membershipId;

    private static EmployeeSummary ReadEmployeeSummary(NpgsqlDataReader row) => new(row.GetGuid(0), row.GetString(1),
        row.GetString(2), row.GetString(3), row.GetGuid(4), row.GetString(5), Text(row, 6));

    private static string? Text(NpgsqlDataReader row, int field) => row.IsDBNull(field) ? null : row.GetString(field);
    private static DateOnly? Date(NpgsqlDataReader row, int field) => row.IsDBNull(field) ? null : row.GetFieldValue<DateOnly>(field);
    private static DateTime? Timestamp(NpgsqlDataReader row, int field) => row.IsDBNull(field) ? null : row.GetDateTime(field);
}
