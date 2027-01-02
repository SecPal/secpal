// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private async Task<EmploymentSummary[]> EmploymentAsync(Guid employeeId)
    {
        await using var query = connection.Command("""
            SELECT p.id, p.starts_on, p.ends_before, p.personal_access AND p.personal_access_epoch = t.authority_epoch,
                CASE WHEN p.personal_access_epoch = t.authority_epoch THEN p.personal_access_until END
            FROM secpal.employment_period p JOIN secpal.tenant t ON t.id = p.tenant_id
            WHERE p.tenant_id = $1 AND p.employee_id = $2 ORDER BY p.starts_on DESC
            """, tenant, employeeId);
        var periods = await TenantStore.ReadAsync(query, row =>
        {
            var start = row.GetFieldValue<DateOnly>(1);
            var end = Date(row, 2);
            return new EmploymentSummary(row.GetGuid(0), start, end,
                start > today ? "planned" : end <= today ? "completed" : "current",
                hardware && Has(TenantPermission.ManagePersonalAccess) && row.GetBoolean(3),
                hardware && Has(TenantPermission.ManagePersonalAccess) ? Date(row, 4) : null, null, []);
        }, cancellationToken);
        await using var terms = connection.Command("""
            SELECT t.period_id, t.effective_on, t.position, t.working_time_basis, t.weekly_minutes, t.confirmed_at
            FROM secpal.employment_terms t JOIN secpal.employment_period p ON (p.tenant_id, p.id) = (t.tenant_id, t.period_id)
            WHERE t.tenant_id = $1 AND p.employee_id = $2 ORDER BY t.effective_on DESC
            """, tenant, employeeId);
        var versions = await TenantStore.ReadAsync(terms, row => (Period: row.GetGuid(0), Version: new EmploymentTermsVersion(
            row.GetFieldValue<DateOnly>(1), row.GetString(2), row.GetString(3), row.IsDBNull(4) ? null : row.GetInt32(4),
            row.GetDateTime(5))), cancellationToken);
        var history = versions.ToLookup(version => version.Period, version => version.Version);
        return periods.Select(period =>
        {
            var periodVersions = history[period.Id].ToArray();
            var applicable = periodVersions.FirstOrDefault(version => version.EffectiveOn <= today
                && (period.EndsBefore is null || version.EffectiveOn < period.EndsBefore));
            return period with { ApplicableTermsOn = applicable?.EffectiveOn, Terms = periodVersions };
        }).ToArray();
    }

    private async Task<bool> CanManageEmploymentAsync(Guid id, DateOnly effectiveOn)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.ManageEmployment) is null || await IsOwnEmployeeAsync(id))
        {
            return false;
        }

        if (Has(TenantPermission.ManageEmployment))
        {
            return true;
        }

        await using var query = connection.Command("""
            SELECT establishment_id FROM secpal.employee_home($1, $2, $3)
            """, tenant, effectiveOn, id);
        return await query.ExecuteScalarAsync(cancellationToken) is Guid unit
            && InScope(TenantPermission.ManageEmployment, unit);
    }

    internal async Task<IResult> AddEmploymentAsync(Guid id, EmploymentInput request, EmploymentTermsInput terms)
    {
        if (!await CanManageEmploymentAsync(id, request.StartsOn))
        {
            return TargetUnavailable();
        }

        await using var insert = connection.Command("""
            INSERT INTO secpal.employment_period (tenant_id, employee_id, employee_key, starts_on, ends_before)
            SELECT $1, $2, range_key, $3, $4 FROM secpal.employee WHERE tenant_id = $1 AND id = $2 RETURNING id
            """, tenant, id, request.StartsOn, PersonnelInput.Db(request.EndsBefore));
        // Exclusion is enforced again by PostgreSQL across all writers.
        if (await insert.ExecuteScalarAsync(cancellationToken) is not Guid period)
        {
            return Changed();
        }

        await AddTermsAsync(period, terms);
        return Results.Created("", new TenantReference(period));
    }

    internal async Task<IResult> ConfirmTermsAsync(Guid id, Guid period, EmploymentTermsInput terms)
    {
        if (!await CanManageEmploymentAsync(id, terms.EffectiveOn))
        {
            return TargetUnavailable();
        }

        await using var check = connection.Command("""
            SELECT 1 FROM secpal.employment_period p WHERE tenant_id = $1 AND employee_id = $2 AND id = $3
                AND p.starts_on <= $4 AND (p.ends_before IS NULL OR $4 < p.ends_before)
                AND NOT EXISTS (SELECT 1 FROM secpal.employment_terms t WHERE t.tenant_id = $1 AND t.period_id = $3
                    AND t.effective_on >= $4)
            """, tenant, id, period, terms.EffectiveOn);
        if (terms.EffectiveOn < today || await check.ExecuteScalarAsync(cancellationToken) is null)
        {
            return Changed();
        }

        await AddTermsAsync(period, terms);
        return Results.NoContent();
    }

    private async Task AddTermsAsync(Guid period, EmploymentTermsInput terms)
    {
        await using var insert = connection.Command("""
            INSERT INTO secpal.employment_terms
                (tenant_id, period_id, effective_on, position, working_time_basis, weekly_minutes, confirmed_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            """, tenant, period, terms.EffectiveOn, terms.Position, terms.WorkingTimeBasis,
            PersonnelInput.Db(terms.WeeklyMinutes), membershipId);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    internal async Task<IResult> EndEmploymentAsync(Guid id, Guid period, EmploymentEnd request)
    {
        if (request.EndsBefore < today)
        {
            return Results.BadRequest();
        }

        if (!await CanManageEmploymentAsync(id, request.EndsBefore))
        {
            return TargetUnavailable();
        }

        await using var update = connection.Command("""
            UPDATE secpal.employment_period SET ends_before = $4
            WHERE tenant_id = $1 AND employee_id = $2 AND id = $3
                AND starts_on < $4 AND (ends_before IS NULL OR ends_before > $4)
            """, tenant, id, period, request.EndsBefore);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    internal async Task<IResult> SaveEmployeeLinkAsync(Guid employeeId, LinkEmployee request)
    {
        if (!Has(TenantPermission.LinkPersonnel) || await EmployeeHomeAsync(employeeId, TenantPermission.LinkPersonnel) is null
            || await IsOwnEmployeeAsync(employeeId) || request.MembershipId == membershipId)
        {
            return TargetUnavailable();
        }

        if (request.MembershipId is { } member)
        {
            if (await FindMembershipAsync(member) is not { Active: true })
            {
                return TargetUnavailable();
            }

            await using var link = connection.Command("""
                INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
                VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
                """, tenant, employeeId, member, membershipId);
            return await link.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
        }

        await using var unlink = connection.Command("""
            UPDATE secpal.employee_membership SET unlinked_at = $3
            WHERE tenant_id = $1 AND employee_id = $2 AND unlinked_at IS NULL
            """, tenant, employeeId, now);
        if (await unlink.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Changed();
        }

        // A later link must never inherit the previous person's disclosure grant.
        await using var personal = connection.Command("""
            UPDATE secpal.employment_period SET personal_access = false, personal_access_until = NULL,
                personal_access_months = NULL, personal_access_epoch = NULL
            WHERE tenant_id = $1 AND employee_id = $2
            """, tenant, employeeId);
        await personal.ExecuteNonQueryAsync(cancellationToken);
        return Results.NoContent();
    }

    internal async Task<IResult> SavePersonalAccessAsync(Guid id, Guid period, PersonalEmploymentAccess request)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.ManagePersonalAccess) is null
            || await EmployeeLinkAsync(id) is not Guid linked || linked == membershipId)
        {
            return TargetUnavailable();
        }

        await using var update = connection.Command("""
            UPDATE secpal.employment_period p SET personal_access = $4, personal_access_until = $5,
                personal_access_months = CASE WHEN $4 THEN CASE
                    WHEN p.personal_access_epoch = t.authority_epoch THEN p.personal_access_months ELSE t.personal_access_months END END,
                personal_access_epoch = CASE WHEN $4 THEN t.authority_epoch END
            FROM secpal.tenant t WHERE p.tenant_id = $1 AND t.id = p.tenant_id AND p.employee_id = $2 AND p.id = $3
                AND ($5::date IS NULL OR ($4 AND p.ends_before IS NOT NULL AND $5 > greatest(p.ends_before, $6::date)))
            """, tenant, id, period, request.Enabled, PersonnelInput.Db(request.Until), today);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    internal async Task<IResult> PersonalPolicyAsync()
    {
        await using var query = connection.Command("SELECT personal_access_months FROM secpal.tenant WHERE id = $1", tenant);
        return await query.ExecuteScalarAsync(cancellationToken) is int months
            ? Results.Ok(new PersonalEmploymentPolicy(months)) : TargetUnavailable();
    }

    internal async Task<IResult> SetPersonalPolicyAsync(PersonalEmploymentPolicy request)
    {
        await using var update = connection.Command("UPDATE secpal.tenant SET personal_access_months = $2 WHERE id = $1",
            tenant, request.Months);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> AssignmentEmploymentAsync(Guid member)
    {
        if (!Has(TenantPermission.ReadEmployment | TenantPermission.LinkPersonnel)
            || await FindMembershipAsync(member) is not { Active: true })
        {
            return TargetUnavailable();
        }

        await using var query = connection.Command("""
            SELECT p.id, e.reference, p.starts_on, p.ends_before FROM secpal.employee_membership link
            JOIN secpal.employee e ON (e.tenant_id, e.id) = (link.tenant_id, link.employee_id)
            JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (link.tenant_id, link.employee_id)
            WHERE link.tenant_id = $1 AND link.membership_id = $2 AND link.unlinked_at IS NULL
                AND (p.ends_before IS NULL OR p.ends_before > $3)
            ORDER BY p.starts_on
            """, tenant, member, today);
        return Results.Ok(await TenantStore.ReadAsync(query, row => new AssignmentEmploymentOption(row.GetGuid(0),
            row.GetString(1), row.GetFieldValue<DateOnly>(2), Date(row, 3)), cancellationToken));
    }

    private async Task<bool> CanRequestEvidenceAsync(Guid employee)
    {
        if (!hardware || await EmployeeHomeAsync(employee, TenantPermission.ManageQualifications) is not Guid unit)
            return false;
        return InScope(TenantPermission.ReadPersonnel, unit) && InScope(TenantPermission.ReadEmployment, unit)
            && InScope(TenantPermission.ReadQualifications, unit) && !await IsOwnEmployeeAsync(employee);
    }

    internal async Task<IResult> ChangeQualificationIntakeAsync(Guid employee, Guid qualification, string revision,
        DateTimeOffset? deleteAt, Guid? withdraw)
    {
        if (!await CanRequestEvidenceAsync(employee)) return TargetUnavailable();
        await using var change = connection.Command("""
            SELECT secpal.change_qualification_intake($1, $2, $3, $4::timestamptz, $5::uuid)
            """, employee, qualification, revision, PersonnelInput.Db(deleteAt), PersonnelInput.Db(withdraw));
        if (await change.ExecuteScalarAsync(cancellationToken) is not Guid id) return Changed();
        return withdraw is null ? Results.Created("", new TenantReference(id)) : Results.NoContent();
    }

    private async Task<QualificationSummary[]> QualificationsAsync(Guid id)
    {
        Dictionary<Guid, QualificationIntake> intakes = [];
        if (await CanRequestEvidenceAsync(id))
        {
            await using var options = connection.Command("""
                SELECT qualification_id, period_id, revision, request_id, delete_at FROM secpal.qualification_intakes($1)
                """, id);
            await using var reader = await options.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                intakes.Add(reader.GetGuid(0), new(reader.GetGuid(1), reader.GetString(2),
                    reader.IsDBNull(3) ? null : reader.GetGuid(3), Timestamp(reader, 4)));
        }

        await using var query = connection.Command("""
            SELECT q.id, q.title, q.issuer, q.evidence_reference, q.attained_on, q.valid_through,
                CASE WHEN q.invalidated_at IS NOT NULL THEN 'invalid'
                    WHEN q.verified_at IS NOT NULL AND NOT secpal.qualification_valid_through(q.valid_through, $3) THEN 'expired'
                    WHEN q.verified_at IS NOT NULL THEN 'verified'
                    WHEN q.evidence_reference IS NOT NULL THEN 'evidence'
                    ELSE 'claimed' END, q.evidence_version, q.verified_at, verifier_name.display_name, q.invalidated_at, invalidator_name.display_name
            FROM secpal.employee_qualification q
            LEFT JOIN secpal.tenant_membership verifier ON (verifier.tenant_id, verifier.id) = (q.tenant_id, q.verified_by)
            LEFT JOIN secpal.user_identity verifier_name ON verifier_name.account_id = verifier.account_id
            LEFT JOIN secpal.tenant_membership invalidator ON (invalidator.tenant_id, invalidator.id) = (q.tenant_id, q.invalidated_by)
            LEFT JOIN secpal.user_identity invalidator_name ON invalidator_name.account_id = invalidator.account_id
            WHERE q.tenant_id = $1 AND q.employee_id = $2 ORDER BY q.title, q.id
            """, tenant, id, today);
        return await TenantStore.ReadAsync(query, row => new QualificationSummary(row.GetGuid(0),
            new QualificationInput(row.GetString(1), Text(row, 2), Text(row, 3), Date(row, 4), Date(row, 5)),
            row.GetString(6), row.GetGuid(7), Timestamp(row, 8), Text(row, 9), Timestamp(row, 10), Text(row, 11),
            intakes.GetValueOrDefault(row.GetGuid(0))), cancellationToken);
    }

    internal async Task<IResult> AddQualificationAsync(Guid id, QualificationInput input)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.ManageQualifications) is null)
        {
            return TargetUnavailable();
        }

        await using var query = connection.Command("""
            INSERT INTO secpal.employee_qualification (tenant_id, employee_id, title, issuer, evidence_reference,
                attained_on, valid_through) VALUES ($1, $2, $3, $4, $5, $6, $7)
            """, tenant, id, input.Title, PersonnelInput.Db(input.Issuer), PersonnelInput.Db(input.EvidenceReference),
            PersonnelInput.Db(input.AttainedOn), PersonnelInput.Db(input.ValidThrough));
        await query.ExecuteNonQueryAsync(cancellationToken);
        return Results.NoContent();
    }

    internal async Task<IResult> AddQualificationEvidenceAsync(Guid id, Guid qualification, string reference)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.ManageQualifications) is null)
        {
            return TargetUnavailable();
        }

        await using var query = connection.Command("""
            UPDATE secpal.employee_qualification SET evidence_reference = $4
            WHERE tenant_id = $1 AND employee_id = $2 AND id = $3 AND verified_at IS NULL AND invalidated_at IS NULL
            """, tenant, id, qualification, reference);
        return await query.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }

    internal async Task<IResult> ReviewQualificationAsync(Guid id, Guid qualification, Guid? evidenceVersion)
    {
        if (await EmployeeHomeAsync(id, TenantPermission.VerifyQualifications) is null || await IsOwnEmployeeAsync(id))
        {
            return TargetUnavailable();
        }

        await using var query = evidenceVersion is { } reviewed ? connection.Command("""
            UPDATE secpal.employee_qualification SET verified_at = $5, verified_by = $4
            WHERE tenant_id = $1 AND employee_id = $2 AND id = $3
                AND invalidated_at IS NULL AND verified_at IS NULL AND evidence_reference IS NOT NULL
                AND evidence_version = $7 AND (attained_on IS NULL OR attained_on <= $6)
                AND secpal.qualification_valid_through(valid_through, $6)
            """, tenant, id, qualification, membershipId, now, today, reviewed) : connection.Command("""
            UPDATE secpal.employee_qualification SET invalidated_at = $5, invalidated_by = $4
            WHERE tenant_id = $1 AND employee_id = $2 AND id = $3 AND invalidated_at IS NULL
            """, tenant, id, qualification, membershipId, now);
        return await query.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }
}

internal sealed partial class TenantStore
{
    internal async Task<PersonalEmployment[]> PersonalEmploymentAsync(ManagedSession session, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var query = connection.Command("SELECT * FROM secpal.personal_employments($1, $2, $3)",
            session.Hash, process.Id, settings.Origin);
        return await ReadAsync(query, row => new PersonalEmployment(row.GetString(0), row.GetString(1),
            row.GetFieldValue<DateOnly>(2), row.IsDBNull(3) ? null : row.GetFieldValue<DateOnly>(3),
            row.IsDBNull(4) ? null : row.GetFieldValue<DateOnly>(4), JsonSerializer.Deserialize<PersonalEmploymentTerms[]>(row.GetString(5), JsonSerializerOptions.Web) ?? []), token);
    }
}
