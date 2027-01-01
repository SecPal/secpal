// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed record AndroidIntake(Guid EmployeeId, string Reference, string GivenName, string FamilyName,
    DateOnly StartsOn, DateOnly? EndsBefore, Guid QualificationId, string Title, string? Issuer,
    string Revision, Guid? RequestId, DateTime? DeleteAt);
internal sealed record AndroidIntakes(AndroidIntake[] Choices, bool HasMore);

internal sealed partial class TenantWork
{
    internal async Task<IResult> AndroidIntakesAsync(int offset)
    {
        if (WorkEndpoint is null || !hardware) return TargetUnavailable();

        // Only actionable employment/qualification pairs. The same database function
        // as the change path resolves the link, actor, four scoped rights and revision.
        await using var query = connection.Command("""
            SELECT e.id, e.reference, e.given_name, e.family_name, p.starts_on, p.ends_before,
                q.id, q.title, q.issuer, i.revision, i.request_id, i.delete_at
            FROM secpal.employee e
            CROSS JOIN LATERAL secpal.qualification_intakes(e.id) i
            JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id, p.id) = (e.tenant_id, e.id, i.period_id)
            JOIN secpal.employee_qualification q ON (q.tenant_id, q.employee_id, q.id) = (e.tenant_id, e.id, i.qualification_id)
            WHERE e.tenant_id = $1 AND i.tenant_id = e.tenant_id
            ORDER BY e.family_name, e.given_name, e.id, p.starts_on, q.title, q.id
            LIMIT 26 OFFSET $2
            """, tenant, offset);
        var rows = await TenantStore.ReadAsync(query, row => new AndroidIntake(row.GetGuid(0), row.GetString(1),
            row.GetString(2), row.GetString(3), row.GetFieldValue<DateOnly>(4), Date(row, 5), row.GetGuid(6),
            row.GetString(7), Text(row, 8), row.GetString(9), row.IsDBNull(10) ? null : row.GetGuid(10),
            Timestamp(row, 11)), cancellationToken);
        return Results.Ok(new AndroidIntakes(rows.Take(25).ToArray(), rows.Length > 25));
    }
}
