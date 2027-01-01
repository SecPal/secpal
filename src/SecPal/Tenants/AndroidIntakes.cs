// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed record AndroidIntake(Guid EmployeeId, string Reference, string GivenName, string FamilyName,
    DateOnly StartsOn, DateOnly? EndsBefore, Guid QualificationId, string Title, string? Issuer,
    string Revision, Guid? RequestId, DateTime? DeleteAt);
internal sealed record AndroidIntakes(AndroidIntake[] Choices, string? Next);

internal sealed record QualificationFilter(string Reference, Guid? RequestId, string? Cursor);

// A page can end on a request with no eligible manifest. Never publish its
// identifiers, or use a mutable decision revision as a continuation key.
internal sealed record QualificationPage(IDataProtector Protector, Guid AfterId, string? Reference, Guid? RequestId)
{
    internal static QualificationPage? Open(IDataProtectionProvider keys, ManagedSession session,
        Guid endpoint, Guid membership, bool use, string? cursor, QualificationFilter? filter = null)
    {
        var reference = TenantProfile.Label(filter?.Reference, 40);
        if (filter is not null && (reference is null || filter.RequestId == Guid.Empty)) return null;
        // Keep personnel references out of data-protection diagnostics.
        var selection = SHA256.HashData(Encoding.UTF8.GetBytes($"{filter?.RequestId:N}:{reference}"));
        var protector = keys.CreateProtector("SecPal.Work.QualificationPage.v2",
            Convert.ToHexString(SHA256.HashData(session.Hash)), endpoint.ToString(), membership.ToString(),
            use ? "use" : "intake", Convert.ToHexString(selection));
        if (cursor is null) return new(protector, Guid.Empty, reference, filter?.RequestId);
        if (cursor.Length is 0 or > 256) return null;
        try
        {
            return Guid.TryParseExact(protector.Unprotect(cursor), "N", out var id)
                ? new(protector, id, reference, filter?.RequestId) : null;
        }
        catch (CryptographicException) { return null; }
    }

    internal string After(Guid last) => Protector.Protect(last.ToString("N"));
}

internal sealed partial class TenantWork
{
    internal async Task<IResult> AndroidIntakesAsync(QualificationPage page)
    {
        if (WorkEndpoint is null || !hardware) return TargetUnavailable();

        // Only actionable employment/qualification pairs. The same database function
        // as the change path resolves the link, actor, four scoped rights and revision.
        await using var query = connection.Command("""
            -- Page before joining the display fields. Otherwise a cold plan can
            -- rescan the entire intake function for every qualification.
            WITH choices AS MATERIALIZED (
                SELECT e.tenant_id, e.id, e.reference, e.given_name, e.family_name,
                    i.period_id, i.qualification_id, i.revision, i.request_id, i.delete_at
                FROM secpal.employee e
                CROSS JOIN LATERAL secpal.qualification_intakes(e.id, $2, $4::uuid) i
                WHERE e.tenant_id = $1 AND i.tenant_id = e.tenant_id
                    AND ($3::text IS NULL OR lower(e.reference) = lower($3))
                ORDER BY i.qualification_id
                LIMIT 26
            )
            SELECT i.id, i.reference, i.given_name, i.family_name, p.starts_on, p.ends_before,
                q.id, q.title, q.issuer, i.revision, i.request_id, i.delete_at
            FROM choices i
            JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id, p.id) = (i.tenant_id, i.id, i.period_id)
            JOIN secpal.employee_qualification q ON (q.tenant_id, q.employee_id, q.id) = (i.tenant_id, i.id, i.qualification_id)
            ORDER BY i.qualification_id
            """, tenant, page.AfterId, PersonnelInput.Db(page.Reference), PersonnelInput.Db(page.RequestId));
        var rows = await TenantStore.ReadAsync(query, row => new AndroidIntake(row.GetGuid(0), row.GetString(1),
            row.GetString(2), row.GetString(3), row.GetFieldValue<DateOnly>(4), Date(row, 5), row.GetGuid(6),
            row.GetString(7), Text(row, 8), row.GetString(9), row.IsDBNull(10) ? null : row.GetGuid(10),
            Timestamp(row, 11)), cancellationToken);
        return Results.Ok(new AndroidIntakes(rows.Take(25).ToArray(), rows.Length > 25 ? page.After(rows[24].QualificationId) : null));
    }
}
