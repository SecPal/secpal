// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using SecPal.Documents;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed record QualificationUseOption(Guid RequestId, Guid PeriodId, Guid ViewId, int PageCount,
    DateTimeOffset DeleteAt, string Revision, bool Released, bool Pdf);
internal sealed record QualificationUseDecision(Guid ViewId, string Revision, bool SourceChecked, bool Words, bool Pdf, bool Withdraw);

internal sealed partial class TenantWork
{
    private sealed record Candidate(DocumentCase Target, string Revision, bool CanReceive, Guid? ReleasedView, bool Pdf);

    private static Candidate ReadCandidate(NpgsqlDataReader row) => new(
        new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), row.GetGuid(4),
            DocumentPurpose.Qualification, row.GetDateTime(5), row.GetString(6), row.GetString(7)),
        row.GetString(8), row.GetBoolean(9), row.IsDBNull(10) ? null : row.GetGuid(10), row.GetBoolean(11));

    // Do not mix the mandate into role grants or delegation coverage. This
    // extra scope exists only for the two Android use operations below.
    private async Task<bool> HasUseMandateAsync(Guid? unit)
    {
        await using var query = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.active_qualification_mandates()
                WHERE ($1::uuid IS NULL OR establishment_id = $1) AND valid_until > statement_timestamp())
            """, PersonnelInput.Db(unit));
        return await query.ExecuteScalarAsync(cancellationToken) is true;
    }

    // The intake directory is intentionally not used here. Both discovery and
    // decision require the candidate's live, scoped use authority in qualification_use_cases.
    internal async Task<IResult> ListQualificationUseAsync(QualificationPage page,
        Func<DocumentCase, bool, (Guid View, int Count)?> manifest)
    {
        if (WorkEndpoint is null || !hardware ||
            (Scopes(TenantPermission.ManageQualificationUse) is { Length: 0 } && !await HasUseMandateAsync(null)))
            return TargetUnavailable();

        await using var find = connection.Command("""
            SELECT i.request_id, i.tenant_id, i.link_id, i.period_id, i.account_id, i.delete_at, i.employer,
                i.title, i.revision, i.can_receive IS TRUE, i.released_view, i.allow_pdf,
                e.id, e.reference, e.given_name, e.family_name, p.starts_on, p.ends_before, q.id, q.issuer
            FROM secpal.qualification_use_cases($2, $3, $4) i
            JOIN secpal.employee e ON (e.tenant_id, e.id) = (i.tenant_id, i.employee_id)
            JOIN secpal.employee_qualification q ON (q.tenant_id, q.id) = (i.tenant_id, i.qualification_id)
            JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id, p.id) = (e.tenant_id, e.id, i.period_id)
            WHERE i.tenant_id = $1
            ORDER BY i.request_id
            """, tenant, PersonnelInput.Db(page.RequestId), PersonnelInput.Db(page.RequestId is null ? page.AfterId : null),
            PersonnelInput.Db(page.Reference));
        Task<(Candidate Case, AndroidIntake Choice)[]> ReadAsync() => TenantStore.ReadAsync(find, row =>
        {
            var c = ReadCandidate(row);
            return (c, new AndroidIntake(row.GetGuid(12), row.GetString(13), row.GetString(14), row.GetString(15),
                row.GetFieldValue<DateOnly>(16), Date(row, 17), row.GetGuid(18), c.Target.Qualification, Text(row, 19),
                c.Revision, c.Target.Id, c.Target.DeleteAt.UtcDateTime));
        }, cancellationToken);
        var rows = await ReadAsync();
        List<AndroidIntake> choices = [];
        foreach (var (candidate, choice) in rows.Take(25))
        {
            if (candidate.Target.Account != actor &&
                manifest(candidate.Target, candidate.ReleasedView.HasValue) is { } view &&
                (candidate.ReleasedView is null || candidate.ReleasedView == view.View))
                choices.Add(choice);
        }
        if (!(await ReadAsync()).SequenceEqual(rows)) return Changed();
        return Results.Ok(new AndroidIntakes(choices.ToArray(), rows.Length > 25 ? page.After(rows[24].Case.Target.Id) : null));
    }

    // Called only inside the document gate and the selected WORK transaction.
    internal async Task<IResult> DecideQualificationUseAsync(Guid employee, Guid qualification, Guid requestId,
        QualificationUseDecision? decision, Func<DocumentCase, bool, (Guid View, int Count)?> accepted)
    {
        if (WorkEndpoint is null || !hardware ||
            await EmployeeHomeAsync(employee, TenantPermission.ReadPersonnel) is not Guid unit ||
            !InScope(TenantPermission.ReadEmployment, unit) || !InScope(TenantPermission.ReadQualifications, unit) ||
            (!InScope(TenantPermission.ManageQualificationUse, unit) && !await HasUseMandateAsync(unit)) ||
            await IsOwnEmployeeAsync(employee))
            return TargetUnavailable();

        await using var find = connection.Command("""
            SELECT request_id, tenant_id, link_id, period_id, account_id, delete_at, employer, title,
                revision, can_receive IS TRUE, released_view, allow_pdf
            FROM secpal.qualification_use_cases($3, NULL) WHERE employee_id = $1 AND qualification_id = $2
            """, employee, qualification, requestId);
        Task<Candidate[]> ReadAsync() => TenantStore.ReadAsync(find, ReadCandidate, cancellationToken);
        if (await ReadAsync() is not [var candidate] || candidate.Target.Tenant != tenant || candidate.Target.Account == actor)
            return Results.NotFound();
        var released = candidate.ReleasedView.HasValue;
        if ((!released && !candidate.CanReceive) || accepted(candidate.Target, released) is not { } view ||
            (released && candidate.ReleasedView != view.View))
            return Results.NotFound();

        if (decision is null)
        {
            // Authentication of the entire sealed view may have taken time.
            if (await ReadAsync() is not [var current] || current != candidate) return Results.NotFound();
            return Results.Ok(new QualificationUseOption(candidate.Target.Id, candidate.Target.Period, view.View, view.Count,
                candidate.Target.DeleteAt, candidate.Revision, released, candidate.Pdf));
        }
        if (decision.ViewId != view.View || decision.Revision != candidate.Revision || decision.Withdraw != released)
            return Changed();
        if (decision.Withdraw ? decision.SourceChecked || decision.Words || decision.Pdf : !decision.SourceChecked || !decision.Words)
            return Results.BadRequest();
        await using var change = connection.Command("SELECT secpal.change_qualification_use($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            employee, qualification, requestId, candidate.Revision, view.View, decision.SourceChecked, decision.Words, decision.Pdf, decision.Withdraw);
        return await change.ExecuteScalarAsync(cancellationToken) is true ? Results.NoContent() : Changed();
    }
}
