// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Documents;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed record QualificationUseOption(Guid RequestId, Guid PeriodId, Guid ViewId, int PageCount,
    DateTimeOffset DeleteAt, string Revision, bool Released, bool Pdf);
internal sealed record QualificationUseDecision(Guid ViewId, string Revision, bool SourceChecked, bool Words, bool Pdf, bool Withdraw);

internal sealed partial class TenantWork
{
    private sealed record Candidate(DocumentCase Target, string Revision, bool CanReceive, Guid? ReleasedView, bool Pdf);

    // Called only inside the document gate and the selected WORK transaction.
    internal async Task<IResult> DecideQualificationUseAsync(Guid employee, Guid qualification,
        QualificationUseDecision? decision, Func<DocumentCase, bool, (Guid View, int Count)?> accepted)
    {
        if (WorkEndpoint is null || !hardware ||
            await EmployeeHomeAsync(employee, TenantPermission.ManageQualificationUse) is not Guid unit ||
            !InScope(TenantPermission.ReadPersonnel, unit) || !InScope(TenantPermission.ReadEmployment, unit) ||
            !InScope(TenantPermission.ReadQualifications, unit) || await IsOwnEmployeeAsync(employee))
            return TargetUnavailable();

        await using var find = connection.Command("""
            SELECT request_id, tenant_id, link_id, period_id, account_id, delete_at, employer, title,
                revision, can_receive IS TRUE, released_view, allow_pdf
            FROM secpal.qualification_use_candidate($1,$2)
            """, employee, qualification);
        Task<Candidate[]> ReadAsync() => TenantStore.ReadAsync(find, row => new Candidate(
            new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), row.GetGuid(4),
                DocumentPurpose.Qualification, row.GetDateTime(5), row.GetString(6), row.GetString(7)),
            row.GetString(8), row.GetBoolean(9), row.IsDBNull(10) ? null : row.GetGuid(10), row.GetBoolean(11)), cancellationToken);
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
        await using var change = connection.Command("SELECT secpal.change_qualification_use($1,$2,$3,$4,$5,$6,$7,$8)",
            employee, qualification, candidate.Revision, view.View, decision.SourceChecked, decision.Words, decision.Pdf, decision.Withdraw);
        return await change.ExecuteScalarAsync(cancellationToken) is true ? Results.NoContent() : Changed();
    }
}
