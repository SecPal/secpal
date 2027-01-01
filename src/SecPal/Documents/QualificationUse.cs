// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Documents;

internal sealed partial class PersonalDocuments
{
    // The Android WORK handler supplies the authenticated work session and
    // certificate-bound endpoint, never identities taken from a request body.
    internal Task<IResult> QualificationUsesAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, QualificationPage page, CancellationToken token) =>
        WithQualificationUseAsync(tenants, session, endpoint, membership, work =>
            work.ListQualificationUseAsync(page, (target, released) => AcceptedView(target, released, false, token)), token);

    internal Task<IResult> QualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Guid employee, Guid qualification, Guid requestId, CancellationToken token) =>
        WithQualificationUseAsync(tenants, session, endpoint, membership, work =>
            work.DecideQualificationUseAsync(employee, qualification, requestId, null,
                (target, released) => AcceptedView(target, released, true, token)), token);

    internal Task<IResult> ChangeQualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Guid employee, Guid qualification, Guid requestId, QualificationUseDecision decision,
        CancellationToken token) =>
        WithQualificationUseAsync(tenants, session, endpoint, membership, work =>
            work.DecideQualificationUseAsync(employee, qualification, requestId, decision,
                (target, released) => AcceptedView(target, released, true, token)), token);

    private async Task<IResult> WithQualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Func<TenantWork, Task<IResult>> operation, CancellationToken token)
    {
        // Same lock order as USER reads: document gate, lifecycle, tenant.
        // Never acquire the gate from inside an existing tenant transaction.
        await gate.WaitAsync(token);
        try
        {
            return await tenants.WorkAsync(session, membership, null, true, operation, token, endpoint);
        }
        finally { gate.Release(); }
    }

    // Listing reads only the sealed manifest. Reauthenticate every stored page
    // on selection and again when granting, not 25 documents per directory page.
    private (Guid View, int Count)? AcceptedView(DocumentCase target, bool released, bool verify, CancellationToken token)
    {
        using var entry = store.Find(target.Id);
        if (entry?.Case != target || Current(entry) != DocumentStatus.Accepted || entry.ViewId == Guid.Empty ||
            entry.Pages is not { Length: > 0 and <= DocumentLimits.Pages } pages)
            return null;
        // Withdrawal needs no permission to use the source and must remain
        // possible even if a page has become unavailable since the grant.
        if (!released)
        {
            if (!entry.SourceUseVerified) return null;
            if (verify) store.VerifyContent(entry, token);
        }
        return (entry.ViewId, pages.Length);
    }
}
