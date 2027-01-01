// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Documents;

internal sealed partial class PersonalDocuments
{
    // The Android WORK handler supplies the authenticated work session and
    // certificate-bound endpoint, never identities taken from a request body.
    internal Task<IResult> QualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Guid employee, Guid qualification, CancellationToken token) =>
        WithQualificationUseAsync(tenants, session, endpoint, membership, employee, qualification, null, token);

    internal Task<IResult> ChangeQualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Guid employee, Guid qualification, QualificationUseDecision decision, CancellationToken token) =>
        WithQualificationUseAsync(tenants, session, endpoint, membership, employee, qualification, decision, token);

    private async Task<IResult> WithQualificationUseAsync(TenantStore tenants, ManagedSession session, Guid endpoint,
        Guid membership, Guid employee, Guid qualification, QualificationUseDecision? decision, CancellationToken token)
    {
        // Same lock order as USER reads: document gate, lifecycle, tenant.
        // Never acquire the gate from inside an existing tenant transaction.
        await gate.WaitAsync(token);
        try
        {
            return await tenants.WorkAsync(session, membership, null, true,
                work => work.DecideQualificationUseAsync(employee, qualification, decision, AcceptedView), token, endpoint);
        }
        finally { gate.Release(); }

        (Guid View, int Count)? AcceptedView(DocumentCase target, bool released)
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
                store.VerifyContent(entry, token);
            }
            return (entry.ViewId, pages.Length);
        }
    }
}
