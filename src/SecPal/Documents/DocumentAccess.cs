// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Documents;

internal sealed record DocumentDescription(Guid Id, string Employer, string Purpose, string Qualification, DateTimeOffset DeleteAt,
    DateTimeOffset RetentionUntil, string Status, int PageCount, string Confirmation, Guid? ReviewId, Guid Attempt)
{
    internal Guid Epoch { get; init; }
}

// Expiry is the earliest authenticated deadline of the selection and all required page receipts.
internal sealed record DocumentProof(Guid Attempt, Guid Epoch, DateTimeOffset Expires);

internal sealed partial class PersonalDocuments
{
    internal async Task<DocumentCase[]> RequestsAsync(ManagedSession session, Guid? id, CancellationToken token)
    {
        await using var db = await database.OpenConnectionAsync(token);
        await using var query = db.Command("SELECT * FROM secpal.personal_document_requests($1,$2,$3,$4,$5::uuid)",
            session.Hash, process.Id, origin, session.AccountId, (object?)id ?? DBNull.Value);
        return await TenantStore.ReadAsync(query, row => new DocumentCase(row.GetGuid(0), row.GetGuid(1),
            row.GetGuid(2), row.GetGuid(3), session.AccountId, DocumentPurpose.Qualification,
            row.GetDateTime(4), row.GetString(5), row.GetString(6)), token);
    }

    internal async Task<DocumentDescription?> DescribeAsync(ManagedSession session, DocumentCase target,
        Func<Guid, Guid?, Guid, string> confirmation, CancellationToken token)
    {
        DocumentDescription? result = null;
        await AuthorizedAsync(session, target, epoch =>
        {
            using var item = store.Find(target.Id);
            if (item is not null && item.Case != target)
                return DocumentStatus.Unavailable;

            var status = item is null ? DocumentStatus.Unavailable : Current(item);
            var destination = store.Destination(target.Id);
            if (store.Closed(destination.Slot)) return DocumentStatus.Unavailable;
            // Current may just have retired an expired receipt. Never describe
            // its old review, page count or attempt as part of the fresh offer.
            var current = item?.SlotId == destination.Slot ? item : null;
            var state = current is null ? "open" : status switch
            {
                DocumentStatus.AwaitingReplacement => "open",
                DocumentStatus.Queued => "queued",
                DocumentStatus.Retry => "retry",
                DocumentStatus.LegibilityUnclear => "legibilityUnclear",
                DocumentStatus.Accepted => "accepted",
                _ => null
            };
            var review = status == DocumentStatus.LegibilityUnclear ? current?.ViewId : null;
            var attempt = current?.Attempt ?? destination.Attempt;
            if (state is not null)
                result = new(target.Id, target.Employer, "qualification", target.Qualification,
                    current?.Expires ?? target.DeleteAt, target.DeleteAt, state, current?.Pages?.Length ?? 0,
                    confirmation(attempt, review, epoch), review, attempt)
                { Epoch = epoch };
            return status;
        }, token);
        return result;
    }

    private bool Valid(DocumentProof proof, Guid epoch, Guid attempt) =>
        proof.Epoch == epoch && proof.Attempt == attempt && clock.GetUtcNow() < proof.Expires;

    private bool Reviewable(DocumentEntry? item, DocumentCase target, Guid view) =>
        target.Purpose == DocumentPurpose.Qualification && view != Guid.Empty &&
        item?.Case == target && item.ViewId == view && Current(item) == DocumentStatus.LegibilityUnclear &&
        item.Pages is { Length: > 0 and <= DocumentLimits.Pages };

    internal Task<DocumentStatus> DecideAsync(ManagedSession session, DocumentCase target, Guid view,
        bool readable, DocumentProof proof, int shown, CancellationToken token = default) =>
        AuthorizedAsync(session, target, async (epoch, stillAuthorized) =>
        {
            using var item = store.Find(target.Id);
            if (!Reviewable(item, target, view) || active?.Id == target.Id || !Valid(proof, epoch, item!.Attempt))
                return DocumentStatus.Unavailable;
            if (readable)
            {
                if (shown != item.Pages!.Length) return DocumentStatus.Unavailable;
                // No acceptance of a stale or damaged restored snapshot.
                store.VerifyContent(item, token);
            }
            return await store.DecideAsync(item, readable, stillAuthorized, () =>
            {
                // Seal and flush can block. Check both deadlines on the pending entry,
                // not the successor with its longer retention period.
                var now = clock.GetUtcNow();
                return Current(item, now) == DocumentStatus.LegibilityUnclear && now < proof.Expires;
            });
        }, token);

    // Keep the authorization and erasure barriers until the bounded response
    // has been written. Never expose an object path or a reusable download URL.
    internal async Task<bool> WritePageAsync(ManagedSession session, DocumentCase target, int number,
        HttpContext context, Guid? review = null, DocumentProof? proof = null, Func<string>? receipt = null)
    {
        var result = await AuthorizedAsync(session, target, async (epoch, stillAuthorized) =>
        {
            using var item = store.Find(target.Id);
            var state = review is null ? DocumentStatus.Accepted : DocumentStatus.LegibilityUnclear;
            if (item?.Case != target || Current(item) != state ||
                review is Guid view && (!Reviewable(item, target, view) || proof is null || !Valid(proof, epoch, item.Attempt)) ||
                item.Pages is not { Length: > 0 and <= DocumentLimits.Pages } pages || number < 1 || number > pages.Length)
                return DocumentStatus.Unavailable;
            if (review is not null) store.VerifyContent(item, context.RequestAborted);
            var size = pages[number - 1];
            var bytes = store.ReadPage(item, number);
            try
            {
                var page = new DocumentPage(number, pages.Length, size.Width, size.Height, bytes);
                ConvertedPages.Validate(page);
                if (!await stillAuthorized() || Current(item) != state ||
                    proof is not null && !Valid(proof, epoch, item.Attempt))
                    return DocumentStatus.Unavailable;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(10));
                // Identifies only this already-visible raster. Never an authorization token.
                context.Response.Headers["X-Document-View"] = item.ViewId.ToString("D");
                if (receipt is not null) context.Response.Headers["X-Document-Review"] = receipt();
                await context.Response.WriteAsJsonAsync(page, deadline.Token);
                return DocumentStatus.Accepted;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }, context.RequestAborted);
        return result == DocumentStatus.Accepted;
    }
}
