// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Documents;

internal sealed record DocumentDescription(Guid Id, string Employer, string Purpose, DateTimeOffset DeleteAt,
    string Status, int PageCount, string Confirmation);

internal sealed partial class PersonalDocuments
{
    internal async Task<DocumentCase[]> RequestsAsync(ManagedSession session, Guid? id, CancellationToken token)
    {
        await using var db = await database.OpenConnectionAsync(token);
        await using var query = db.Command("SELECT * FROM secpal.personal_document_requests($1,$2,$3,$4,$5::uuid)",
            session.Hash, process.Id, origin, session.AccountId, (object?)id ?? DBNull.Value);
        return await TenantStore.ReadAsync(query, row => new DocumentCase(row.GetGuid(0), row.GetGuid(1),
            row.GetGuid(2), row.GetGuid(3), session.AccountId, DocumentPurpose.Qualification,
            row.GetDateTime(4), row.GetString(5)), token);
    }

    internal async Task<DocumentDescription?> DescribeAsync(ManagedSession session, DocumentCase target,
        string confirmation, CancellationToken token)
    {
        DocumentDescription? result = null;
        await AuthorizedAsync(session, target, () =>
        {
            using var item = store.Find(target.Id);
            if (store.Closed(target.Id) || (item is not null && item.Case != target))
                return DocumentStatus.Unavailable;

            var state = item is null ? "open" : Current(item) switch
            {
                DocumentStatus.Queued => "queued",
                DocumentStatus.Retry => "retry",
                DocumentStatus.LegibilityUnclear => "legibilityUnclear",
                DocumentStatus.Accepted => "accepted",
                _ => null
            };
            if (state is not null)
                result = new(target.Id, target.Employer, "qualification",
                    item?.Status == DocumentStatus.LegibilityUnclear ? item.Expires : target.DeleteAt,
                    state, item?.Pages?.Length ?? 0, confirmation);
            return item?.Status ?? DocumentStatus.Unavailable;
        }, token);
        return result;
    }

    // Keep the authorization and erasure barriers until the bounded response
    // has been written. Never expose an object path or a reusable download URL.
    internal async Task<bool> WritePageAsync(ManagedSession session, DocumentCase target, int number,
        HttpContext context)
    {
        var result = await AuthorizedAsync(session, target, async stillAuthorized =>
        {
            using var item = store.Find(target.Id);
            if (item?.Case != target || Current(item) != DocumentStatus.Accepted ||
                item.Pages is not { Length: > 0 and <= DocumentLimits.Pages } pages || number < 1 || number > pages.Length)
                return DocumentStatus.Unavailable;
            var size = pages[number - 1];
            var bytes = store.ReadPage(item, number);
            try
            {
                var page = new DocumentPage(number, pages.Length, size.Width, size.Height, bytes);
                ConvertedPages.Validate(page);
                if (!await stillAuthorized() || Current(item) != DocumentStatus.Accepted)
                    return DocumentStatus.Unavailable;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(10));
                // Identifies only this already-visible raster. Never an authorization token.
                context.Response.Headers["X-Document-View"] = item.ViewId.ToString("D");
                await context.Response.WriteAsJsonAsync(page, deadline.Token);
                return DocumentStatus.Accepted;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }, context.RequestAborted);
        return result == DocumentStatus.Accepted;
    }
}
