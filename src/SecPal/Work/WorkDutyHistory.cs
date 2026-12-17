// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record OfflineDutyHistory(long Until, long? StockUntil, List<OfflineDutyReceipt> Rows, bool Truncated);
internal sealed record OfflineDutyReceipt(DutyDocument Document, bool Cancelled, DateTime? Closed, int Photos,
    DutyChange? Change = null, long? AmendUntil = null, string? Ticket = null);

internal sealed partial class WorkOffline
{
    // Allocate before reading any documents. Neither shared lists nor a
    // different credential's history depend on the size of someone's receipt.
    private async Task<int> PrepareHistoryAsync(NpgsqlConnection connection, byte[] hash, OfflineGrantResponse grant,
        int budget, CancellationToken token)
    {
        async Task<Dictionary<string, OfflineMember>> Rights(string purpose, bool stock) =>
            (await PeopleAsync(connection, hash, null, null, token, stock: stock, duty: true, purpose: purpose))
                .ToDictionary(p => p.Fingerprint);
        var readers = await Rights("history", false);
        if (readers.Count == 0) return 0;
        var stockReaders = await Rights("history", true);
        var authors = await Rights("amend", false);
        var inspectors = await Rights("amend", true);
        var allowance = budget / readers.Count;
        for (var i = 0; i < grant.Credentials.Length; i++)
        {
            var credential = grant.Credentials[i];
            var fingerprint = Convert.ToHexStringLower(SHA256.HashData(credential.Credential));
            if (!credential.CanRead || !readers.TryGetValue(fingerprint, out var reader) ||
                credential.Membership != reader.Membership) continue;
            var ticket = JsonSerializer.Deserialize<OfflineGrantTicket>(TicketProtector.Unprotect(credential.Ticket), GuardInput.Json)!;
            long Until(OfflineMember member) => Math.Min(credential.ExpiresAt, Epoch(member.ExpiresAt));
            var until = Until(reader);
            long? stockUntil = stockReaders.TryGetValue(fingerprint, out var stock) ? Math.Min(until, Until(stock)) : null;
            var rows = new List<OfflineDutyReceipt>();
            var history = new OfflineDutyHistory(until, stockUntil, rows, true);
            var remaining = allowance - JsonSerializer.SerializeToUtf8Bytes(history, GuardInput.Json).Length - 32;
            if (remaining < 0) continue;
            await using var query = connection.Command("SELECT * FROM secpal.offline_duty_history($1)", fingerprint);
            await using var db = await query.ExecuteReaderAsync(token);
            var truncated = false;
            while (await db.ReadAsync(token))
            {
                var raw = db.GetString(0);
                var document = JsonSerializer.Deserialize<DutyDocument>(raw, GuardInput.Json)!;
                var hasStock = document.Brief.Stock != null;
                if ((document.Tenant, document.Site, document.Membership, document.Account) !=
                    (grant.Tenant, grant.Site, credential.Membership, reader.Account) || hasStock && stockUntil == null) continue;
                var row = new OfflineDutyReceipt(document with { Photos = null }, db.GetBoolean(2),
                    db.IsDBNull(3) ? null : db.GetDateTime(3), document.Photos?.Length ?? 0);
                if (!row.Cancelled && document.Statement.Decision is "accepted" or "refused" &&
                    (hasStock ? inspectors : authors).TryGetValue(fingerprint, out var author))
                {
                    var change = DutyChange.From(document, raw, db.GetGuid(1));
                    var deadline = Math.Min(hasStock ? stockUntil!.Value : until, Until(author));
                    var authority = new OfflineDutyAuthority(author.AuthorityRevision, deadline,
                        [OfflineDutyArea.Digest(change.Book, DutyChange.Context(document.Brief))], Change: change);
                    var restricted = new OfflineGrantTicket(ticket.Id, ticket.Installation, ticket.Endpoint, ticket.Tenant,
                        ticket.Site, ticket.Policy, ticket.Admission, ticket.Account, ticket.Membership, ticket.IdentityEpoch,
                        fingerprint, ticket.IssuedAt, ticket.ExpiresAt, 0, "", Sample: ticket.Sample, Duty: authority);
                    var proof = TicketProtector.Protect(JsonSerializer.Serialize(restricted, GuardInput.Json));
                    if (proof.Length <= 4096) row = row with { Change = change, AmendUntil = deadline, Ticket = proof };
                }
                remaining -= JsonSerializer.SerializeToUtf8Bytes(row, GuardInput.Json).Length + 1;
                if (remaining < 0 || rows.Count == 50)
                {
                    truncated = true;
                    break;
                }
                rows.Add(row);
            }
            grant.Credentials[i] = credential with { DutyHistory = history with { Truncated = truncated } };
        }
        return budget;
    }
}
#endif
