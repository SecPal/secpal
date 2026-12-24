// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record DutyClosureProbe(Guid Challenge, byte[][] References);
internal sealed record OfflineDutyHistory(long Until, long? StockUntil, List<OfflineDutyReceipt> Rows, bool Truncated);
internal sealed record OfflineDutyReceipt(DutyDocument Document, bool Cancelled, DateTime? Closed, int Photos,
    DutyChange? Change = null, long? AmendUntil = null, string? Ticket = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyStockAssessment? Assessment = null);

internal sealed partial class WorkOffline
{
    // A closure only acknowledges an exact, previously withheld request.
    // No new personal authority or review details accompany this response.
    private async Task<IResult> DutyClosuresAsync(X509Certificate2? certificate, DutyClosureProbe probe, CancellationToken token)
    {
        if (certificate == null) return Results.Unauthorized();
        if (probe.Challenge.Version != 4 || probe.References is not { Length: > 0 and <= 128 }
            || probe.References.Any(r => r is not { Length: 32 })) return Results.BadRequest();
        var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var qualification = await endpoints.FindOfflineAsync(hash, token);
        if (qualification.Endpoint is not { } endpoint) return TenantStore.Denied("offline_endpoint");
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        if (await LockedSiteAsync(connection, hash, endpoint.Id, token) is not { } site) return TenantStore.Denied("offline_approval");
        await using var query = connection.Command("SELECT * FROM secpal.duty_custody_cleared($1,$2,$3)",
            settings.Origin, hash, probe.References);
        var cleared = await TenantStore.ReadAsync(query, r => r.GetFieldValue<byte[]>(0), token);
        return Results.Ok(new { probe.Challenge, site.Installation, site.Endpoint, site.Tenant, site.Site, cleared });
    }

    // Allocate before reading any documents. Neither shared lists nor a
    // different credential's history depend on the size of someone's receipt.
    private async Task<int> PrepareHistoryAsync(TenantWork work, NpgsqlConnection connection, byte[] hash, OfflineGrantResponse grant,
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
                        fingerprint, ticket.IssuedAt, ticket.ExpiresAt, 0, "", Sample: ticket.Sample, Duty: authority,
                        StaticNfcCredential: ticket.StaticNfcCredential);
                    var proof = TicketProtector.Protect(JsonSerializer.Serialize(restricted, GuardInput.Json));
                    if (proof.Length <= 4096) row = row with { Change = change, AmendUntil = deadline, Ticket = proof };
                }
                var bytes = JsonSerializer.SerializeToUtf8Bytes(row, GuardInput.Json).Length + 1;
                if (remaining < bytes || rows.Count == 50)
                {
                    truncated = true;
                    break;
                }
                remaining -= bytes;
                rows.Add(row);
            }
            await db.CloseAsync();
            // The aggregate catalog permissions belong to no individual. Use
            // only this credential's active equipment and stock history grants.
            if (stockUntil > grant.IssuedAt && credential.Equipment is { } equipment && equipment.ExpiresAt > grant.IssuedAt
                && (equipment.Permissions & (long)TenantPermission.EquipmentHistory) != 0)
            {
                var assessments = await work.AssessDutyReceipts(grant.Site, keys, rows.Select(r => r.Document));
                // Keep the original receipt page even near the envelope limit.
                for (var index = 0; index < rows.Count; index++)
                {
                    var original = rows[index];
                    if (!assessments.TryGetValue(original.Document.Id, out var assessment)) continue;
                    var updated = original with { Assessment = assessment };
                    var extra = JsonSerializer.SerializeToUtf8Bytes(updated, GuardInput.Json).Length
                        - JsonSerializer.SerializeToUtf8Bytes(original, GuardInput.Json).Length;
                    if (remaining < extra) break;
                    remaining -= extra;
                    rows[index] = updated;
                }
            }
            grant.Credentials[i] = credential with { DutyHistory = history with { Truncated = truncated } };
        }
        return budget;
    }
}
#endif
