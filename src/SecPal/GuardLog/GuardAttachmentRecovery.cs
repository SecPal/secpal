// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Data;
using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using SecPal.Identity;

namespace SecPal.GuardLog;

internal static class GuardAttachmentRecovery
{
    internal static async Task<long> VerifyAsync(NpgsqlDataSource database, GuardAttachmentProtection? protection,
        GuardAttachmentStorage storage, Guid tenant, bool prune)
    {
        await using var connection = await database.OpenConnectionAsync();
        await using var transaction = await connection.BeginTransactionAsync(prune ? IsolationLevel.ReadCommitted : IsolationLevel.RepeatableRead);
        await using (var readOnly = connection.Command("SET TRANSACTION READ ONLY"))
        {
            await readOnly.ExecuteNonQueryAsync();
        }
        if (prune)
        {
            // Share the guard write/retention lock. Read Committed admits only
            // the catalog visible after any in-flight writer has committed.
            await using var lockTenant = connection.Command("""
                SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send($1), 'hex'), 0))
                """, tenant);
            await lockTenant.ExecuteNonQueryAsync();
            await using var admission = connection.Command("SELECT secpal.guard_custody_authority($1) IS NOT NULL", tenant);
            if (await admission.ExecuteScalarAsync() is not true)
            {
                throw new InvalidOperationException("The guard logbook installation is not admitted for cleanup");
            }
        }
        await using (var consistency = connection.Command("""
            SELECT NOT secpal.guard_projection_inconsistent(id) FROM secpal.tenant WHERE id = $1
            """, tenant))
        {
            if (await consistency.ExecuteScalarAsync() is not true)
            {
                throw new InvalidOperationException("The guard logbook projection is inconsistent");
            }
        }
        await using var objects = connection.Command("""
            SELECT a.site_id, a.entry_id, a.event_id, m.original, a.wrapped_key, a.ciphertext_length, a.ciphertext_digest
            FROM secpal.guard_attachment a
            JOIN secpal.guard_evidence e ON (e.tenant_id, e.site_id, e.entry_id, e.id) = (a.tenant_id, a.site_id, a.entry_id, a.event_id)
            CROSS JOIN LATERAL jsonb_array_elements(
                CASE e.document->>0 WHEN $2 THEN e.document->24 WHEN $3 THEN e.document->25 ELSE '[]'::jsonb END
            ) AS m(original)
            WHERE a.tenant_id = $1 AND m.original->>'id' = a.id::text
            """, tenant, GuardIntegrity.AttachmentFormat, GuardIntegrity.OfflineAttachmentFormat);
        await using var rows = await objects.ExecuteReaderAsync(CommandBehavior.SequentialAccess);
        var known = new HashSet<Guid>();
        long count = 0;
        while (await rows.ReadAsync())
        {
            var site = rows.GetGuid(0);
            var entry = rows.GetGuid(1);
            var version = rows.GetGuid(2);
            var original = rows.GetFieldValue<JsonElement>(3).Deserialize<GuardAttachmentOriginal>(GuardInput.Json)
                ?? throw new JsonException("Missing original descriptor");
            var wrappedKey = rows.GetFieldValue<byte[]>(4);
            var ciphertext = await storage.ReadAsync(tenant, original.Id, rows.GetInt32(5),
                rows.GetFieldValue<byte[]>(6), CancellationToken.None);
            if (protection is not null)
            {
                var plaintext = protection.Decrypt(tenant, site, entry, version, original, wrappedKey, ciphertext);
                CryptographicOperations.ZeroMemory(plaintext);
            }
            if (prune)
            {
                known.Add(original.Id);
            }
            count++;
        }
        if (!prune)
        {
            return count;
        }
        await rows.CloseAsync();
        return Prune(storage.TenantDirectory(tenant), known);
    }

    private static long Prune(string directory, HashSet<Guid> known)
    {
        if (!Directory.Exists(directory))
        {
            return 0;
        }
        var cutoff = DateTime.UtcNow.AddHours(-1);
        long removed = 0;
        foreach (var file in Directory.EnumerateFiles(directory, "*.bin"))
        {
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out var id)
                && !known.Contains(id) && File.GetLastWriteTimeUtc(file) < cutoff)
            {
                File.Delete(file);
                removed++;
            }
        }
        if (removed > 0)
        {
            GuardAttachmentStorage.SealDirectory(directory);
        }
        return removed;
    }
}
