// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Text.Json;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.GuardLog
{
    internal sealed record OfflineGuardEntry(Guid Id, Guid BookId, string OccurredAt, GuardContent Content);
    internal sealed record OfflineGuardSnapshot(GuardBook[] Books, GuardTemplate[] Templates, OfflineGuardEntry[] Entries,
        GuardTemplate[] ConfidentialTemplates);
}

namespace SecPal.Tenants
{
    internal sealed partial class TenantWork
    {
        internal async Task<OfflineGuardSnapshot> OfflineGuardSnapshotAsync(Guid site, bool read, bool write, bool attachments, bool confidential)
        {
            if (!read && !write)
            {
                return new([], [], [], []);
            }

            await using var catalog = connection.Command("""
                SELECT id, name, general, false FROM secpal.guard_book
                WHERE tenant_id = $1 AND site_id = $2 AND archived_at IS NULL
                ORDER BY general DESC, name, id LIMIT 32
                """, tenant, site);
            var books = await TenantStore.ReadAsync(catalog, row => new GuardBook(row.GetGuid(0), row.GetString(1), row.GetBoolean(2),
                row.GetBoolean(3)), cancellationToken);
            var available = write ? (await GuardTemplatesAsync(site)).Where(template => template.Enabled
                && (attachments || !template.Form.AttachmentsRequired)).ToArray() : [];
            var templates = available.Where(template => !template.ConfidentialDefault
                && !template.Form.Fields.Any(field => field.Required)).ToArray();
            var confidentialTemplates = confidential ? available : [];
            if (!read)
            {
                return new(books, templates, [], confidentialTemplates);
            }

            await using var query = connection.Command($"""
                SELECT e.id, e.book_id, content.document
                {GuardStreamJoin}
                WHERE e.tenant_id = $1 AND e.site_id = $2 AND e.recipient_membership IS NULL
                    AND e.matter_id IS NULL AND NOT e.cancelled
                    AND (content.document->>0 = $3 OR content.document->>0 = $4)
                ORDER BY e.last_received DESC, e.id DESC LIMIT 10
                """, tenant, site, GuardIntegrity.Format, GuardIntegrity.OfflineFormat);
            var entries = await TenantStore.ReadAsync(query, row =>
            {
                var document = row.GetFieldValue<JsonElement>(2);
                return new OfflineGuardEntry(row.GetGuid(0), row.GetGuid(1), document[12].GetString()!,
                    document[21].Deserialize<GuardContent>(GuardInput.Json)!);
            }, cancellationToken);
            return new(books, templates, entries, confidentialTemplates);
        }
    }
}
#endif
