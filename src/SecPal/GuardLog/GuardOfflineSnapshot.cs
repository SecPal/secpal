// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Text.Json;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.GuardLog
{
    internal sealed record OfflineGuardEntry(Guid Id, Guid BookId, string OccurredAt, GuardContent Content,
        Guid Version, Guid OwnerToken, Guid CategoryId, Guid TemplateVersion, GuardForm Form, string Target);
    internal sealed record OfflineGuardSnapshot(GuardBook[] Books, GuardTemplate[] Templates, OfflineGuardEntry[] Entries,
        GuardTemplate[] ConfidentialTemplates);
}

namespace SecPal.Tenants
{
    internal sealed partial class TenantWork
    {
        internal async Task<OfflineGuardSnapshot> OfflineGuardSnapshotAsync(Guid site, bool read, bool write, bool attachments, bool confidential, Func<Guid, Guid, Guid, Guid, Guid, Guid, (Guid OwnerToken, string Target)> protect)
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

            await using var query = connection.Command("""
                SELECT entry, book, occurred, content, version, creator_account, category, template, form
                FROM secpal.guard_offline_targets($1,$2)
                """, tenant, site);
            var entries = await TenantStore.ReadAsync(query, row =>
            {
                var target = protect(row.GetGuid(0), row.GetGuid(4), row.GetGuid(5), row.GetGuid(1), row.GetGuid(6), row.GetGuid(7));
                return new OfflineGuardEntry(row.GetGuid(0), row.GetGuid(1), row.GetString(2),
                    row.GetFieldValue<JsonElement>(3).Deserialize<GuardContent>(GuardInput.Json)!,
                    row.GetGuid(4), target.OwnerToken, row.GetGuid(6), row.GetGuid(7),
                    row.GetFieldValue<JsonElement>(8).Deserialize<GuardForm>(GuardInput.Json)!, target.Target);
            }, cancellationToken);
            return new(books, templates, entries, confidentialTemplates);
        }
    }
}
#endif
