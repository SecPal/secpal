// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyJournalRule(string Kind, Guid Category, Guid Version, string Label)
{
    internal bool Matches(GuardTemplate template) =>
        Kind is "entry" or "matter" && template is
        { Enabled: true, ConfidentialDefault: false, Form: { Fields.Length: 0, AttachmentsRequired: false } }
        && (Category, Version, Label) == (template.CategoryId, template.Version, template.Form.Label.Original);
}

internal sealed record DutyJournalTask(DutyJournalTarget Target, string Label, string Observation, string? Book,
    DutyJournalRule Rule, string Received, string? Earliest, string? Latest, bool Ready, bool MatchMovement);
internal sealed record DutyJournalQueue(bool Entries, bool Matters, bool Movements, bool Unstaffed, DutyJournalTask[] Tasks);
internal sealed record DutyJournalTarget(Guid Declaration, Guid Point);
internal sealed record DutyPosting(Guid Declaration, Guid Point, Guid Entry, Guid Version, string Posted,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Movement = null);

internal sealed partial class TenantWork
{
    // The target, permissions and retention rule participate in review.
    // The ordinary logbook operation checks them again when recording.
    private async Task<Guid[]?> DutyJournalReady(Guid site, Guid? book, DutyPlan? plan)
    {
        if (plan == null || !plan.Points.Any(p => p.Journal != null)) return null;
        if (book == null || !await CanChangeSiteAsync(site, ReadSites | CreateGuardEntry)) return [];
        var matters = await CanChangeSiteAsync(site, ReadSites | ManageGuardMatters);
        var templates = await GuardTemplatesAsync(site);
        var active = await EquipmentRows("""
            SELECT category FROM unnest($3::uuid[]) AS category
            WHERE secpal.guard_retention_days($1,$2,category) IS NOT NULL
            """, r => r.GetGuid(0), tenant, site, templates.Select(t => t.CategoryId).ToArray());
        return plan.Points.Where(p => p.Journal is { } rule && (rule.Kind != "matter" || matters)
            && active.Contains(rule.Category) && templates.Any(rule.Matches)).Select(p => p.Id).ToArray();
    }

    private async Task<DutyPosting?> RecordDutyJournal(DutyDocument document, DutyCheck check)
    {
        var point = document.Brief.Plan!.Points.Single(p => p.Id == check.Point);
        var rule = point.Journal!;
        var text = check.Observation;
        if (document.Capture is { } interval)
            text += $"\n[{interval.Earliest} – {interval.Latest}]";
        var record = new GuardRecord(Guid.CreateVersion7(), document.Statement.Book!.Value, rule.Category, rule.Version,
            document.Capture?.Latest ?? document.LocalTime, null,
            new GuardContent(point.Label, text, JsonSerializer.SerializeToElement(new { })), false, null, null,
            rule.Kind == "matter", null);
        return await RecordGuardEntryAsync(document.Site, record) is IValueHttpResult { Value: GuardReceipt receipt }
            ? new(document.Id, check.Point, receipt.EntryId, receipt.Version, GuardInput.Instant(now)) : null;
    }

    private static IDataProtector JournalKey(IDataProtectionProvider keys, Guid org, Guid site, Guid handler) =>
        keys.CreateProtector("SecPal.Duty.Journal.v1", org.ToString(), site.ToString(), handler.ToString());

    private static DutyPosting VerifyPosting(IDataProtectionProvider keys, Guid org, Guid site, Guid handler, DutyPosting link, string proof)
    {
        if (JournalKey(keys, org, site, handler).Unprotect(proof) != Encode(link))
            throw new CryptographicException("Inconsistent posting receipt");
        return link;
    }

    private async Task SaveDutyPosting(Guid site, DutyPosting link, IDataProtectionProvider keys)
    {
        await EquipmentSql("""
            INSERT INTO secpal.duty_journal(tenant_id,site_id,membership_id,declaration,point,entry_id,version,posted,proof,linked_movement)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            """, tenant, site, membershipId, link.Declaration, link.Point, link.Entry, link.Version, now,
            JournalKey(keys, tenant, site, membershipId).Protect(Encode(link)), PersonnelInput.Db(link.Movement));
    }

    private Task<DutyPosting[]> DutyPostings(Guid site, Guid[] declarations, IDataProtectionProvider keys) =>
        EquipmentRows("""
            SELECT declaration,point,entry_id,version,posted,membership_id,proof,linked_movement FROM secpal.duty_journal
            WHERE tenant_id=$1 AND site_id=$2 AND declaration=ANY($3)
            ORDER BY declaration,point
            """, r => VerifyPosting(keys, tenant, site, r.GetGuid(5),
            new(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetGuid(3), GuardInput.Instant(r.GetDateTime(4)), GuardNullableGuid(r, 7)), r.GetString(6)),
            tenant, site, declarations);

    private const string PendingJournal = """
            FROM secpal.duty_event d
            CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') a
            CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'brief'->'plan'->'points') p
            LEFT JOIN secpal.guard_book b ON (b.tenant_id,b.site_id,b.id)=(d.tenant_id,d.site_id,d.book_id)
                AND b.archived_at IS NULL
            WHERE (d.tenant_id,d.site_id)=($1,$2) AND d.kind IN ('accepted','refused')
                AND d.document::jsonb @? '$.statement.checks[*].journal'
                AND a->>'point'=p->>'id' AND a->>'state'='exception' AND a->>'source' IS NULL
                AND a->>'journal'=p->'journal'->>'kind'
                AND NOT EXISTS (SELECT FROM secpal.duty_journal j
                    WHERE (j.tenant_id,j.site_id,j.declaration,j.point)=(d.tenant_id,d.site_id,d.id,(a->>'point')::uuid))
                AND NOT EXISTS (SELECT FROM secpal.duty_event c WHERE
                    (c.tenant_id,c.site_id,c.target)=(d.tenant_id,d.site_id,d.id) AND c.kind='cancelled')
            """;

    private async Task<DutyJournalQueue> DutyJournalQueueAsync(Guid site, Guid? book)
    {
        var manager = await CanChangeSiteAsync(site, ManageDuty);
        var handler = await CanChangeSiteAsync(site, ResolveDuty | CreateGuardEntry);
        if (!manager && !handler && !await CanChangeSiteAsync(site, DeclareDuty)) return new(false, false, false, false, []);
        var staff = (await EquipmentRows("SELECT entries,matters,movements FROM secpal.duty_journal_staff($1,false)",
            r => (Entries: r.GetBoolean(0), Matters: r.GetBoolean(1), Movements: r.GetBoolean(2)), site)).Single();
        // Expose only the presence of an actual uncovered obligation at this
        // site. A configured rule alone does not require deferred processing.
        var unstaffed = manager && (!staff.Entries || !staff.Matters || !staff.Movements) && (await EquipmentRows($"""
            SELECT EXISTS (SELECT 1
            {PendingJournal}
                AND d.book_id IS NOT DISTINCT FROM $5::uuid
                AND NOT CASE WHEN a->>'movement' IS NOT NULL THEN $6 WHEN a->>'journal'='matter' THEN $4 ELSE $3 END)
            """, r => r.GetBoolean(0), tenant, site, staff.Entries, staff.Matters, PersonnelInput.Db(book), staff.Movements)).Single();
        if (!handler)
            return new(staff.Entries, staff.Matters, staff.Movements, unstaffed, []);
        var matters = await CanChangeSiteAsync(site, ManageGuardMatters);
        var stock = await DutyStockAccess(site);
        // Keep this projection separate from personal history. Even the
        // assigned handler receives only the ordinary journal content.
        var tasks = await EquipmentRows($"""
            SELECT d.id,(a->>'point')::uuid,p->>'label',a->>'observation',d.document::jsonb->'brief'->>'book',
                (p->'journal')::text,d.received,d.document::jsonb->'capture'->>'earliest',
                d.document::jsonb->'capture'->>'latest',
                b.id IS NOT NULL AND secpal.guard_retention_days(d.tenant_id,d.site_id,(p->'journal'->>'category')::uuid) IS NOT NULL,
                a->>'movement' IS NOT NULL
            {PendingJournal}
                AND ($5 OR a->>'movement' IS NULL)
                AND d.book_id IS NOT DISTINCT FROM $4::uuid AND ($3 OR a->>'journal'='entry')
            ORDER BY d.position,p->>'id'
            """, r => new DutyJournalTask(new(r.GetGuid(0), r.GetGuid(1)), r.GetString(2), r.GetString(3), Text(r, 4),
            Decode<DutyJournalRule>(r.GetString(5)), GuardInput.Instant(r.GetDateTime(6)), Text(r, 7), Text(r, 8), r.GetBoolean(9), r.GetBoolean(10)),
            tenant, site, matters, PersonnelInput.Db(book), stock);
        if (tasks.Length != 0)
        {
            var templates = await GuardTemplatesAsync(site);
            tasks = tasks.Select(t => t with { Ready = t.Ready && templates.Any(t.Rule.Matches) }).ToArray();
        }
        return new(staff.Entries, staff.Matters, staff.Movements, unstaffed, tasks);
    }

    // The declaration can arrive before its movement. A missing,
    // ambiguous or expired source must never fall back to creation.
    internal async Task<DutyPosting?> MatchDutyMovement(Guid site, DutyDocument document, DutyCheck check, IDataProtectionProvider keys)
    {
        if (check.Movement is not Guid movement || check.Journal != "entry" || document.Statement.Book is not Guid book
            || document.Capture == null || document.Endpoint is not Guid endpoint
            || document.Brief.Stock is not { } stock || stock.JournalBook != book) return null;
        var chain = stock.BookingChain(movement);
        if (chain.Length == 0) return null;
        await EquipmentSql("""
            SELECT set_config('secpal.equipment_tenant',$1,true),set_config('secpal.equipment_site',$2,true)
            """, tenant.ToString(), site.ToString());
        var accepted = await VerifiedDutyMovements(site, keys, chain.Select(m => m.Id).ToArray());
        if (!chain.All(m => accepted.Contains((endpoint, m)))) return null;
        var entries = await EquipmentRows("""
            SELECT entry,version FROM secpal.duty_movements($1,$2,ARRAY[$3::uuid]) WHERE book=$4
            """, r => new DutyPosting(document.Id, check.Point, r.GetGuid(0), r.GetGuid(1), GuardInput.Instant(now), movement),
            tenant, site, movement, book);
        return entries is [var existing] ? existing : null;
    }

    // A prepared offline declaration records the obligation only. Do not
    // manufacture personal online posting rights during background upload.
    internal async Task<IResult> PostDutyJournalAsync(Guid site, DutyJournalTarget input, IDataProtectionProvider keys)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | CreateGuardEntry)) return GuardUnavailable();
        var resolve = await CanChangeSiteAsync(site, ResolveDuty);
        if (!resolve && !await CanChangeSiteAsync(site, DeclareDuty)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        var document = (await EquipmentRows("""
            SELECT d.document FROM secpal.duty_event d
            WHERE d.tenant_id=$1 AND d.site_id=$2 AND ($5 OR d.membership_id=$3) AND d.id=$4
              AND d.kind IN ('accepted','refused')
            """, r => Decode<DutyDocument>(r.GetString(0)), tenant, site, membershipId, input.Declaration, resolve)).SingleOrDefault();
        if (document == null || !resolve && document.Brief.Stock != null && !await DutyStockAccess(site)
            || document.Statement.Checks?.SingleOrDefault(c => c.Point == input.Point) is not { Journal: not null } check)
            return GuardUnavailable();
        if (check.Movement != null && !await DutyStockAccess(site)) return GuardUnavailable();
        var book = document.Statement.Book;
        if (book == null || await DutyBriefAsync(site, book) == null
            || (await DutyJournalReady(site, book, document.Brief.Plan))?.Contains(input.Point) != true) return GuardUnavailable();
        if ((await DutyPostings(site, [document.Id], keys)).SingleOrDefault(p => p.Point == input.Point) is { } prior)
            return Results.Ok(prior);
        if ((await EquipmentRows("""
            SELECT 1 FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 AND target=$3 AND kind='cancelled'
            """, r => r.GetInt32(0), tenant, site, document.Id)).Length != 0) return GuardUnavailable();
        var link = check.Movement != null
            ? await MatchDutyMovement(site, document, check, keys)
            : await RecordDutyJournal(document, check);
        if (link == null) return Changed();
        await SaveDutyPosting(site, link, keys);
        return Results.Ok(link);
    }
}
