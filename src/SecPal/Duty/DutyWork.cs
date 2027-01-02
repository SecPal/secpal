// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyPriorScope(Guid? Book);
internal sealed record DutyContext(Guid? Book, Guid? Before = null, DutyPriorScope? PriorTasks = null);
internal sealed record DutySource(Guid Entry, Guid Version, string Title, string Occurred, bool Open,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid[]? KnownFor = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Standalone = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] GuardLabel? Category = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Parent = null);
internal sealed record DutySourceTarget(Guid Book, Guid Entry, Guid Version);
internal sealed record DutySourceDetail(GuardForm Form, GuardContent Content);
internal sealed record DutyNotice(Guid Id, string Text, DateTime Published, DateTime? Until);
internal sealed record DutyBrief(string Company, string Site, string? Book, string Zone, DutySource[] Sources,
    DutyNotice[]? Notices = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyPlan? Plan = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyInventory? Stock = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid[]? JournalReady = null);
internal sealed record DutyView(DutyBrief Brief, string Revision, DateTime AsOf, DutyDocument[] History, Guid? Next, DutyPlans? Plans, Guid[] LinkedStock, DutyStockReview[] StockReviews, DutyPosting[] Posted, bool StockAccess, bool StockHistory, DutyJournalQueue JournalQueue, DutyReports Reports, bool RouteCompanyReports, Guid[] Cancelled, DutyPhotoClosure[] PhotoClosures);
internal sealed record DutyPhotoClosure(Guid Declaration, DateTime Erased);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record DutyInput(Guid RequestId, Guid? Book, string Revision, string Decision, string? Note, bool Confirmed,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Target = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Reason = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Minutes = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyCheck[]? Checks = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyReading[]? Readings = null);
internal sealed record DutyObservation(Guid Request, string Text,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Action = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Target = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTime? Until = null);
internal sealed record DutyCapture(string Earliest, string Latest, string Prepared, string Evidence,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Shared = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyObservation[]? Provisional = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Attestation = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool OutdatedNotices = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyChange? Change = null);
internal sealed record DutyOrigin(string Decision, string LocalTime);
internal sealed record DutyDocument(string Format, Guid Tenant, Guid Site, Guid Membership, Guid Account,
    Guid? Endpoint, Guid Id, string Received, string LocalTime, DutyBrief Brief, DutyInput Statement,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyOrigin? Origin = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyCapture? Capture = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] GuardAttachmentOriginal[]? Photos = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyPosting[]? Journal = null);

internal static partial class TenantEndpoints
{
    internal static void MapDuty(RouteGroupBuilder write, GuardWork run)
    {
        write.MapPost("/duty-erasure", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyErasureInput input) =>
            run(http, store, membershipId, w => w.EraseDutyAsync(site, input, keys))).Produces<TenantReference>();
        write.MapPost("/duty-schedule", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyPriorScope input) =>
            run(http, store, membershipId, w => w.DutyScheduleAsync(site, input.Book, keys))).Produces<DutySchedule>();
        write.MapPost("/duty-period", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, DutyPeriodInput input) =>
            run(http, store, membershipId, w => w.SetDutyPeriodAsync(site, input))).Produces<DutyPeriod>();
        write.MapPost("/duty-hold", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyHoldInput input) =>
            run(http, store, membershipId, w => w.HoldDutyAsync(site, input, keys))).Produces<DutyHold>();
        write.MapPost("/duty-held", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyPriorScope input) =>
            run(http, store, membershipId, w => w.DutyReviewAsync(site, input.Book, keys, null))).Produces<DutyHeld[]>();
        write.MapPost("/duty-review", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyReviewInput input) =>
            run(http, store, membershipId, w => w.DutyReviewAsync(site, input.Book, keys, input))).Produces<DutyResolution>();
        write.MapPost("/duty-report", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyReportCommand input) =>
            run(http, store, membershipId, w => w.ActOnReportAsync(site, input, keys))).Produces<DutyReportStatus>();
        write.MapPost("/duty-journal", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyJournalTarget input) =>
            run(http, store, membershipId, w => w.PostDutyJournalAsync(site, input, keys))).Produces<DutyPosting>();
        write.MapPost("/duty-plans", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, DutyPlanInput input) =>
            run(http, store, membershipId, w => w.SaveDutyPlanAsync(site, input))).Produces<TenantReference>();
        write.MapPost("/duty-photo", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, Guid membershipId, Guid site, DutyPhotoTarget input) =>
            run(http, store, membershipId, w => w.ReadDutyPhotoAsync(site, input, protection)))
            .RequireRateLimiting("guard-attachments").Produces<GuardAttachmentContent>();
        write.MapPost("/duty-with-attachments", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] GuardAttachmentStorage storage,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyPhotoRequest input) =>
            WithGuardUploads(input.Attachments, check => run(http, store, membershipId,
                w => input is { Statement: not null, Attachments.Length: > 0 }
                    ? w.WithUploads(check).DutyAsync(site, keys, input.Statement.Book, input.Statement,
                        uploads: input.Attachments, protection: protection, storage: storage)
                    : Task.FromResult<IResult>(Results.BadRequest()))))
            .WithMetadata(new RequestSizeLimitAttribute(GuardAttachmentLimits.UploadBytes)).RequireRateLimiting("guard-attachments")
            .Produces<DutyDocument>();
        write.MapPost("/duty-proof", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] GuardAttachmentProtection protection, [FromServices] IDataProtectionProvider keys,
            Guid membershipId, Guid site, DutyProofTarget input) =>
            run(http, store, membershipId, w => w.DutyProofAsync(site, input.Id, protection, keys))).RequireRateLimiting("guard-attachments").Produces<DutyProof>();
        write.MapPost("/duty-source", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, DutySourceTarget input) =>
            run(http, store, membershipId, w => w.DutySourceAsync(site, input))).Produces<DutySourceDetail>();
        write.MapPost("/duty-view", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyContext input) =>
            run(http, store, membershipId, w => w.DutyAsync(site, keys, input.Book, null, input.Before, priorTasks: input.PriorTasks))).Produces<DutyView>();
        write.MapPost("/duty", (HttpContext http, [FromServices] TenantStore store,
            [FromServices] IDataProtectionProvider keys, Guid membershipId, Guid site, DutyInput input) =>
            run(http, store, membershipId, w => w.DutyAsync(site, keys, input.Book, input))).Produces<DutyDocument>();
    }
}

internal sealed partial class TenantWork
{
    private async Task<DutyBrief?> DutyBriefAsync(Guid site, Guid? book)
    {
        var scope = (await EquipmentRows("""
            SELECT t.legal_name,s.name,b.name,t.business_time_zone
            FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
            LEFT JOIN secpal.guard_book b ON (b.tenant_id,b.site_id,b.id)=(t.id,s.id,$3::uuid) AND b.archived_at IS NULL
            WHERE t.id=$1 AND s.id=$2 AND s.deactivated_at IS NULL AND (b.id IS NOT NULL OR
                ($3 IS NULL AND NOT EXISTS (SELECT FROM secpal.guard_book WHERE tenant_id=$1 AND site_id=$2 AND archived_at IS NULL)))
            """, r => new DutyBrief(r.GetString(0), r.GetString(1), Text(r, 2), r.GetString(3), []),
            tenant, site, PersonnelInput.Db(book))).SingleOrDefault();
        if (scope == null) return null;
        var sources = (await EquipmentRows("SELECT secpal.duty_sources($1,$2,$3)",
            r => Decode<DutySource[]>(r.GetString(0)), tenant, site, PersonnelInput.Db(book))).Single();
        // An expired replacement never brings the original notice back.
        var notices = await EquipmentRows("""
            SELECT n.id,n.document::jsonb->'statement'->>'note',n.received,expiry.until_at
            FROM secpal.duty_event n CROSS JOIN LATERAL (
                SELECT secpal.duty_notice_until(n.document,n.received) AS until_at
            ) expiry
            WHERE n.tenant_id=$1 AND n.site_id=$2 AND n.book_id IS NOT DISTINCT FROM $3::uuid AND n.kind='notice'
                AND (expiry.until_at IS NULL OR expiry.until_at>$4) AND NOT EXISTS (
                    SELECT FROM secpal.duty_event v WHERE (v.tenant_id,v.site_id,v.target)=(n.tenant_id,n.site_id,n.id)
                        AND v.kind IN ('notice','withdrawn'))
            ORDER BY n.position DESC
            """, r => new DutyNotice(r.GetGuid(0), r.GetString(1), r.GetDateTime(2), r.IsDBNull(3) ? null : r.GetDateTime(3)),
            tenant, site, PersonnelInput.Db(book), now);
        return scope with { Sources = sources, Notices = notices };
    }

    internal async Task<IResult> DutySourceAsync(Guid site, DutySourceTarget input)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        // Re-evaluate the exact ordinary source under current rights. An old
        // receipt or superseded selection never opens a later entry version.
        var detail = (await EquipmentRows("""
            SELECT v.document->22,v.document->21
            FROM secpal.guard_entry e
            JOIN secpal.guard_book b ON (b.tenant_id,b.site_id,b.id)=(e.tenant_id,e.site_id,e.book_id)
            JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=
                (e.tenant_id,e.site_id,e.id,e.last_change)
            WHERE (e.tenant_id,e.site_id,e.book_id,e.id,e.last_event)=($1,$2,$3,$4,$5)
              AND b.archived_at IS NULL AND e.recipient_membership IS NULL AND v.recipient_membership IS NULL
              AND secpal.duty_sources($1,$2,$3) @> jsonb_build_array(jsonb_build_object('entry',$4::uuid,'version',$5::uuid))
            """, r => new DutySourceDetail(Decode<GuardForm>(r.GetString(0)), Decode<GuardContent>(r.GetString(1))),
            tenant, site, input.Book, input.Entry, input.Version)).SingleOrDefault();
        return detail == null ? GuardUnavailable() : Results.Ok(detail);
    }

    internal async Task<IResult> DutyAsync(Guid site, IDataProtectionProvider keys, Guid? book, DutyInput? input, Guid? before = null,
        GuardAttachmentInput[]? uploads = null, GuardAttachmentProtection? protection = null, GuardAttachmentStorage? storage = null, DutyPriorScope? priorTasks = null)
    {
        var required = ReadSites | ReadGuardLog | ReadDuty;
        var notice = input?.Decision is "notice" or "withdrawn";
        var amendment = input?.Decision is "corrected" or "supplemented" or "cancelled";
        if (input != null) required |= notice ? WriteDutyNotice : amendment ? AmendDuty : DeclareDuty;
        if (!await CanChangeSiteAsync(site, required)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        var files = DutyPhotos(uploads);
        if (files == null || files.Length > 0 && (notice || amendment)) return Results.BadRequest();
        var stockAccess = await DutyStockAccess(site);
        var request = GuardRequestDocument(input, files);
        if (input != null)
        {
            var replay = (await EquipmentRows("""
                SELECT nonce,fingerprint,document FROM secpal.duty_event
                WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND request_id=$4
                    AND ($5 OR document::jsonb->'brief'->'stock' IS NULL)
                """, r => new { Nonce = r.GetFieldValue<byte[]>(0), Digest = r.GetFieldValue<byte[]>(1), Body = r.GetString(2) },
                tenant, site, membershipId, input.RequestId, stockAccess)).SingleOrDefault();
            if (replay != null)
                return CryptographicOperations.FixedTimeEquals(replay.Digest, GuardIntegrity.RequestFingerprint(request, replay.Nonce))
                    ? Results.Ok(Decode<DutyDocument>(replay.Body)) : Changed();
            if (!GuardInput.FreshRequest(input.RequestId, now) || !input.Confirmed
                || !notice && !amendment && input.Decision is not ("accepted" or "refused")
                || !GuardInput.Text(input.Note, notice ? 500 : 2000, input.Decision is "notice" or "corrected" or "supplemented")
                || input.Decision is "withdrawn" or "cancelled" && input.Note != null
                || input.Minutes != null && (input.Decision != "notice" || !int.TryParse(input.Minutes,
                    System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var minutes)
                    || minutes is < 1 or > 525600)
                || input.Target.HasValue && !notice && !amendment
                || !input.Target.HasValue && (amendment || input.Decision == "withdrawn")
                || (input.Target.HasValue ? !GuardInput.Text(input.Reason, 500, true) : input.Reason != null))
                return Results.BadRequest();
        }
        DutyOrigin? origin = null;
        DutyBrief brief;
        if (amendment && input != null)
        {
            var original = (await EquipmentRows("""
                SELECT d.document FROM secpal.duty_event d
                WHERE d.tenant_id=$1 AND d.site_id=$2 AND d.membership_id=$3 AND d.id=$4
                    AND d.kind IN ('accepted','refused') AND NOT EXISTS (
                        SELECT FROM secpal.duty_event c WHERE (c.tenant_id,c.site_id,c.target)=(d.tenant_id,d.site_id,d.id)
                            AND c.kind='cancelled')
                """, r => Decode<DutyDocument>(r.GetString(0)), tenant, site, membershipId, input.Target!.Value)).SingleOrDefault();
            if (original == null || !stockAccess && original.Brief.Stock != null) return GuardUnavailable();
            // The amendment concerns the immutable declaration, including a
            // site-wide or archived scope. No current book is substituted.
            if (input.Book != original.Statement.Book || input.Revision != original.Statement.Revision)
                return Changed();
            origin = new(original.Statement.Decision, original.LocalTime);
            brief = original.Brief;
        }
        else
        {
            var current = await DutyBriefAsync(site, book);
            if (current == null) return GuardUnavailable();
            var plans = await DutyPlansAsync(site, book);
            var stock = stockAccess ? DutyInventory.Project(await EquipmentSnapshot(site, (long)ReadEquipment, keys)) : null;
            if (stock != null && book is Guid currentBook && plans.Active?.Points.Any(p => p.Journal?.Kind == "entry") == true)
                stock = await WithDutyBookings(site, stock, [currentBook], false);
            brief = current with
            {
                Plan = plans.Active,
                Stock = stock,
                JournalReady = await DutyJournalReady(site, book, plans.Active)
            };
            if (book != null && plans.Active is { Points.Length: > 0 } && current.Sources.Any(s => s.Open))
            {
                var links = await EquipmentRows("SELECT entry_id,point_id FROM secpal.duty_point_links($1,$2,$3)",
                    r => (r.GetGuid(0), r.GetGuid(1)), tenant, site, book.Value);
                brief = WithKnownMatters(brief, links);
            }
            var revision = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Encode(new { tenant, site, book, membershipId, brief }))));
            if (input == null)
            {
                var taskBook = book;
                if (priorTasks != null)
                {
                    if (await SiteAuthorityAsync(site) is not { Active: true } access ||
                        (access.Permissions & (long)(ManageDuty | ResolveDuty)) == 0 &&
                        (access.Actions & (DutyAction.SendReport | DutyAction.ReceiveReport | DutyAction.Clarify | DutyAction.Hold | DutyAction.Delete)) == 0)
                        return GuardUnavailable();
                    taskBook = priorTasks.Book;
                    if (taskBook == null ? book == null : (await EquipmentRows("""
                        SELECT id FROM secpal.guard_book
                        WHERE tenant_id=$1 AND site_id=$2 AND id=$3 AND archived_at IS NOT NULL
                        """, r => r.GetGuid(0), tenant, site, taskBook.Value)).Length != 1)
                        return GuardUnavailable();
                }
                var history = await EquipmentRows("""
                    SELECT document FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2
                        AND membership_id=$3
                        AND ($5 OR document::jsonb->'brief'->'stock' IS NULL)
                        AND ($4::uuid IS NULL OR position < (
                            SELECT position FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND id=$4))
                    ORDER BY position DESC LIMIT 51
                    """, r => Decode<DutyDocument>(r.GetString(0)), tenant, site, membershipId, PersonnelInput.Db(before), stockAccess);
                var ids = history.Take(50).Select(d => d.Id).ToArray();
                var cancelled = await EquipmentRows("""
                    SELECT target FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3
                        AND kind='cancelled' AND target=ANY($4)
                    """, r => r.GetGuid(0), tenant, site, membershipId, ids);
                var closures = await EquipmentRows("""
                    SELECT declaration,erased FROM secpal.duty_photo_closure
                    WHERE tenant_id=$1 AND site_id=$2 AND declaration=ANY($3) ORDER BY declaration
                    """, r => new DutyPhotoClosure(r.GetGuid(0), r.GetDateTime(1)), tenant, site, ids);
                var stockHistory = stockAccess && Allows(await GuardPermissionsAsync(site), EquipmentHistory);
                return Results.Ok(new DutyView(brief, revision, now, history.Take(50).ToArray(),
                    history.Length > 50 ? history[49].Id : null,
                    await CanChangeSiteAsync(site, ManageDuty) ? plans : null,
                    stockAccess ? await LinkedDutyStock(site, keys, history.Take(50)) : [],
                    stockHistory ? await ReviewDutyStock(site, keys, history.Take(50)) : [],
                    await DutyPostings(site, ids, keys), stockAccess, stockHistory, await DutyJournalQueueAsync(site, taskBook),
                    await DutyReportsAsync(site, taskBook, ids, keys),
                    CompanyActions.HasFlag(DutyAction.RouteReport), cancelled, closures));
            }
            if (input.Revision != revision) return Changed();
            if (notice && input.Target is Guid prior && !brief.Notices!.Any(n => n.Id == prior)) return Changed();
        }
        // Never copy the shared briefing into a notice.
        if (notice) brief = brief with { Sources = [], Notices = [], Plan = null, Stock = null, JournalReady = null };
        if (notice || amendment ? input.Checks != null || input.Readings != null
            : !DutyCheck.Valid(brief, input.Checks, files.Length) || !DutyReading.Valid(brief.Stock, input.Readings))
            return Results.BadRequest();
        if (CheckGuardUploads(site, input.RequestId, files, storage) is { } problem) return problem;
        var local = TimeZoneInfo.ConvertTime(new DateTimeOffset(now), TimeZoneInfo.FindSystemTimeZoneById(brief.Zone));
        var document = new DutyDocument("secpal-duty-v1", tenant, site, membershipId, actor, WorkEndpoint,
            Guid.NewGuid(), GuardInput.Instant(now), GuardInput.WithOffset(local), brief, input, origin, Photos: files.Length == 0 ? null : files.Select(f => f.Original).ToArray());
        if (!amendment && !notice && brief.JournalReady is { Length: > 0 } ready)
        {
            var posted = new List<DutyPosting>();
            foreach (var check in input.Checks ?? [])
            {
                if (check.Journal == null || !ready.Contains(check.Point)) continue;
                if (await RecordDutyJournal(document, check) is not { } link) return Changed();
                posted.Add(link);
            }
            if (posted.Count > 0) document = document with { Journal = posted.ToArray() };
        }
        var head = (await EquipmentRows("""
            SELECT position,checkpoint FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2
            UNION ALL SELECT position,checkpoint FROM secpal.duty_gap WHERE tenant_id=$1 AND site_id=$2
            ORDER BY position DESC LIMIT 1
            """, r => (Position: r.GetInt64(0), Hash: r.GetFieldValue<byte[]>(1)), tenant, site)).SingleOrDefault();
        if (!await AppendDuty(document, request, head)) return Changed();
        foreach (var link in document.Journal ?? []) await SaveDutyPosting(site, link, keys);
        if (files.Length != 0) await SaveDutyPhotos(site, document.Id, false, files, protection!);
        return Results.Ok(document);
    }

    private async Task<bool> AppendDuty(DutyDocument document, JsonElement request, (long Position, byte[]? Hash) head)
    {
        var site = document.Site;
        var input = document.Statement;
        var body = Encode(document);
        var nonce = RandomNumberGenerator.GetBytes(32);
        var previous = head.Hash ?? GuardIntegrity.Genesis;
        var position = head.Position + 1;
        var checkpoint = GuardIntegrity.Checkpoint(site, position, EquipmentDigest(nonce, body), previous);
        var added = await EquipmentSql("""
            INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
                position,nonce,fingerprint,predecessor,checkpoint,document,target)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
            ON CONFLICT DO NOTHING
            """, tenant, site, PersonnelInput.Db(input.Book), document.Id, membershipId, input.RequestId, now, input.Decision,
            position, nonce, GuardIntegrity.RequestFingerprint(request, nonce), previous, checkpoint, body, PersonnelInput.Db(input.Target));
        return added == 1;
    }
}
