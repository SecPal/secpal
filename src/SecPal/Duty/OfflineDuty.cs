// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;

namespace SecPal.Tenants;

internal sealed record OfflineDutyStock(string Revision, long ExpiresAt, string Digest);
internal sealed record OfflineDutyAuthority(string Revision, long ExpiresAt, string[] Areas, long? ShareUntil = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    OfflineDutyStock? Stock = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? NoticeRevision = null, long? NoticeUntil = null);

internal sealed record OfflineDutyArea(Guid? Book, DutyBrief Brief, string? Revision)
{
    internal static OfflineDutyArea Prepare(Guid? book, DutyBrief brief)
    {
        var area = new OfflineDutyArea(book, brief, Digest(book, brief));
        // Never present a shortened area as the full prepared briefing.
        return JsonSerializer.SerializeToUtf8Bytes(area, GuardInput.Json).Length <= 32000
            ? area : new OfflineDutyArea(book, brief with { Sources = [], Notices = [], Plan = null, Stock = null }, null);
    }

    internal static string Digest(Guid? book, DutyBrief brief) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { book, brief }, GuardInput.Json)));
}

internal sealed record OfflineDutyInput(DutyInput Statement, DutyBrief Brief, Guid[] Active, bool Shared = false, DutyObservation[]? Provisional = null,
    DutyInventory? Stock = null, DutyUnit[]? Changes = null, DutyMovement[]? Movements = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    bool OutdatedNotices = false)
{
    internal bool IsNotice => Statement.Decision is "notice" or "withdrawn";

    internal DutyBrief EffectiveBrief() => IsNotice
        ? Brief with { Sources = [], Notices = [], Plan = null, Stock = null, JournalReady = null }
        : Brief with
        {
            Stock = Stock?.WithPending(Changes, Movements).ForBook(Statement.Book),
            Notices = Brief.Notices!.Where(n => Active.Contains(n.Id)).ToArray()
        };

    internal bool Valid(OfflineDutyAuthority authority, Guid id, long latest) =>
        Statement is { Confirmed: true } && id.Version == 4 && Statement.RequestId == id
        && Brief is { Notices: not null, Stock: null } && Active != null && authority.Areas.Contains(Statement.Revision)
        && Statement.Revision == OfflineDutyArea.Digest(Statement.Book, Brief)
        && Active.SequenceEqual(Brief.Notices.Where(n => n.Until == null || new DateTimeOffset(n.Until.Value).ToUnixTimeMilliseconds() > latest)
            .Select(n => n.Id))
        && (IsNotice ? authority is { NoticeRevision: not null } && authority.NoticeUntil > latest && ValidNotice()
            : authority.ExpiresAt > latest && ValidDecision(authority, id, latest));

    internal bool ValidNotice() =>
        Statement is { Confirmed: true, Checks: null, Readings: null }
        && Stock == null && Changes == null && Movements == null && Provisional == null && !Shared
        && (!OutdatedNotices || Statement.Target == null)
        && (Statement.Target is Guid target ? Active.Contains(target) && GuardInput.Text(Statement.Reason, 500, true)
            : Statement.Reason == null)
        && (Statement.Decision == "withdrawn"
            ? Statement is { Target: not null, Note: null, Minutes: null }
            : Statement.Decision == "notice" && GuardInput.Text(Statement.Note, 500, true)
                && (Statement.Minutes == null || int.TryParse(Statement.Minutes, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var minutes) && minutes is >= 1 and <= 525600));

    private bool ValidObservation(DutyObservation row, long latest)
    {
        if (row.Target is Guid target && !Brief.Notices!.Any(n => n.Id == target)) return false;
        var activeTarget = row.Target is Guid prior && Active.Contains(prior);
        var until = row.Until is DateTime end ? new DateTimeOffset(end).ToUnixTimeMilliseconds() : (long?)null;
        return row.Action switch
        {
            null => row.Target == null && until == null && GuardInput.Text(row.Text, 500, true),
            "notice" => (until == null || until > latest) && GuardInput.Text(row.Text, 500, true),
            "withdrawn" => activeTarget && until == null && row.Text == "",
            "lapsed" => activeTarget && until <= latest && row.Text == "",
            _ => false
        };
    }

    internal bool ValidObservations(Guid id, long latest) =>
        Provisional == null || !IsNotice && Provisional.Length <= 32
        && Provisional.All(o => o != null && o.Request.Version == 4 && o.Request != id && ValidObservation(o, latest))
        && Provisional.Select(o => o.Request).Distinct().Count() == Provisional.Length;

    private bool ValidDecision(OfflineDutyAuthority authority, Guid id, long latest) =>
        Statement is { Decision: "accepted" or "refused", Target: null, Reason: null, Minutes: null } && GuardInput.Text(Statement.Note, 2000, false)
        && (!Shared || authority.ShareUntil > latest && GuardInput.Text(Statement.Note, 500, true))
        && ValidObservations(id, latest)
        && (Stock == null ? Changes == null && Movements == null && !(authority.Stock?.ExpiresAt > latest)
            : authority.Stock is { } grant && grant.ExpiresAt > latest && grant.Digest == Stock.Digest() && Stock.Accepts(Changes, Movements));
}

internal sealed partial class TenantWork
{
#if SECPAL_ANDROID_WORK_QUALIFICATION
    internal async Task<OfflineDutyArea[]> OfflineDutyAreas(Guid site, string name, string zone, bool supportsPlans, bool supportsFunctions, bool supportsJournal, bool supportsReports)
    {
        var areas = await EquipmentRows("""
            SELECT book,label,company,sources,notices FROM secpal.offline_duty_brief()
            """, r =>
        {
            Guid? book = r.IsDBNull(0) ? null : r.GetGuid(0);
            var brief = new DutyBrief(r.GetString(2), name, Text(r, 1), zone,
                Decode<DutySource[]>(r.GetString(3)), Decode<DutyNotice[]>(r.GetString(4)));
            return (Book: book, Brief: brief);
        });
        var links = areas.Any(a => a.Brief.Sources.Any(s => s.Open))
            ? await EquipmentRows("SELECT entry_id,point_id FROM secpal.offline_duty_links()", r => (r.GetGuid(0), r.GetGuid(1)))
            : [];
        var result = new List<OfflineDutyArea>();
        foreach (var area in areas)
        {
            var plan = (await DutyPlansAsync(site, area.Book)).Active;
            var linked = WithKnownMatters(area.Brief with { Plan = plan }, links);
            var unsupported = !supportsReports && plan?.Points.Any(p => p.Report != null) == true
                || !supportsJournal && plan?.Points.Any(p => p.Journal != null) == true
                || !supportsPlans && plan is { Points.Length: > 0 }
                || !supportsFunctions && (plan?.FunctionKinds is { Length: > 0 } || linked.Sources.Any(s => s.KnownFor != null));
            result.Add(unsupported
                ? new OfflineDutyArea(area.Book, area.Brief with { Sources = [], Notices = [] }, null)
                : OfflineDutyArea.Prepare(area.Book, linked));
        }
        return result.ToArray();
    }

    internal async Task<IResult> StoreOfflineDuty(Guid site, OfflineDutyInput declaration, IDataProtectionProvider keys,
        GuardAttachmentProtection protection, GuardAttachmentStorage storage, GuardAttachmentInput[]? uploads,
        OfflineGuardOriginal[]? originals, OfflineGuardProvenance provenance)
    {
        var input = declaration.Statement;
        var id = input.RequestId;
        var receipts = await EquipmentRows("SELECT * FROM secpal.offline_duty_receipt($1)", row => new
        {
            Position = row.GetInt64(0),
            Hash = row.IsDBNull(1) ? null : row.GetFieldValue<byte[]>(1),
            Digest = row.IsDBNull(2) ? null : row.GetFieldValue<byte[]>(2),
            Accepted = row.GetBoolean(3)
        }, id);
        if (receipts is not [var prior]) return GuardUnavailable();
        if (prior.Digest == null && declaration.IsNotice && provenance.WithholdingReason == null
            && !(await EquipmentRows("""
                SELECT secpal.offline_notice_source($1::uuid,$2::uuid,$3::text::timestamptz,$4::text::timestamptz)
                """, r => r.GetBoolean(0), PersonnelInput.Db(input.Book), PersonnelInput.Db(input.Target),
                provenance.Authority!.IssuedAt, provenance.CaptureLatest)).Single())
            provenance = provenance with { WithholdingReason = "target-changed" };
        return await StoreVerifiedDuty(site, declaration, keys, protection, storage, uploads, originals, provenance,
            (prior.Position, prior.Hash, prior.Digest, prior.Accepted));
    }
#endif

    // Post-verification booking boundary. The caller owns the locked tenant
    // transaction and supplies the receipt for the authenticated original.
    internal async Task<IResult> StoreVerifiedDuty(Guid site, OfflineDutyInput declaration, IDataProtectionProvider keys,
        GuardAttachmentProtection protection, GuardAttachmentStorage storage, GuardAttachmentInput[]? uploads,
        OfflineGuardOriginal[]? originals, OfflineGuardProvenance provenance,
        (long Position, byte[]? Hash, byte[]? Digest, bool Accepted) prior)
    {
        var input = declaration.Statement;
        var id = input.RequestId;
        var digest = Convert.FromHexString(provenance.EndpointPayloadDigest);
        static IResult Receipt(Guid id, bool accepted) => Results.Ok(new GuardReceipt(id, id, accepted ? "accepted" : "withheld"));
        if (prior.Digest != null && !CryptographicOperations.FixedTimeEquals(prior.Digest, digest)) return Changed();
        var files = DutyPhotos(uploads);
        if (files == null || files.Length != (originals?.Length ?? 0)
            || files.Where((file, i) => originals![i]?.Matches(file.Original) != true).Any())
            return prior.Digest == null ? Results.BadRequest() : Changed();
        if (declaration.IsNotice && (files.Length != 0 || !declaration.ValidNotice())) return Results.BadRequest();
        if (!DutyCheck.Valid(declaration.EffectiveBrief(), input.Checks, files.Length)
            || !DutyReading.Valid(declaration.Stock?.WithPending(declaration.Changes, declaration.Movements), input.Readings)) return Results.BadRequest();
        if (prior.Digest != null) return Receipt(id, prior.Accepted);
        if (await CheckGuardUploadsAsync(files, storage) is { } problem) return problem;
        var accepted = provenance.WithholdingReason == null;
        provenance = accepted ? provenance with { AcceptedAt = GuardInput.Instant(now) }
            : provenance with { WithheldAt = GuardInput.Instant(now) };
        var evidence = Encode(provenance);
        var commitment = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(evidence)));
        if (accepted)
        {
            var brief = declaration.EffectiveBrief();
            var local = TimeZoneInfo.ConvertTime(new DateTimeOffset(now), TimeZoneInfo.FindSystemTimeZoneById(brief.Zone));
            var capture = CaptureReceipt(provenance, commitment, declaration);
            var document = new DutyDocument("secpal-duty-v1", tenant, site, membershipId, actor, WorkEndpoint, id,
                GuardInput.Instant(now), GuardInput.WithOffset(local), brief, input, Capture: capture,
                Photos: files.Length == 0 ? null : files.Select(f => f.Original).ToArray());
            if (!await AppendDuty(document, GuardRequestDocument(input, files), (prior.Position, prior.Hash)))
                return Changed();
        }
        var archive = keys.CreateProtector("SecPal.Duty.Offline.v1", tenant.ToString(), site.ToString(), id.ToString()).Protect(evidence);
        await EquipmentSql("""
            INSERT INTO secpal.duty_capture(tenant_id,site_id,membership_id,endpoint_id,request_id,received,payload_digest,evidence,declaration)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            """, tenant, site, membershipId, WorkEndpoint!.Value, id, now, digest, Encode(new { commitment, archive }),
            accepted ? id : DBNull.Value);
        await SaveDutyPhotos(site, id, !accepted, files, protection);
        return Receipt(id, accepted);
    }
}
