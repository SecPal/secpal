// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyPeriodInput(Guid RequestId, bool Company, string Purpose, int? Days, int Previous);
internal sealed record DutyPeriod(Guid Version, bool Company, string Purpose, int? Days, int Ordinal, DateTime Effective);
internal sealed record DutyHoldInput(Guid RequestId, Guid? Book, Guid Original, int Previous, string Reason, int? ReviewDays,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Withheld = false);
internal sealed record DutyHold(int Ordinal, string Recorded, string? ReviewAt, string? Reason);
internal sealed record DutyDeadline(string Purpose, DutyPeriod? Period, DateTime? Until);
internal sealed record DutyErasureInput(Guid RequestId, Guid? Book, Guid Original, string Revision, bool Confirmed, bool Withheld = false);
internal sealed record DutyDisposal(string? Revision, bool Pending, bool Ordered, bool AuthorityPending, bool PhotosOnly);
internal sealed record DutyNoticeLife(string State, DateTime? End, DateTime Version, int Count);
internal sealed record DutyGroup(Guid Original, DateTime Started, DateTime? Latest, DutyDeadline[] Deadlines,
    DutyHold[] Holds, DutyDisposal? Disposal, DutyNoticeLife? Notice, bool AwaitingReceipt, bool StockPending, DateTime? PhotosErased, bool Withheld = false);
internal sealed record DutySchedule(bool Company, DutyPeriod[] Periods, DutyGroup[] Groups);

internal sealed partial class TenantWork
{
    private sealed record HoldProof(DutyHoldInput Input, string Recorded, string? ReviewAt);

    private static IDataProtector HoldKey(IDataProtectionProvider keys, Guid org, Guid site, Guid actor, Guid request) =>
        keys.CreateProtector("SecPal.Duty.Hold.v1", org.ToString(), site.ToString(), actor.ToString(), request.ToString());

    private static HoldProof VerifyHold(IDataProtectionProvider keys, Guid org, Guid site, Guid actor, Guid request,
        Guid original, Guid? book, int ordinal, DateTime recorded, DateTime? reviewAt, string proof)
    {
        var held = Decode<HoldProof>(HoldKey(keys, org, site, actor, request).Unprotect(proof));
        RequireDuty((held.Input.RequestId, held.Input.Original, held.Input.Book, held.Input.Previous) ==
            (request, original, book, ordinal - 1) && held.Recorded == GuardInput.Instant(recorded)
            && held.ReviewAt == (reviewAt.HasValue ? GuardInput.Instant(reviewAt.Value) : null)
            && (held.Input.ReviewDays is int days ? recorded.AddDays(days) : (DateTime?)null) == reviewAt);
        return held;
    }

    private async Task<IResult?> RetentionAccess(Guid site, DutyAction action = 0, bool policy = false)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty)
            || await SiteAuthorityAsync(site) is not { Active: true } access
            || policy && (access.Permissions & (long)DutyRetention) == 0
            || action != 0 && (!access.Actions.HasFlag(action) || (access.Permissions & (long)DutyEvidence) == 0))
            return GuardUnavailable();
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true),set_config('secpal.duty_retention',$1,true)", site.ToString());
        return null;
    }

    private Task<DutyPeriod[]> Periods(Guid site) => EquipmentRows("""
        SELECT DISTINCT ON (site_id,purpose) request_id,site_id IS NULL,purpose,days,ordinal,effective
        FROM secpal.duty_period WHERE tenant_id=$1 AND (site_id IS NULL OR site_id=$2)
        ORDER BY site_id,purpose,ordinal DESC
        """, r => new DutyPeriod(r.GetGuid(0), r.GetBoolean(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetInt32(3),
        r.GetInt32(4), r.GetDateTime(5)), tenant, site);

    internal async Task<IResult> SetDutyPeriodAsync(Guid site, DutyPeriodInput input)
    {
        if (input.Company && !Has(DutyRetention)) return GuardUnavailable();
        if (await RetentionAccess(site, policy: true) is { } problem) return problem;
        if (input.Purpose is not ("all" or "declaration" or "notice" or "photo" or "report" or "movement" or "proof")
            || input.Days is < 1 or > 36500 || input.Company && input.Purpose == "all" && input.Days == null)
            return Results.BadRequest();
        var location = input.Company ? (Guid?)null : site;
        var replay = (await EquipmentRows("""
            SELECT site_id IS NULL,purpose,days,ordinal,effective FROM secpal.duty_period
            WHERE tenant_id=$1 AND membership_id=$2 AND request_id=$3
            """, r => new DutyPeriod(input.RequestId, r.GetBoolean(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetInt32(2),
            r.GetInt32(3), r.GetDateTime(4)), tenant, membershipId, input.RequestId)).SingleOrDefault();
        if (replay != null)
            return (replay.Company, replay.Purpose, replay.Days, replay.Ordinal - 1)
                == (input.Company, input.Purpose, input.Days, input.Previous) ? Results.Ok(replay) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now)) return Results.BadRequest();
        var current = (await Periods(site)).SingleOrDefault(p => p.Company == input.Company && p.Purpose == input.Purpose);
        if ((current?.Ordinal ?? 0) != input.Previous) return Changed();
        if (!(await EquipmentRows("SELECT secpal.duty_period_compatible($1::uuid,$2,$3::int)", r => r.GetBoolean(0),
            PersonnelInput.Db(location), input.Purpose, (object?)input.Days ?? DBNull.Value)).Single())
            return Results.UnprocessableEntity();
        if (!(await EquipmentRows("SELECT secpal.duty_photo_compatible($1::uuid,$2,$3::int)", r => r.GetBoolean(0),
            PersonnelInput.Db(location), input.Purpose, (object?)input.Days ?? DBNull.Value)).Single())
            return Results.UnprocessableEntity(new TenantDenial("duty_photo_period"));
        var period = new DutyPeriod(input.RequestId, input.Company, input.Purpose, input.Days, input.Previous + 1, now);
        var inserted = await EquipmentRows("""
            INSERT INTO secpal.duty_period(tenant_id,site_id,purpose,ordinal,days,membership_id,request_id,effective)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING ordinal
            """, r => r.GetInt32(0), tenant, PersonnelInput.Db(location), input.Purpose, period.Ordinal,
            (object?)input.Days ?? DBNull.Value, membershipId, input.RequestId, now);
        return inserted.Length == 1 ? Results.Ok(period) : Changed();
    }

    private static DutyDeadline Deadline(DutyPeriod[] periods, string purpose, DateTime? latest)
    {
        var period = periods.Where(p => p.Days.HasValue && (p.Purpose == purpose || p.Purpose == "all"))
            .OrderBy(p => p.Company).ThenBy(p => p.Purpose == "all").FirstOrDefault();
        return new(purpose, period, period?.Days is int days ? latest?.AddDays(days) : null);
    }

    private async Task<HashSet<Guid>> PendingDutyStock(Guid site, Guid? book, IDataProtectionProvider keys)
    {
        var documents = await EquipmentRows("""
            SELECT id,document FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2
                AND book_id IS NOT DISTINCT FROM $3::uuid AND target IS NULL
                AND (document::jsonb @? '$.brief.stock.units[*] ? (@.pending == true)'
                    OR document::jsonb @? '$.brief.stock.movements[*]')
            """, r => (Id: r.GetGuid(0), Body: r.GetString(1)), tenant, site, PersonnelInput.Db(book));
        var pending = documents.Select(d => d.Id).ToHashSet();
        if (pending.Count != 0 && await DutyStockAccess(site))
        {
            await EquipmentSql("""
                SELECT set_config('secpal.equipment_tenant',$1,true),set_config('secpal.equipment_site',$2,true)
                """, tenant.ToString(), site.ToString());
            pending.ExceptWith(await LinkedDutyStock(site, keys, documents.Select(d => Decode<DutyDocument>(d.Body))));
        }
        return pending;
    }

    internal async Task<IResult> DutyScheduleAsync(Guid site, Guid? book, IDataProtectionProvider keys)
    {
        if (await RetentionAccess(site) is { } problem) return problem;
        if (await SiteAuthorityAsync(site) is not { Active: true } access) return GuardUnavailable();
        var evidence = (access.Permissions & (long)DutyEvidence) != 0;
        var hold = evidence && access.Actions.HasFlag(DutyAction.Hold);
        var cases = hold || evidence && access.Actions.HasFlag(DutyAction.Delete);
        if (!cases && (access.Permissions & (long)DutyRetention) == 0) return GuardUnavailable();
        var periods = await Periods(site);
        if (!cases) return Results.Ok(new DutySchedule(Has(DutyRetention), periods, []));
        var holds = await EquipmentRows("""
            SELECT h.declaration,h.membership_id,h.request_id,h.ordinal,h.recorded,h.review_at,h.proof
            FROM secpal.duty_hold h JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(h.tenant_id,h.site_id,h.declaration)
            WHERE h.tenant_id=$1 AND h.site_id=$2 AND d.book_id IS NOT DISTINCT FROM $3::uuid ORDER BY h.ordinal
            """, r =>
        {
            var held = VerifyHold(keys, tenant, site, r.GetGuid(1), r.GetGuid(2), r.GetGuid(0), book,
                r.GetInt32(3), r.GetDateTime(4), r.IsDBNull(5) ? null : r.GetDateTime(5), r.GetString(6));
            return (Id: r.GetGuid(0), Value: new DutyHold(r.GetInt32(3), held.Recorded, held.ReviewAt, hold ? held.Input.Reason : null));
        }, tenant, site, PersonnelInput.Db(book));
        var byId = holds.ToLookup(h => h.Id, h => h.Value);
        var pendingStock = await PendingDutyStock(site, book, keys);
        var disposal = new Dictionary<Guid, DutyDisposal>();
        if (access.Actions.HasFlag(DutyAction.Delete))
        {
            var decisions = await EquipmentRows("""
                SELECT original,encode(revision,'hex'),pending,ordered,authority_pending,
                    original IN (SELECT * FROM secpal.duty_photo_orders()) FROM secpal.duty_disposal()
                """, r => (Id: r.GetGuid(0), Value: new DutyDisposal(Text(r, 1), r.GetBoolean(2), r.GetBoolean(3), r.GetBoolean(4), r.GetBoolean(5))));
            disposal = decisions.ToDictionary(d => d.Id, d => d.Value);
        }
        var groups = await EquipmentRows("""
            SELECT original,started,latest,category,photos,reports,movements,notice_state,notice_end,
                last_version,cardinality(members),awaiting,stock_pending,
                (SELECT max(c.erased) FROM secpal.duty_photo_closure c
                    WHERE c.tenant_id=$1 AND c.site_id=$2 AND c.declaration=ANY(g.members))
            FROM secpal.duty_lifecycle($1) g
            WHERE location=$2 AND area IS NOT DISTINCT FROM $3::uuid ORDER BY started DESC,original
            """, r =>
        {
            var stock = pendingStock.Contains(r.GetGuid(0)) || r.GetBoolean(12);
            var latest = r.IsDBNull(2) || stock ? (DateTime?)null : r.GetDateTime(2);
            var decision = disposal.GetValueOrDefault(r.GetGuid(0));
            if (stock && decision != null) decision = decision with { Pending = true, Revision = null, Ordered = false, AuthorityPending = false };
            var purposes = new List<string> { r.GetString(3), "proof" };
            if (r.GetBoolean(4)) purposes.Add("photo");
            if (r.GetBoolean(5)) purposes.Add("report");
            if (r.GetBoolean(6)) purposes.Add("movement");
            return new DutyGroup(r.GetGuid(0), r.GetDateTime(1), latest,
                purposes.Select(p => Deadline(periods, p, latest)).ToArray(), byId[r.GetGuid(0)].ToArray(), decision,
                r.IsDBNull(7) ? null : new DutyNoticeLife(r.GetString(7), r.IsDBNull(8) ? null : r.GetDateTime(8),
                    r.GetDateTime(9), r.GetInt32(10)), r.GetBoolean(11), stock, r.IsDBNull(13) ? null : r.GetDateTime(13));
        }, tenant, site, PersonnelInput.Db(book));
        var preserved = await CustodyGroups(site, book, keys, periods, hold, access.Actions.HasFlag(DutyAction.Delete));
        return Results.Ok(new DutySchedule(Has(DutyRetention), periods, [.. groups, .. preserved]));
    }

    internal async Task<IResult> EraseDutyAsync(Guid site, DutyErasureInput input, IDataProtectionProvider keys)
    {
        if (await RetentionAccess(site, DutyAction.Delete) is { } problem) return problem;
        if (!input.Confirmed || input.Revision is not { Length: 64 }) return Results.BadRequest();
        if (input.Withheld) return await OrderCustodyErasure(site, input, keys);
        var replay = (await EquipmentRows("""
            SELECT e.declaration,d.book_id,encode(e.revision,'hex') FROM secpal.duty_erasure e
            JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(e.tenant_id,e.site_id,e.declaration)
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.membership_id=$3 AND e.request_id=$4
            """, r => (Id: r.GetGuid(0), Book: r.IsDBNull(1) ? (Guid?)null : r.GetGuid(1), Revision: r.GetString(2)),
            tenant, site, membershipId, input.RequestId)).SingleOrDefault();
        if (replay.Id != Guid.Empty)
            return replay == (input.Original, input.Book, input.Revision) ? Results.Ok(new TenantReference(input.RequestId)) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now)) return Results.BadRequest();
        if ((await PendingDutyStock(site, input.Book, keys)).Contains(input.Original)) return Changed();
        var recorded = await EquipmentSql("""
            INSERT INTO secpal.duty_erasure(tenant_id,site_id,declaration,membership_id,request_id,revision,mandate,recorded)
            SELECT d.tenant_id,d.site_id,d.id,$3,$4,e.revision,e.mandate,$5 FROM secpal.duty_event d
            JOIN secpal.duty_disposal() e ON e.original=d.id
            WHERE (d.tenant_id,d.site_id,d.id)=($1,$2,$6) AND d.book_id IS NOT DISTINCT FROM $7::uuid
                AND NOT e.ordered AND encode(e.revision,'hex')=$8 ON CONFLICT DO NOTHING
            """, tenant, site, membershipId, input.RequestId, now, input.Original, PersonnelInput.Db(input.Book), input.Revision);
        return recorded == 1 ? Results.Ok(new TenantReference(input.RequestId)) : Changed();
    }

    internal async Task<IResult> HoldDutyAsync(Guid site, DutyHoldInput input, IDataProtectionProvider keys)
    {
        if (await RetentionAccess(site, DutyAction.Hold) is { } problem) return problem;
        if (input.Withheld) return await HoldCustody(site, input, keys);
        var replay = (await EquipmentRows("""
            SELECT h.declaration,d.book_id,h.ordinal,h.recorded,h.review_at,h.proof
            FROM secpal.duty_hold h JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(h.tenant_id,h.site_id,h.declaration)
            WHERE h.tenant_id=$1 AND h.site_id=$2 AND h.membership_id=$3 AND h.request_id=$4
            """, r => VerifyHold(keys, tenant, site, membershipId, input.RequestId, r.GetGuid(0), r.IsDBNull(1) ? null : r.GetGuid(1),
            r.GetInt32(2), r.GetDateTime(3), r.IsDBNull(4) ? null : r.GetDateTime(4), r.GetString(5)),
            tenant, site, membershipId, input.RequestId)).SingleOrDefault();
        if (replay != null) return input == replay.Input
            ? Results.Ok(new DutyHold(input.Previous + 1, replay.Recorded, replay.ReviewAt, input.Reason)) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now) || !GuardInput.Text(input.Reason, 500, true)
            || input.ReviewDays is < 1 or > 36500) return Results.BadRequest();
        var roots = await EquipmentRows("""
            SELECT coalesce(h.ordinal,0),h.review_at IS NOT NULL FROM secpal.duty_event d
            LEFT JOIN LATERAL (SELECT ordinal,review_at FROM secpal.duty_hold
                WHERE (tenant_id,site_id,declaration)=(d.tenant_id,d.site_id,d.id) ORDER BY ordinal DESC LIMIT 1) h ON true
            WHERE d.tenant_id=$1 AND d.site_id=$2 AND d.id=$3 AND d.target IS NULL AND d.book_id IS NOT DISTINCT FROM $4::uuid
            """, r => (Ordinal: r.GetInt32(0), Active: r.GetBoolean(1)), tenant, site, input.Original, PersonnelInput.Db(input.Book));
        if (roots is not [var root]) return GuardUnavailable();
        if (root.Ordinal != input.Previous || root.Active == input.ReviewDays.HasValue) return Changed();
        var review = input.ReviewDays.HasValue ? now.AddDays(input.ReviewDays.Value) : (DateTime?)null;
        var proof = new HoldProof(input, GuardInput.Instant(now), review.HasValue ? GuardInput.Instant(review.Value) : null);
        await EquipmentSql("""
            INSERT INTO secpal.duty_hold(tenant_id,site_id,declaration,ordinal,membership_id,request_id,recorded,review_at,proof)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            """, tenant, site, input.Original, input.Previous + 1, membershipId, input.RequestId, now,
            (object?)review ?? DBNull.Value, HoldKey(keys, tenant, site, membershipId, input.RequestId).Protect(Encode(proof)));
        return Results.Ok(new DutyHold(input.Previous + 1, proof.Recorded, proof.ReviewAt, input.Reason));
    }
}
