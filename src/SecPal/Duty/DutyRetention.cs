// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyPeriodInput(Guid RequestId, bool Company, string Purpose, int? Days, int Previous);
internal sealed record DutyPeriod(Guid Version, bool Company, string Purpose, int? Days, int Ordinal, DateTime Effective);
internal sealed record DutyHoldInput(Guid RequestId, Guid? Book, Guid Original, int Previous, string Reason, int? ReviewDays);
internal sealed record DutyHold(int Ordinal, string Recorded, string? ReviewAt, string? Reason);
internal sealed record DutyDeadline(string Purpose, DutyPeriod? Period, DateTime? Until);
internal sealed record DutyGroup(Guid Original, DateTime Started, DateTime Latest, DutyDeadline[] Deadlines, DutyHold[] Holds);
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
        var period = new DutyPeriod(input.RequestId, input.Company, input.Purpose, input.Days, input.Previous + 1, now);
        var inserted = await EquipmentRows("""
            INSERT INTO secpal.duty_period(tenant_id,site_id,purpose,ordinal,days,membership_id,request_id,effective)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING ordinal
            """, r => r.GetInt32(0), tenant, PersonnelInput.Db(location), input.Purpose, period.Ordinal,
            (object?)input.Days ?? DBNull.Value, membershipId, input.RequestId, now);
        return inserted.Length == 1 ? Results.Ok(period) : Changed();
    }

    private static DutyDeadline Deadline(DutyPeriod[] periods, string purpose, DateTime latest)
    {
        var period = periods.Where(p => p.Days.HasValue && (p.Purpose == purpose || p.Purpose == "all"))
            .OrderBy(p => p.Company).ThenBy(p => p.Purpose == "all").FirstOrDefault();
        return new(purpose, period, period?.Days is int days ? latest.AddDays(days) : null);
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
        var groups = await EquipmentRows("""
            SELECT original,started,latest,category,photos,reports,movements FROM secpal.duty_groups($1)
            WHERE location=$2 AND area IS NOT DISTINCT FROM $3::uuid ORDER BY started DESC,original
            """, r =>
        {
            var latest = r.GetDateTime(2);
            var purposes = new List<string> { r.GetString(3), "proof" };
            if (r.GetBoolean(4)) purposes.Add("photo");
            if (r.GetBoolean(5)) purposes.Add("report");
            if (r.GetBoolean(6)) purposes.Add("movement");
            return new DutyGroup(r.GetGuid(0), r.GetDateTime(1), latest,
                purposes.Select(p => Deadline(periods, p, latest)).ToArray(), byId[r.GetGuid(0)].ToArray());
        }, tenant, site, PersonnelInput.Db(book));
        return Results.Ok(new DutySchedule(Has(DutyRetention), periods, groups));
    }

    internal async Task<IResult> HoldDutyAsync(Guid site, DutyHoldInput input, IDataProtectionProvider keys)
    {
        if (await RetentionAccess(site, DutyAction.Hold) is { } problem) return problem;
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
