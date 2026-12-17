// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    // Retention and review have separate hardware-protected authorities.
    // Determine scope from the verified original, never from a browser label.
    private async Task<CustodyCase[]> RetainedCases(Guid site, Guid? book, IDataProtectionProvider keys)
    {
        await EquipmentSql("SELECT set_config('secpal.duty_custody_retention',$1,true)", site.ToString());
        var cases = await CustodyCases(site, keys, null, true);
        return cases.Where(c => c.Item.Book == book).ToArray();
    }

    private async Task<DutyGroup[]> CustodyGroups(Guid site, Guid? book, IDataProtectionProvider keys,
        DutyPeriod[] periods, bool hold, bool delete)
    {
        var cases = await RetainedCases(site, book, keys);
        if (cases.Length == 0) return [];
        var closures = (await EquipmentRows("""
            SELECT author,original,erased FROM secpal.duty_custody_closure WHERE tenant_id=$1 AND site_id=$2
            """, r => (Key: (r.GetGuid(0), r.GetGuid(1)), Date: r.GetDateTime(2)), tenant, site))
            .ToDictionary(c => c.Key, c => c.Date);
        var holds = (await EquipmentRows("""
            SELECT author,original,membership_id,request_id,ordinal,recorded,review_at,proof
            FROM secpal.duty_custody_control WHERE tenant_id=$1 AND site_id=$2 AND ordinal IS NOT NULL ORDER BY ordinal
            """, r => (Key: (r.GetGuid(0), r.GetGuid(1)), Actor: r.GetGuid(2), Request: r.GetGuid(3),
            Ordinal: r.GetInt32(4), At: r.GetDateTime(5), Review: r.IsDBNull(6) ? (DateTime?)null : r.GetDateTime(6),
            Proof: r.GetString(7)), tenant, site)).ToLookup(v => v.Key);
        var groups = new List<DutyGroup>();
        foreach (var item in cases)
        {
            var id = (item.Author, item.Original);
            var history = holds[id].Select(h =>
            {
                var proof = VerifyHold(keys, tenant, site, h.Actor, h.Request, item.Handle, book, h.Ordinal, h.At, h.Review, h.Proof);
                RequireDuty(proof.Input.Withheld);
                return new DutyHold(h.Ordinal, proof.Recorded, proof.ReviewAt, hold ? proof.Input.Reason : null);
            }).ToArray();
            DutyDisposal? decision = null;
            if (delete && item.Reviewed.HasValue)
                decision = (await EquipmentRows("""
                    SELECT encode(revision,'hex'),ordered,authority_pending,photos_only
                    FROM secpal.duty_custody_disposal($1,$2,$3)
                    """, r => new DutyDisposal(Text(r, 0), false, r.GetBoolean(1), r.GetBoolean(2), r.GetBoolean(3)),
                    item.Author, item.Original, item.Category)).SingleOrDefault();
            var deadlines = new List<DutyDeadline> { Deadline(periods, item.Category, item.Reviewed), Deadline(periods, "proof", item.Reviewed) };
            if (item.Photos > 0) deadlines.Add(Deadline(periods, "photo", item.Reviewed));
            groups.Add(new DutyGroup(item.Handle, item.Received, item.Reviewed, deadlines.ToArray(), history, decision,
                null, false, false, closures.TryGetValue(id, out var erased) ? erased : null, true));
        }
        return groups.ToArray();
    }

    private async Task<IResult> HoldCustody(Guid site, DutyHoldInput input, IDataProtectionProvider keys)
    {
        var item = (await RetainedCases(site, input.Book, keys)).SingleOrDefault(c => c.Handle == input.Original);
        if (item == null) return GuardUnavailable();
        var history = await EquipmentRows("""
            SELECT membership_id,request_id,ordinal,recorded,review_at,proof FROM secpal.duty_custody_control
            WHERE (tenant_id,site_id,author,original)=($1,$2,$3,$4) AND ordinal IS NOT NULL ORDER BY ordinal
            """, r => VerifyHold(keys, tenant, site, r.GetGuid(0), r.GetGuid(1), item.Handle, input.Book,
            r.GetInt32(2), r.GetDateTime(3), r.IsDBNull(4) ? null : r.GetDateTime(4), r.GetString(5)),
            tenant, site, item.Author, item.Original);
        if (history.SingleOrDefault(h => h.Input.RequestId == input.RequestId) is { } replay)
            return input == replay.Input ? Results.Ok(new DutyHold(input.Previous + 1, replay.Recorded, replay.ReviewAt, input.Reason)) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now) || !GuardInput.Text(input.Reason, 500, true)
            || input.ReviewDays is < 1 or > 36500) return Results.BadRequest();
        if (history.Length != input.Previous || (history.LastOrDefault()?.ReviewAt != null) == input.ReviewDays.HasValue)
            return Changed();
        var review = input.ReviewDays.HasValue ? now.AddDays(input.ReviewDays.Value) : (DateTime?)null;
        var proof = new HoldProof(input, GuardInput.Instant(now), review.HasValue ? GuardInput.Instant(review.Value) : null);
        var added = await EquipmentSql("""
            INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,
                category,ordinal,review_at,proof) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING
            """, tenant, site, item.Author, item.Original, membershipId, input.RequestId, now, item.Category, input.Previous + 1,
            (object?)review ?? DBNull.Value, HoldKey(keys, tenant, site, membershipId, input.RequestId).Protect(Encode(proof)));
        return added == 1 ? Results.Ok(new DutyHold(input.Previous + 1, proof.Recorded, proof.ReviewAt, input.Reason)) : Changed();
    }

    private async Task<IResult> OrderCustodyErasure(Guid site, DutyErasureInput input, IDataProtectionProvider keys)
    {
        var item = (await RetainedCases(site, input.Book, keys)).SingleOrDefault(c => c.Handle == input.Original);
        if (item == null) return GuardUnavailable();
        if (!item.Reviewed.HasValue) return Changed();
        var replay = (await EquipmentRows("""
            SELECT author,original,encode(revision,'hex') FROM secpal.duty_custody_control
            WHERE (tenant_id,site_id,membership_id,request_id)=($1,$2,$3,$4)
            """, r => (r.GetGuid(0), r.GetGuid(1), Text(r, 2)), tenant, site, membershipId, input.RequestId)).SingleOrDefault();
        if (replay.Item1 != Guid.Empty)
            return replay == (item.Author, item.Original, input.Revision) ? Results.Ok(new TenantReference(input.RequestId)) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now)) return Results.BadRequest();
        var added = await EquipmentSql("""
            INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,
                category,revision,mandate)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,d.revision,d.mandate FROM secpal.duty_custody_disposal($3,$4,$8) d
            WHERE NOT d.ordered AND encode(d.revision,'hex')=$9 ON CONFLICT DO NOTHING
            """, tenant, site, item.Author, item.Original, membershipId, input.RequestId, now, item.Category, input.Revision);
        return added == 1 ? Results.Ok(new TenantReference(input.RequestId)) : Changed();
    }
}
