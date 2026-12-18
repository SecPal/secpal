// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyReviewInput(Guid RequestId, Guid? Book, string Digest, string Outcome, string Reason);
internal sealed record DutyResolution(string Outcome, string Reason, string Recorded);
internal sealed record DutyHeld(string Digest, Guid? Book, string Zone, string Decision, string Cause, string Earliest,
    string Latest, string Expires, string Received, DutyResolution? Resolution);

internal sealed partial class TenantWork
{
    private sealed record ReviewProof(Guid Author, Guid Original, string Commitment, DutyReviewInput Input, string Recorded);

    private static IDataProtector ReviewKey(IDataProtectionProvider keys, Guid org, Guid site, Guid handler, Guid request) =>
        keys.CreateProtector("SecPal.Duty.Review.v1", org.ToString(), site.ToString(), handler.ToString(), request.ToString());

    private static ReviewProof VerifiedReview(IDataProtectionProvider keys, Guid org, Guid site, Guid handler,
        Guid request, Guid author, Guid original, DateTime recorded, string proof)
    {
        var review = Decode<ReviewProof>(ReviewKey(keys, org, site, handler, request).Unprotect(proof));
        RequireDuty(author != handler && (review.Author, review.Original, review.Input.RequestId, review.Recorded)
            == (author, original, request, GuardInput.Instant(recorded)));
        return review;
    }

    private static DutyResolution Resolution(ReviewProof review) =>
        new(review.Input.Outcome, review.Input.Reason, review.Recorded);

    internal async Task<IResult> DutyReviewAsync(Guid site, Guid? book, IDataProtectionProvider keys, DutyReviewInput? input)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | DutyEvidence)
            || await SiteAuthorityAsync(site) is not { Active: true } access || !access.Actions.HasFlag(DutyAction.Clarify))
            return GuardUnavailable();
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        if (book.HasValue && (await EquipmentRows("""
            SELECT id FROM secpal.guard_book WHERE tenant_id=$1 AND site_id=$2 AND id=$3
            """, r => r.GetGuid(0), tenant, site, book.Value)).Length != 1) return GuardUnavailable();
        await EquipmentSql("SELECT set_config('secpal.duty_review',$1,true)", site.ToString());
        if (input != null)
        {
            var replay = (await EquipmentRows("""
                SELECT author,original,recorded,proof FROM secpal.duty_review
                WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND request_id=$4
                """, r => VerifiedReview(keys, tenant, site, membershipId, input.RequestId, r.GetGuid(0), r.GetGuid(1),
                r.GetDateTime(2), r.GetString(3)), tenant, site, membershipId, input.RequestId)).SingleOrDefault();
            if (replay != null) return replay.Input == input ? Results.Ok(Resolution(replay)) : Changed();
            if (!GuardInput.FreshRequest(input.RequestId, now) || input.Outcome is not ("excluded" or "recheck")
                || input.Digest is not { Length: 64 } || !GuardInput.Text(input.Reason, 500, true)) return Results.BadRequest();
        }
        var cases = await CustodyCases(site, keys, input?.Digest, false);
        if (input == null) return Results.Ok(cases.Where(c => c.Item.Book == book).Select(c => c.Item).ToArray());
        if (cases is not [var held] || held.Item.Book != book) return GuardUnavailable();
        if (held.Item.Resolution != null) return Changed();
        var decision = new ReviewProof(held.Author, held.Original, held.Commitment, input, GuardInput.Instant(now));
        await EquipmentSql("""
            INSERT INTO secpal.duty_review(tenant_id,site_id,membership_id,request_id,author,original,recorded,proof)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
            """, tenant, site, membershipId, input.RequestId, held.Author, held.Original, now,
            ReviewKey(keys, tenant, site, membershipId, input.RequestId).Protect(Encode(decision)));
        return Results.Ok(Resolution(decision));
    }

    private sealed record CustodyCase(DutyHeld Item, Guid Author, Guid Original, string Commitment,
        DateTime Received, DateTime? Reviewed, int Photos)
    {
        internal Guid Handle => CustodyHandle(Item.Digest);
        internal string Category => Item.Decision is "notice" or "withdrawn" ? "notice" : "declaration";
    }

    private static Guid CustodyHandle(string digest) => new(Convert.FromHexString(digest[..32]), bigEndian: true);

    private Task<CustodyCase[]> CustodyCases(Guid site, IDataProtectionProvider keys, string? digest, bool retention)
    {
        // Scope is checked against the signed statement, including archives
        // created before the first book. Never return the raw archive or note.
        return EquipmentRows("""
            SELECT c.membership_id,c.request_id,c.endpoint_id,c.payload_digest,c.received,c.evidence,
                r.membership_id,r.request_id,r.recorded,r.proof
            FROM secpal.duty_capture c LEFT JOIN secpal.duty_review r ON
                (r.tenant_id,r.site_id,r.author,r.original)=(c.tenant_id,c.site_id,c.membership_id,c.request_id)
            WHERE c.tenant_id=$1 AND c.site_id=$2 AND c.declaration IS NULL AND ($5 OR c.membership_id<>$3)
                AND ($4::text IS NULL OR encode(c.payload_digest,'hex')=$4)
            ORDER BY r.recorded NULLS FIRST,c.received,c.payload_digest
            """, r =>
        {
            var author = r.GetGuid(0);
            var original = r.GetGuid(1);
            var verified = VerifyDutyOriginal(keys, tenant, site, author, original, r.GetGuid(2), r.GetString(5),
                r.GetFieldValue<byte[]>(3), null, r.GetDateTime(4));
            var item = verified.Held!;
            if (!r.IsDBNull(6))
            {
                var review = VerifiedReview(keys, tenant, site, r.GetGuid(6), r.GetGuid(7), author, original,
                    r.GetDateTime(8), r.GetString(9));
                RequireDuty((review.Input.Book, review.Input.Digest, review.Commitment) == (item.Book, item.Digest, verified.Commitment));
                item = item with { Resolution = Resolution(review) };
            }
            return new CustodyCase(item, author, original, verified.Commitment, r.GetDateTime(4),
                r.IsDBNull(8) ? null : r.GetDateTime(8), verified.Originals.Length);
        }, tenant, site, membershipId, (object?)digest ?? DBNull.Value, retention);
    }
}
