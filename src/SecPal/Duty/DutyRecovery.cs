// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Data;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Work;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    // Project the fields needed for reconciliation. The original signed bytes,
    // including the personal assertion, never enter a personal evidence export.
    private sealed record DutyArchive(string Commitment, string Archive);
    private sealed record DutyRecordId(Guid RequestId);
    private sealed record DutyEnvelope(Guid Grant, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy,
        Guid Membership, string CredentialFingerprint, long ProofEarliest, long ProofLatest, long CaptureEarliest,
        long CaptureLatest, OfflineTiming Timing, DutyRecordId Record, OfflineDutyInput Duty, OfflineGuardOriginal[]? Originals);

    private static string Disclosure(OfflineGuardProvenance evidence) => Encode(new
    {
        evidence.EndpointPayloadDigest,
        evidence.EndpointPublicKey,
        evidence.EndpointSignature,
        evidence.PersonalProofAt,
        evidence.Authority!.ExpiresAt,
        evidence.Authority.Revision,
    });

    private static string DutyHash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal static DutyCapture CaptureReceipt(OfflineGuardProvenance provenance, string commitment, OfflineDutyInput declaration) =>
        new(provenance.CaptureEarliest, provenance.CaptureLatest, provenance.Authority!.IssuedAt, commitment,
            declaration.Shared, declaration.Provisional, DutyHash(Disclosure(provenance)), declaration.OutdatedNotices, declaration.Change);

    private static void RequireDuty(bool valid)
    {
        if (!valid) throw new CryptographicException("Inconsistent duty evidence");
    }

    private static long DutyEpoch(string instant) => GuardInput.Timestamp(instant, out var time)
        ? time.ToUnixTimeMilliseconds() : throw new CryptographicException("Invalid duty instant");

    private static (string Disclosure, OfflineGuardOriginal[] Originals, DutyHeld? Held, string Commitment) VerifyDutyOriginal(
        IDataProtectionProvider keys, Guid org, Guid site, Guid member, Guid id, Guid endpoint,
        string protectedRecord, byte[] digest, DutyDocument? document, DateTime? received = null)
    {
        var stored = Decode<DutyArchive>(protectedRecord);
        var evidence = keys.CreateProtector("SecPal.Duty.Offline.v1", org.ToString(), site.ToString(), id.ToString())
            .Unprotect(stored.Archive);
        RequireDuty(stored.Commitment == DutyHash(evidence));
        var origin = Decode<OfflineGuardProvenance>(evidence);
        var authority = origin.Authority ?? throw new CryptographicException("Missing duty authority");
        var payload = Convert.FromBase64String(origin.EndpointPayload);
        DutyEnvelope signed;
        try
        {
            RequireDuty(SHA256.HashData(payload).AsSpan().SequenceEqual(digest)
                && Convert.ToHexStringLower(digest) == origin.EndpointPayloadDigest);
            using var signer = ECDsa.Create();
            var publicKey = Convert.FromBase64String(origin.EndpointPublicKey);
            signer.ImportSubjectPublicKeyInfo(publicKey, out var length);
            RequireDuty(length == publicKey.Length && signer.VerifyHash(digest, Convert.FromBase64String(origin.EndpointSignature),
                DSASignatureFormat.Rfc3279DerSequence));
            signed = Decode<DutyEnvelope>(Encoding.UTF8.GetString(payload));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
        var input = signed.Duty;
        RequireDuty((signed.Tenant, signed.Site, signed.Membership, signed.Endpoint, signed.Record.RequestId)
            == (org, site, member, endpoint, id) && input.Statement.RequestId == id
            && (signed.Installation, signed.Grant, signed.Policy, signed.CredentialFingerprint)
            == (origin.Installation, origin.Grant, origin.Policy, origin.CredentialFingerprint)
            && signed.CaptureEarliest == DutyEpoch(origin.CaptureEarliest) && signed.CaptureLatest == DutyEpoch(origin.CaptureLatest)
            && signed.ProofLatest == DutyEpoch(origin.PersonalProofAt)
            && signed.Timing.Matches(DutyEpoch(authority.IssuedAt), DutyEpoch(authority.ExpiresAt),
                signed.ProofEarliest, signed.ProofLatest, signed.CaptureEarliest, signed.CaptureLatest)
            && input.ValidObservations(id, signed.CaptureLatest)
            && (!input.IsNotice || input.ValidNotice() && signed.Originals == null)
            && (input.Change != null ? input.ValidChange() && signed.Originals == null
                : input.Statement.Revision == OfflineDutyArea.Digest(input.Statement.Book, input.Brief))
            && (input.Stock == null ? input.Changes == null && input.Movements == null : input.Stock.Accepts(input.Changes, input.Movements))
            && input.Active.SequenceEqual(input.Brief.Notices!.Where(n => n.Until == null ||
                new DateTimeOffset(n.Until.Value).ToUnixTimeMilliseconds() > signed.CaptureLatest).Select(n => n.Id)));
        var originals = signed.Originals ?? [];
        if (document == null)
        {
            RequireDuty(received.HasValue && origin.WithholdingReason != null && origin.AcceptedAt == null
                && (origin.WithheldAt == null || origin.WithheldAt == GuardInput.Instant(received.Value)));
        }
        else
        {
            var capture = CaptureReceipt(origin, stored.Commitment, input);
            // Older confirmations contain the archive commitment alone.
            if (document.Capture?.Attestation == null) capture = capture with { Attestation = null };
            var brief = input.EffectiveBrief();
            var photos = document.Photos ?? [];
            RequireDuty((document.Tenant, document.Site, document.Membership, document.Id, document.Endpoint)
                == (org, site, member, id, endpoint) && origin.WithholdingReason == null && origin.WithheldAt == null && origin.AcceptedAt == document.Received
                && (!received.HasValue || origin.AcceptedAt == GuardInput.Instant(received.Value))
                && Encode(capture) == Encode(document.Capture) && input.Change?.Origin == document.Origin
                && Encode(brief) == Encode(input.Change == null ? document.Brief : DutyChange.Context(document.Brief))
                && Encode(input.Statement) == Encode(document.Statement) && photos.Length == originals.Length
                && photos.Select((photo, i) => originals[i].Matches(photo)).All(ok => ok));
        }
        return (Disclosure(origin), originals, document != null ? null :
            new DutyHeld(origin.EndpointPayloadDigest, input.Statement.Book, input.Brief.Zone, input.Statement.Decision,
                origin.WithholdingReason!, origin.CaptureEarliest, origin.CaptureLatest, authority.ExpiresAt,
                GuardInput.Instant(received!.Value), null), stored.Commitment);
    }

    internal static async Task<string> VerifyDutyAsync(NpgsqlDataSource database, IDataProtectionProvider keys, Guid org)
    {
        await using var db = await database.OpenConnectionAsync();
        await using var transaction = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead);
        await using (var readOnly = db.Command("SET TRANSACTION READ ONLY"))
            await readOnly.ExecuteNonQueryAsync();
        using var fingerprint = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        fingerprint.AppendData(org.ToByteArray(bigEndian: true));
        var expected = new Dictionary<(Guid Site, Guid Member, Guid Declaration, Guid Photo), GuardAttachmentOriginal>();
        var held = new Dictionary<(Guid Site, Guid Member, Guid Request), List<OfflineGuardOriginal>>();
        var custody = new Dictionary<(Guid Site, Guid Member, Guid Request), (DutyHeld Item, DateTime Received)>();
        var decisions = new Dictionary<(Guid Site, Guid Member, Guid Request), DateTime>();
        var heldBindings = new Dictionary<(Guid Site, Guid Member, Guid Request), (Guid? Book, string Digest, string Commitment)>();
        var reports = new HashSet<(Guid Site, Guid Declaration, Guid Point)>();
        var movementLinks = new Dictionary<(Guid Site, Guid Declaration, Guid Point), Guid>();
        var postings = new Dictionary<(Guid Site, Guid Declaration, Guid Point), DutyPosting?>();
        var captures = new HashSet<(Guid Site, Guid Member, Guid Request)>();
        long count = 0, originals = 0, photos = 0;
        await using (var events = db.Command("""
            SELECT site_id,membership_id,id,request_id,kind,book_id,target,received,position,nonce,predecessor,checkpoint,document,NULL,NULL
            FROM secpal.duty_event WHERE tenant_id=$1
            UNION ALL SELECT site_id,NULL,NULL,NULL,NULL,NULL,NULL,NULL,position,leaf,predecessor,checkpoint,NULL,retry,digest
            FROM secpal.duty_gap WHERE tenant_id=$1 ORDER BY site_id,position
            """, org))
        await using (var rows = await events.ExecuteReaderAsync())
        {
            Guid? current = null;
            var originalsById = new Dictionary<Guid, (string Digest, Guid Head, string Brief, Guid Author, Guid? Book, string Revision, DutyOrigin Origin)>();
            long ordinal = 0;
            var prior = GuardIntegrity.Genesis;
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                if (current != site)
                {
                    current = site;
                    originalsById.Clear();
                    ordinal = 0;
                    prior = GuardIntegrity.Genesis;
                }
                if (rows.IsDBNull(12))
                {
                    var gap = GuardIntegrity.Checkpoint(site, ++ordinal, rows.GetFieldValue<byte[]>(9), prior);
                    RequireDuty(ordinal == rows.GetInt64(8) && prior.AsSpan().SequenceEqual(rows.GetFieldValue<byte[]>(10))
                        && gap.AsSpan().SequenceEqual(rows.GetFieldValue<byte[]>(11)));
                    fingerprint.AppendData(gap);
                    if (!rows.IsDBNull(13))
                    {
                        fingerprint.AppendData(rows.GetFieldValue<byte[]>(13));
                        fingerprint.AppendData(rows.GetFieldValue<byte[]>(14));
                    }
                    prior = gap;
                    continue;
                }
                var raw = rows.GetString(12);
                var document = Decode<DutyDocument>(raw);
                var statement = document.Statement;
                var hash = GuardIntegrity.Checkpoint(site, ++ordinal, EquipmentDigest(rows.GetFieldValue<byte[]>(9), raw), prior);
                RequireDuty(document.Format == "secpal-duty-v1" && statement.Confirmed
                    && (document.Tenant, document.Site, document.Membership, document.Id, statement.RequestId, statement.Decision)
                    == (org, site, rows.GetGuid(1), rows.GetGuid(2), rows.GetGuid(3), rows.GetString(4))
                    && statement.Book == (rows.IsDBNull(5) ? (Guid?)null : rows.GetGuid(5))
                    && statement.Target == (rows.IsDBNull(6) ? (Guid?)null : rows.GetGuid(6))
                    && document.Received == GuardInput.Instant(rows.GetDateTime(7)) && rows.GetInt64(8) == ordinal
                    && prior.AsSpan().SequenceEqual(rows.GetFieldValue<byte[]>(10)) && hash.AsSpan().SequenceEqual(rows.GetFieldValue<byte[]>(11)));
                if (statement.Decision is "accepted" or "refused")
                    RequireDuty(DutyCheck.Valid(document.Brief, statement.Checks, document.Photos?.Length ?? 0)
                        && DutyReading.Valid(document.Brief.Stock, statement.Readings));
                if (statement.Decision is "accepted" or "refused")
                    originalsById.Add(document.Id, (DutyHash(raw), document.Id, DutyHash(Encode(document.Brief)),
                        document.Membership, statement.Book, statement.Revision, new(statement.Decision, document.LocalTime)));
                if (statement.Decision is "corrected" or "supplemented" or "cancelled")
                {
                    if (statement.Target is not Guid target || !originalsById.TryGetValue(target, out var source))
                        throw new CryptographicException("Missing original declaration");
                    if (document.Capture != null)
                        RequireDuty(document.Capture.Change == new DutyChange(target, source.Head, source.Digest, source.Book,
                            source.Revision, document.Brief.Stock != null, source.Origin) && source.Author == document.Membership
                            && source.Brief == DutyHash(Encode(document.Brief)) && source.Origin == document.Origin);
                    if (statement.Decision == "cancelled") originalsById.Remove(target);
                    else originalsById[target] = source with { Head = document.Id };
                }
                var automatic = 0;
                foreach (var check in statement.Checks ?? [])
                {
                    if (check.Report == true) RequireDuty(reports.Add((site, document.Id, check.Point)));
                    if (check.Journal == null) continue;
                    if (check.Movement is Guid movement)
                    {
                        RequireDuty(document.Capture != null && document.Brief.Stock?.JournalBook == statement.Book);
                        movementLinks.Add((site, document.Id, check.Point), movement);
                    }
                    var link = document.Journal?.SingleOrDefault(p => p.Point == check.Point);
                    var immediate = document.Capture == null && document.Brief.JournalReady?.Contains(check.Point) == true;
                    RequireDuty((link != null) == immediate && postings.TryAdd((site, document.Id, check.Point), link));
                    if (immediate) automatic++;
                }
                RequireDuty(automatic == (document.Journal?.Length ?? 0));
                if (document.Capture != null) RequireDuty(captures.Add((site, document.Membership, document.Id)));
                foreach (var original in document.Photos ?? [])
                    RequireDuty(expected.TryAdd((site, document.Membership, document.Id, original.Id), original));
                fingerprint.AppendData(hash);
                prior = hash;
                count++;
            }
        }
        await using (var orders = db.Command("""
            SELECT site_id,declaration,membership_id,request_id,revision,recorded,mandate
            FROM secpal.duty_erasure WHERE tenant_id=$1 ORDER BY site_id,declaration,membership_id,request_id
            """, org))
        await using (var rows = await orders.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                for (var index = 0; index < 4; index++)
                    fingerprint.AppendData(rows.GetGuid(index).ToByteArray(bigEndian: true));
                fingerprint.AppendData(rows.GetFieldValue<byte[]>(4));
                fingerprint.AppendData(rows.GetFieldValue<byte[]>(6));
                fingerprint.AppendData(Encoding.UTF8.GetBytes(GuardInput.Instant(rows.GetDateTime(5))));
            }
        }
        await using (var periods = db.Command("""
            SELECT site_id,purpose,ordinal,days,membership_id,request_id,effective
            FROM secpal.duty_period WHERE tenant_id=$1 ORDER BY site_id,purpose,ordinal
            """, org))
        await using (var rows = await periods.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var policy = new
                {
                    Site = rows.IsDBNull(0) ? (Guid?)null : rows.GetGuid(0),
                    Purpose = rows.GetString(1),
                    Ordinal = rows.GetInt32(2),
                    Days = rows.IsDBNull(3) ? (int?)null : rows.GetInt32(3),
                    Actor = rows.GetGuid(4),
                    Version = rows.GetGuid(5),
                    Effective = GuardInput.Instant(rows.GetDateTime(6))
                };
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(policy))));
            }
        }
        await using (var holds = db.Command("""
            SELECT h.site_id,h.membership_id,h.request_id,h.declaration,d.book_id,h.ordinal,h.recorded,h.review_at,h.proof
            FROM secpal.duty_hold h JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(h.tenant_id,h.site_id,h.declaration)
            WHERE h.tenant_id=$1 ORDER BY h.site_id,h.declaration,h.ordinal
            """, org))
        await using (var rows = await holds.ExecuteReaderAsync())
        {
            var versions = new Dictionary<(Guid, Guid), int>();
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var handler = rows.GetGuid(1);
                var key = (site, rows.GetGuid(3));
                var hold = VerifyHold(keys, org, site, handler, rows.GetGuid(2), key.Item2,
                    rows.IsDBNull(4) ? null : rows.GetGuid(4), rows.GetInt32(5), rows.GetDateTime(6),
                    rows.IsDBNull(7) ? null : rows.GetDateTime(7), rows.GetString(8));
                RequireDuty(hold.Input.Previous == versions.GetValueOrDefault(key)
                    && hold.Input.ReviewDays.HasValue == (hold.Input.Previous % 2 == 0));
                versions[key] = hold.Input.Previous + 1;
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(new { site, handler, hold }))));
            }
        }
        await using (var posted = db.Command("""
            SELECT site_id,membership_id,declaration,point,entry_id,version,posted,proof,linked_movement
            FROM secpal.duty_journal WHERE tenant_id=$1 ORDER BY site_id,declaration,point
            """, org))
        await using (var rows = await posted.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var handler = rows.GetGuid(1);
                var link = VerifyPosting(keys, org, site, handler,
                    new(rows.GetGuid(2), rows.GetGuid(3), rows.GetGuid(4), rows.GetGuid(5), GuardInput.Instant(rows.GetDateTime(6)),
                        rows.IsDBNull(8) ? null : rows.GetGuid(8)), rows.GetString(7));
                RequireDuty(movementLinks.TryGetValue((site, link.Declaration, link.Point), out var movement)
                    ? link.Movement == movement : link.Movement == null);
                RequireDuty(postings.Remove((site, link.Declaration, link.Point), out var expectedLink)
                    && (expectedLink == null || link == expectedLink));
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(new { site, handler, link }))));
            }
        }
        RequireDuty(postings.Values.All(p => p == null));
        await using (var issued = db.Command("""
            SELECT site_id,membership_id,declaration,point,request_id,state,recorded,proof
            FROM secpal.duty_report WHERE tenant_id=$1
            ORDER BY site_id,declaration,point,CASE state WHEN 'failed' THEN 0 WHEN 'delivered' THEN 1 ELSE 2 END,request_id
            """, org))
        await using (var rows = await issued.ExecuteReaderAsync())
        {
            var delivered = new HashSet<(Guid, Guid, Guid)>();
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var handler = rows.GetGuid(1);
                var request = rows.GetGuid(4);
                var status = VerifyReport(keys, org, site, handler, request,
                    new(rows.GetGuid(2), rows.GetGuid(3), rows.GetString(5), GuardInput.Instant(rows.GetDateTime(6))), rows.GetString(7));
                var target = (site, status.Declaration, status.Point);
                RequireDuty(reports.Contains(target) && status.State switch
                {
                    "failed" => true,
                    "delivered" => delivered.Add(target),
                    "acknowledged" => delivered.Remove(target),
                    _ => false
                });
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(new { site, handler, request, status }))));
            }
        }
        await using (var source = db.Command("""
            SELECT c.site_id,c.membership_id,c.request_id,c.endpoint_id,c.evidence,c.payload_digest,c.declaration,d.document,c.received
            FROM secpal.duty_capture c LEFT JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.membership_id,d.id)=
                (c.tenant_id,c.site_id,c.membership_id,c.declaration)
            WHERE c.tenant_id=$1 ORDER BY c.site_id,c.membership_id,c.request_id
            """, org))
        await using (var rows = await source.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var key = (rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2));
                var archive = rows.GetString(4);
                var verified = VerifyDutyOriginal(keys, org, key.Item1, key.Item2, key.Item3, rows.GetGuid(3),
                    archive, rows.GetFieldValue<byte[]>(5), rows.IsDBNull(7) ? null : Decode<DutyDocument>(rows.GetString(7)), rows.GetDateTime(8));
                if (rows.IsDBNull(6))
                {
                    fingerprint.AppendData(Encoding.UTF8.GetBytes(verified.Held!.Received));
                    held.Add(key, [.. verified.Originals]);
                    custody.Add(key, (verified.Held, rows.GetDateTime(8)));
                    heldBindings.Add(key, (verified.Held!.Book, verified.Held.Digest, verified.Commitment));
                }
                else RequireDuty(rows.GetGuid(6) == key.Item3 && captures.Remove(key));
                fingerprint.AppendData(SHA256.HashData(Encoding.UTF8.GetBytes(archive)));
                originals++;
            }
        }
        await using (var reviews = db.Command("""
            SELECT site_id,membership_id,request_id,author,original,recorded,proof
            FROM secpal.duty_review WHERE tenant_id=$1 ORDER BY site_id,author,original
            """, org))
        await using (var rows = await reviews.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var handler = rows.GetGuid(1);
                var review = VerifiedReview(keys, org, site, handler, rows.GetGuid(2), rows.GetGuid(3), rows.GetGuid(4),
                    rows.GetDateTime(5), rows.GetString(6));
                RequireDuty(heldBindings.Remove((site, review.Author, review.Original), out var expectedHold)
                    && expectedHold == (review.Input.Book, review.Input.Digest, review.Commitment));
                var key = (site, review.Author, review.Original);
                RequireDuty(custody[key].Received <= rows.GetDateTime(5) && review.Input.Outcome is "excluded" or "recheck"
                    && GuardInput.Text(review.Input.Reason, 500, true));
                decisions.Add(key, rows.GetDateTime(5));
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(new { site, handler, review }))));
            }
        }
        var holdVersions = new Dictionary<(Guid Site, Guid Member, Guid Request), int>();
        var custodyOrders = new HashSet<(Guid Site, Guid Member, Guid Request)>();
        await using (var controls = db.Command("""
            SELECT site_id,author,original,membership_id,request_id,recorded,category,ordinal,review_at,proof,
                revision,mandate FROM secpal.duty_custody_control WHERE tenant_id=$1 ORDER BY sequence
            """, org))
        await using (var rows = await controls.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var key = (rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2));
                if (!custody.TryGetValue(key, out var item)) throw new CryptographicException("Missing custody original");
                RequireDuty(rows.GetString(6) == (item.Item.Decision is "notice" or "withdrawn" ? "notice" : "declaration"));
                var at = rows.GetDateTime(5);
                var version = holdVersions.GetValueOrDefault(key);
                for (var index = 0; index < 5; index++) fingerprint.AppendData(rows.GetGuid(index).ToByteArray(bigEndian: true));
                fingerprint.AppendData(Encoding.UTF8.GetBytes(GuardInput.Instant(at)));
                if (rows.IsDBNull(7))
                {
                    RequireDuty(version % 2 == 0 && decisions.TryGetValue(key, out var reviewed) && at >= reviewed);
                    custodyOrders.Add(key);
                    fingerprint.AppendData(rows.GetFieldValue<byte[]>(10));
                    fingerprint.AppendData(rows.GetFieldValue<byte[]>(11));
                }
                else
                {
                    var proof = VerifyHold(keys, org, key.Item1, rows.GetGuid(3), rows.GetGuid(4), CustodyHandle(item.Item.Digest),
                        item.Item.Book, rows.GetInt32(7), at, rows.IsDBNull(8) ? null : rows.GetDateTime(8), rows.GetString(9));
                    RequireDuty(proof.Input.Withheld && proof.Input.Previous == version && proof.Input.ReviewDays.HasValue == (version % 2 == 0));
                    holdVersions[key] = version + 1;
                    fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(proof))));
                }
            }
        }
        await using (var closed = db.Command("""
            SELECT c.site_id,c.author,c.original,c.period,c.started,c.erased,
                p.purpose IN ('all','photo') AND (p.site_id IS NULL OR p.site_id=c.site_id)
                AND c.erased>=c.started+p.days*interval '24 hours'
            FROM secpal.duty_custody_closure c
            JOIN secpal.duty_period p ON (p.tenant_id,p.request_id)=(c.tenant_id,c.period)
            WHERE c.tenant_id=$1 ORDER BY c.site_id,c.author,c.original
            """, org))
        await using (var rows = await closed.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var key = (rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2));
                RequireDuty(custodyOrders.Contains(key) && decisions[key] == rows.GetDateTime(4) && rows.GetBoolean(6)
                    && held[key].Count > 0);
                held[key].Clear();
                for (var i = 0; i < 4; i++) fingerprint.AppendData(rows.GetGuid(i).ToByteArray(bigEndian: true));
                for (var i = 4; i < 6; i++) fingerprint.AppendData(Encoding.UTF8.GetBytes(GuardInput.Instant(rows.GetDateTime(i))));
            }
        }
        await using (var gaps = db.Command("""
            SELECT g.site_id,g.retry,g.digest,g.device_binding,NOT EXISTS (SELECT FROM secpal.duty_capture c
                WHERE (c.tenant_id,c.site_id)=(g.tenant_id,g.site_id)
                    AND sha256(uuid_send(c.membership_id)||uuid_send(c.endpoint_id)||uuid_send(c.request_id))=g.retry)
            FROM secpal.duty_custody_gap g WHERE g.tenant_id=$1 ORDER BY g.site_id,g.retry
            """, org))
        await using (var rows = await gaps.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                RequireDuty(rows.GetBoolean(4));
                fingerprint.AppendData(rows.GetGuid(0).ToByteArray(bigEndian: true));
                for (var index = 1; index <= 3; index++) fingerprint.AppendData(rows.GetFieldValue<byte[]>(index));
            }
        }
        // The signed photo manifests remain part of the declaration. Only a
        // qualified closure can replace the matching set of encrypted files.
        await using (var closures = db.Command("""
            SELECT c.site_id,d.membership_id,c.declaration,c.period,c.started,c.erased,
                p.purpose IN ('all','photo') AND (p.site_id IS NULL OR p.site_id=c.site_id)
                AND c.started>=d.received AND c.erased>=c.started+p.days*interval '24 hours'
            FROM secpal.duty_photo_closure c
            JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(c.tenant_id,c.site_id,c.declaration)
            JOIN secpal.duty_period p ON (p.tenant_id,p.request_id)=(c.tenant_id,c.period)
            WHERE c.tenant_id=$1 ORDER BY c.site_id,c.declaration
            """, org))
        await using (var rows = await closures.ExecuteReaderAsync())
        {
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var member = rows.GetGuid(1);
                var declaration = rows.GetGuid(2);
                var matched = expected.Keys.Where(k => (k.Site, k.Member, k.Declaration) == (site, member, declaration)).ToArray();
                RequireDuty(matched.Length > 0 && !rows.IsDBNull(6) && rows.GetBoolean(6));
                foreach (var key in matched) expected.Remove(key);
                fingerprint.AppendData(Convert.FromHexString(DutyHash(Encode(new
                {
                    site,
                    declaration,
                    period = rows.GetGuid(3),
                    started = GuardInput.Instant(rows.GetDateTime(4)),
                    erased = GuardInput.Instant(rows.GetDateTime(5))
                }))));
            }
        }
        var protection = new GuardAttachmentProtection(keys);
        await using (var source = db.Command("""
            SELECT site_id,membership_id,id,declaration,held_request,original,wrapped_key,ciphertext
            FROM secpal.duty_photo WHERE tenant_id=$1 ORDER BY site_id,id
            """, org))
        await using (var rows = await source.ExecuteReaderAsync(CommandBehavior.SequentialAccess))
        {
            while (await rows.ReadAsync())
            {
                var site = rows.GetGuid(0);
                var member = rows.GetGuid(1);
                var photo = rows.GetGuid(2);
                var withheld = rows.IsDBNull(3);
                var id = rows.GetGuid(withheld ? 4 : 3);
                var file = Decode<GuardAttachmentOriginal>(rows.GetString(5));
                RequireDuty(photo == file.Id && file.Type == "image/jpeg");
                if (withheld)
                    RequireDuty(held.TryGetValue((site, member, id), out var list) && list.RemoveAll(o => o.Matches(file)) == 1);
                else RequireDuty(expected.Remove((site, member, id, photo), out var descriptor) && file == descriptor);
                var plaintext = protection.Decrypt(org, site, id, id, file, rows.GetFieldValue<byte[]>(6), rows.GetFieldValue<byte[]>(7));
                CryptographicOperations.ZeroMemory(plaintext);
                fingerprint.AppendData(Convert.FromHexString(file.Sha256));
                photos++;
            }
        }
        RequireDuty(captures.Count == 0 && expected.Count == 0 && held.Values.All(files => files.Count == 0));
        return $"Verified {count} duty events, {originals} offline originals and {photos} photos. SHA-256 {Convert.ToHexStringLower(fingerprint.GetHashAndReset())}";
    }
}
