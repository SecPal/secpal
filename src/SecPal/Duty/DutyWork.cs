// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyContext(Guid? Book, Guid? Before = null);
internal sealed record DutySource(Guid Entry, Guid Version, string Title, string Occurred, bool Open);
internal sealed record DutyBrief(string Company, string Site, string? Book, string Zone, DutySource[] Sources);
internal sealed record DutyView(DutyBrief Brief, string Revision, DateTime AsOf, DutyDocument[] History, Guid? Next);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record DutyInput(Guid RequestId, Guid? Book, string Revision, string Decision, string? Note, bool Confirmed);
internal sealed record DutyDocument(string Format, Guid Tenant, Guid Site, Guid Membership, Guid Account,
    Guid? Endpoint, Guid Id, string Received, string LocalTime, DutyBrief Brief, DutyInput Statement);

internal static partial class TenantEndpoints
{
    internal static void MapDuty(RouteGroupBuilder write, GuardWork run)
    {
        write.MapPost("/duty-view", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, DutyContext input) =>
            run(http, store, membershipId, w => w.DutyAsync(site, input.Book, null, input.Before))).Produces<DutyView>();
        write.MapPost("/duty", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, DutyInput input) =>
            run(http, store, membershipId, w => w.DutyAsync(site, input.Book, input))).Produces<DutyDocument>();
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
        // Every open root and its live contributions, regardless of age.
        var sources = await EquipmentRows($"""
            SELECT e.id,e.last_event,content.document->21->>'title',content.document->>12,e.matter_state IS NOT NULL
            {GuardStreamJoin}
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.book_id=$3::uuid AND e.recipient_membership IS NULL
                AND NOT e.cancelled AND (e.matter_state='open' OR EXISTS (
                    SELECT FROM secpal.guard_entry root WHERE (root.tenant_id,root.site_id,root.book_id,root.id)=
                    (e.tenant_id,e.site_id,e.book_id,e.matter_id) AND root.matter_state='open'
                    AND root.recipient_membership IS NULL AND NOT root.cancelled))
            ORDER BY e.occurred_at DESC,e.id
            """, r => new DutySource(r.GetGuid(0),r.GetGuid(1),r.GetString(2),r.GetString(3),r.GetBoolean(4)),
            tenant, site, PersonnelInput.Db(book));
        return scope with { Sources = sources };
    }

    internal async Task<IResult> DutyAsync(Guid site, Guid? book, DutyInput? input, Guid? before = null)
    {
        var required = ReadSites | ReadGuardLog | ReadDuty;
        if (input != null) required |= DeclareDuty;
        if (!await CanChangeSiteAsync(site, required)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        var request = JsonSerializer.SerializeToElement(input, GuardInput.Json);
        if (input != null)
        {
            var replay = (await EquipmentRows("""
                SELECT nonce,fingerprint,document FROM secpal.duty_event
                WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND request_id=$4
                """, r => new { Nonce = r.GetFieldValue<byte[]>(0), Digest = r.GetFieldValue<byte[]>(1), Body = r.GetString(2) },
                tenant, site, membershipId, input.RequestId)).SingleOrDefault();
            if (replay != null)
                return CryptographicOperations.FixedTimeEquals(replay.Digest, GuardIntegrity.RequestFingerprint(request, replay.Nonce))
                    ? Results.Ok(Decode<DutyDocument>(replay.Body)) : Changed();
            if (!GuardInput.FreshRequest(input.RequestId, now) || !input.Confirmed
                || input.Decision is not ("accepted" or "refused") || !GuardInput.Text(input.Note, 2000))
                return Results.BadRequest();
        }
        var brief = await DutyBriefAsync(site, book);
        if (brief == null) return GuardUnavailable();
        var revision = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Encode(new { tenant,site,book,membershipId,brief }))));
        if (input == null)
        {
            var history = await EquipmentRows("""
                SELECT document FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2
                    AND membership_id=$3 AND ($4::uuid IS NULL OR position < (
                        SELECT position FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND id=$4))
                ORDER BY position DESC LIMIT 51
                """, r => Decode<DutyDocument>(r.GetString(0)), tenant, site, membershipId, PersonnelInput.Db(before));
            return Results.Ok(new DutyView(brief, revision, now, history.Take(50).ToArray(),
                history.Length > 50 ? history[49].Id : null));
        }
        if (input.Revision != revision) return Changed();
        var local = TimeZoneInfo.ConvertTime(new DateTimeOffset(now), TimeZoneInfo.FindSystemTimeZoneById(brief.Zone));
        var document = new DutyDocument("secpal-duty-v1", tenant, site, membershipId, actor, WorkEndpoint,
            Guid.NewGuid(), GuardInput.Instant(now), GuardInput.WithOffset(local), brief, input);
        var body = Encode(document);
        var nonce = RandomNumberGenerator.GetBytes(32);
        var head = (await EquipmentRows("""
            SELECT position,checkpoint FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 ORDER BY position DESC LIMIT 1
            """, r => (Position: r.GetInt64(0), Hash: r.GetFieldValue<byte[]>(1)), tenant, site)).SingleOrDefault();
        var previous = head.Hash ?? GuardIntegrity.Genesis;
        var position = head.Position + 1;
        var checkpoint = GuardIntegrity.Checkpoint(site, position, EquipmentDigest(nonce, body), previous);
        var added = await EquipmentSql("""
            INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
                position,nonce,fingerprint,predecessor,checkpoint,document)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
            ON CONFLICT (tenant_id,membership_id,request_id) DO NOTHING
            """, tenant, site, PersonnelInput.Db(book), document.Id, membershipId, input.RequestId, now, input.Decision,
            position, nonce, GuardIntegrity.RequestFingerprint(request, nonce), previous, checkpoint, body);
        return added == 1 ? Results.Ok(document) : Changed();
    }
}
