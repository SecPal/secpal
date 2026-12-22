// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyReportRule(string Purpose, bool Required, bool Urgent);
internal sealed record DutyReportCommand(Guid Declaration, Guid Point, Guid RequestId, bool Acknowledge);
internal sealed record DutyReportStatus(Guid Declaration, Guid Point, string State, string Recorded);
internal sealed record DutyReportTask(DutyReportStatus Status, string Label, string Observation, string? Book,
    DutyReportRule Rule, string Created, bool Cancelled);
internal sealed record DutyReports(bool Senders, bool Recipients, bool Unstaffed, DutyReportStatus[] Personal,
    DutyReportTask[] Outgoing, DutyReportTask[] Incoming, DutyReportStatus[] Receipts);

internal sealed partial class TenantWork
{
    private static IDataProtector ReportKey(IDataProtectionProvider keys, Guid org, Guid site, Guid member, Guid request) =>
        keys.CreateProtector("SecPal.Duty.Report.v1", org.ToString(), site.ToString(), member.ToString(), request.ToString());

    private static DutyReportStatus VerifyReport(IDataProtectionProvider keys, Guid org, Guid site, Guid member, Guid request,
        DutyReportStatus status, string proof)
    {
        if (ReportKey(keys, org, site, member, request).Unprotect(proof) != Encode(status))
            throw new CryptographicException("Inconsistent report receipt");
        return status;
    }

    private async Task<(bool Senders, bool Recipients)> ReportCoverage(Guid site, bool personal) =>
        (await EquipmentRows("SELECT senders,recipients FROM secpal.duty_report_coverage($1,$2)",
            row => (row.GetBoolean(0), row.GetBoolean(1)), site, personal)).Single();

    // The intent in the immutable original is the queue, including after
    // delayed upload. A retry or late delivery never creates a second report.
    // The delivery address is a site inbox, never an account or external URL.
    private const string ReportSource = """
        FROM secpal.duty_event d
        CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') a
        CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'brief'->'plan'->'points') p
        LEFT JOIN secpal.duty_event c ON (c.tenant_id,c.site_id,c.target)=(d.tenant_id,d.site_id,d.id) AND c.kind='cancelled'
        LEFT JOIN LATERAL (
            SELECT r.* FROM secpal.duty_report r WHERE
                (r.tenant_id,r.site_id,r.declaration,r.point)=(d.tenant_id,d.site_id,d.id,(a->>'point')::uuid)
            ORDER BY CASE r.state WHEN 'acknowledged' THEN 2 WHEN 'delivered' THEN 1 ELSE 0 END DESC,
                r.recorded DESC,r.request_id DESC LIMIT 1
        ) last ON true
        WHERE (d.tenant_id,d.site_id)=($1,$2) AND d.kind IN ('accepted','refused')
            AND d.document::jsonb @? '$.statement.checks[*].report'
            AND a->>'point'=p->>'id' AND a->>'state'='exception' AND a->>'source' IS NULL
            AND a->>'report'='true' AND p->>'report' IS NOT NULL
            AND (c.id IS NULL OR last.state IN ('delivered','acknowledged'))
        """;

    private async Task<DutyReports> DutyReportsAsync(Guid site, Guid? book, Guid[] history, IDataProtectionProvider keys)
    {
        var mine = await ReportCoverage(site, true);
        var manager = await CanChangeSiteAsync(site, ManageDuty);
        var declare = await CanChangeSiteAsync(site, DeclareDuty);
        if (!manager && !mine.Senders && !mine.Recipients && !declare && history.Length == 0)
            return new(false, false, false, [], [], [], []);
        var staff = manager || declare || mine.Senders || mine.Recipients
            ? await ReportCoverage(site, false) : (Senders: false, Recipients: false);
        // Keep all recorded attempts on the authorized personal page, even
        // after cancellation. A cancellation can stop only unsent work.
        var receipts = await EquipmentRows("""
            SELECT declaration,point,state,recorded,membership_id,request_id,proof
            FROM secpal.duty_report WHERE tenant_id=$1 AND site_id=$2 AND declaration=ANY($3)
            ORDER BY recorded,request_id
            """, r => VerifyReport(keys, tenant, site, r.GetGuid(4), r.GetGuid(5),
            new(r.GetGuid(0), r.GetGuid(1), r.GetString(2), GuardInput.Instant(r.GetDateTime(3))), r.GetString(6)),
            tenant, site, history);
        // A sender needs the destination and purpose. Only an authorized
        // recipient can read the observation, and only after delivery.
        var tasks = await EquipmentRows($"""
            SELECT d.id,(a->>'point')::uuid,last.state,last.recorded,last.membership_id,last.request_id,last.proof,
                d.received,p->>'label',CASE WHEN last.state='delivered' AND $5 THEN a->>'observation' ELSE '' END,
                d.document::jsonb->'brief'->>'book',(p->'report')::text,c.id IS NOT NULL,
                d.book_id IS NOT DISTINCT FROM $6::uuid
            {ReportSource}
                AND (d.id=ANY($3) OR (d.book_id IS NOT DISTINCT FROM $6::uuid AND
                    (($4 AND coalesce(last.state,'pending') IN ('pending','failed')) OR ($5 AND last.state='delivered'))))
            ORDER BY d.position,p->>'id'
            """, r =>
        {
            var created = GuardInput.Instant(r.GetDateTime(7));
            var status = r.IsDBNull(2) ? new DutyReportStatus(r.GetGuid(0), r.GetGuid(1), "pending", created)
                : VerifyReport(keys, tenant, site, r.GetGuid(4), r.GetGuid(5),
                    new(r.GetGuid(0), r.GetGuid(1), r.GetString(2), GuardInput.Instant(r.GetDateTime(3))), r.GetString(6));
            return (InBook: r.GetBoolean(13), Task: new DutyReportTask(status, r.GetString(8), r.GetString(9), Text(r, 10),
                Decode<DutyReportRule>(r.GetString(11)), created, r.GetBoolean(12)));
        }, tenant, site, history, mine.Senders, mine.Recipients, PersonnelInput.Db(book));
        var scoped = tasks.Where(t => t.InBook).Select(t => t.Task).ToArray();
        var unstaffed = manager && !staff.Senders && (await EquipmentRows($"""
            SELECT EXISTS (SELECT 1
            {ReportSource}
                AND d.book_id IS NOT DISTINCT FROM $3::uuid AND coalesce(last.state,'pending') IN ('pending','failed'))
            """, r => r.GetBoolean(0), tenant, site, PersonnelInput.Db(book))).Single();
        return new(staff.Senders, staff.Recipients, unstaffed,
            tasks.Where(t => history.Contains(t.Task.Status.Declaration)).Select(t => t.Task.Status).ToArray(),
            mine.Senders ? scoped.Where(t => t.Status.State is "pending" or "failed").ToArray() : [],
            mine.Recipients ? scoped.Where(t => t.Status.State == "delivered").ToArray() : [], receipts);
    }

    internal async Task<IResult> ActOnReportAsync(Guid site, DutyReportCommand input, IDataProtectionProvider keys)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        var mine = await ReportCoverage(site, true);
        if (!(input.Acknowledge ? mine.Recipients : mine.Senders)) return GuardUnavailable();
        var replay = (await EquipmentRows("""
            SELECT declaration,point,state,recorded,proof FROM secpal.duty_report
            WHERE (tenant_id,site_id,membership_id,request_id)=($1,$2,$3,$4)
            """, r => VerifyReport(keys, tenant, site, membershipId, input.RequestId,
            new(r.GetGuid(0), r.GetGuid(1), r.GetString(2), GuardInput.Instant(r.GetDateTime(3))), r.GetString(4)),
            tenant, site, membershipId, input.RequestId)).SingleOrDefault();
        if (replay != null)
            return (replay.Declaration, replay.Point, replay.State == "acknowledged")
                == (input.Declaration, input.Point, input.Acknowledge) ? Results.Ok(replay) : Changed();
        if (!GuardInput.FreshRequest(input.RequestId, now)) return Results.BadRequest();
        var current = (await EquipmentRows($"""
            SELECT last.state,last.recorded,last.membership_id,last.request_id,last.proof
            {ReportSource}
                AND d.id=$3 AND (a->>'point')::uuid=$4
            """, r => r.IsDBNull(0) ? "pending" : VerifyReport(keys, tenant, site, r.GetGuid(2), r.GetGuid(3),
            new(input.Declaration, input.Point, r.GetString(0), GuardInput.Instant(r.GetDateTime(1))), r.GetString(4)).State,
            tenant, site, input.Declaration, input.Point)).SingleOrDefault();
        if (input.Acknowledge ? current != "delivered" : current is not ("pending" or "failed"))
            return GuardUnavailable();
        var state = input.Acknowledge ? "acknowledged" : (await ReportCoverage(site, false)).Recipients ? "delivered" : "failed";
        var receipt = new DutyReportStatus(input.Declaration, input.Point, state, GuardInput.Instant(now));
        await EquipmentSql("""
            INSERT INTO secpal.duty_report(tenant_id,site_id,membership_id,declaration,point,request_id,state,recorded,proof)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            """, tenant, site, membershipId, input.Declaration, input.Point, input.RequestId, state, now,
            ReportKey(keys, tenant, site, membershipId, input.RequestId).Protect(Encode(receipt)));
        return Results.Ok(receipt);
    }
}
