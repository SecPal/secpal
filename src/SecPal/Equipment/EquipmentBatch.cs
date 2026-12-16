// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    // One protected original, rooted at the first event. Other events bind
    // that event's checkpoint. No repeated capture payload or signature.
    private sealed class EquipmentBatch(Movement original)
    {
        internal Movement Original => original;
        internal byte[]? Checkpoint { get; set; }
        internal bool Journaled { get; set; }
    }

    private async Task<IResult?> EquipmentReplay(Guid site, Guid id, string body)
    {
        if ((await EquipmentRows("SELECT true FROM secpal.equipment_spent WHERE tenant_id=$1 AND site_id=$2 AND token=sha256(uuid_send($3))",
            r => r.GetBoolean(0), tenant, site, id)).Any()) return Results.Ok(new GuardReceipt(id, id, "purged"));
        var replay = (await EquipmentRows("""
            SELECT nonce,fingerprint,CASE WHEN state='withheld' AND EXISTS (SELECT FROM secpal.equipment_event d
                WHERE d.tenant_id=$1 AND d.site_id=$2 AND d.document->>'target'=$3::uuid::text AND d.document->>'kind'='decline' AND d.state='accepted')
                THEN 'declined' ELSE state END FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND id=$3
            """, r => (Nonce: r.GetFieldValue<byte[]>(0), Fingerprint: r.GetFieldValue<byte[]>(1), State: r.GetString(2)), tenant, site, id)).SingleOrDefault();
        if (replay.Nonce == null) return null;
        return CryptographicOperations.FixedTimeEquals(EquipmentDigest(replay.Nonce, body), replay.Fingerprint)
            ? Results.Ok(new GuardReceipt(id, id, replay.State)) : Changed();
    }

    internal async Task<IResult> BookEquipment(Guid site, EquipmentView view, IDataProtectionProvider keys,
        Movement m, OfflineGuardProvenance? offline, string? receiptRequest = null)
    {
        var body = Encode(new { membershipId, actor, WorkEndpoint, m, offline?.EndpointPayloadDigest });
        // Preserve the exact 043 fingerprint for all existing paths.
        if (receiptRequest != null) body = Encode(new { body, receiptRequest });
        bool replayOnly = receiptRequest != null && m.Passkey == null;
        if (m.Additional == null)
            return await EquipmentReplay(site, m.Id, body) ?? (replayOnly ? Changed() :
                await BookLine(site, view, keys, m, offline, body, null));

        if (m.Additional.Length == 0 || m.Kind is not ("issue" or "return")
            || m.Additional.Any(a => a == null || a.Ink != null || a.Declaration != null || a.Additional != null))
            return Results.UnprocessableEntity();

        Movement[] lines = [m with { Additional = null }, .. m.Additional];
        var units = new HashSet<Guid>();
        var ids = new HashSet<Guid>();
        var stock = view.Items.ToDictionary(i => i.Id);
        var statements = m.Declaration?.Split('\n');
        if (m.Ink == null ? statements != null : m.Kind != "issue" || statements?.Length != lines.Length || !Equipment.Marked(m.Ink))
            return Results.UnprocessableEntity();
        foreach (var line in lines)
        {
            if (line.Kind != m.Kind || !line.Confirmed || line.Late || line.Occurred != null || line.Policy != m.Policy
                || line.Personal != m.Personal || line.Person != m.Person || line.Visitor != m.Visitor
                || line.Company != m.Company || line.Affiliation != m.Affiliation
                || line.Id.Version != 4 || !ids.Add(line.Id) || !units.Add(line.Item)
                || line.Members?.Any(k => !units.Add(k)) == true || m.Ink != null && line.Missing != null)
                return Results.UnprocessableEntity();
            if (!stock.ContainsKey(line.Item)) return GuardUnavailable();
        }

        // Every ID commits to the entire ordered request. A replay can never
        // supply a new line or pass an old line off as a separate movement.
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(body));
        string Fingerprint(Guid id) => Encode(new { batch = m.Id, id, digest });
        var outcomes = new List<EquipmentOutcome>();
        IResult Receipt()
        {
            var state = new[] { "withheld", "declined", "purged", "accepted" }.First(s => outcomes.Any(o => o.State == s));
            return Results.Ok(new GuardReceipt(m.Id, m.Id, state, outcomes.ToArray()));
        }
        foreach (var line in lines)
        {
            var replay = await EquipmentReplay(site, line.Id, Fingerprint(line.Id));
            if (replay is IValueHttpResult { Value: GuardReceipt prior }) outcomes.Add(new(line.Id, prior.State!));
            else if (replay != null) return replay;
        }
        if (outcomes.Count > 0) return outcomes.Count == lines.Length ? Receipt() : Changed();

        if (replayOnly) return Changed();
        if (offline == null && lines.Any(l => stock[l.Item].Current.Last != l.Previous)) return Changed();
        bool AcceptsInk(Movement line)
        {
            var item = stock[line.Item];
            var receipt = (line.Emergency ? item.Rules.Emergency?.Receipt : null) ?? item.Rules.Receipt ?? view.Policy?.Receipt;
            return receipt != "none" || item.Members?.Any(k => (stock[k].Rules.Receipt ?? view.Policy?.Receipt) != "none") == true;
        }
        if (m.Ink != null && !lines.Any(AcceptsInk))
        {
            if (offline == null) return Results.UnprocessableEntity();
            // The grant may have required ink for a line whose rule has since
            // changed. Reconcile that line independently against its revision.
            if (lines.All(l => stock[l.Item].Revision == l.Revision && view.Revision == l.Policy))
                offline = offline with { WithholdingReason = offline.WithholdingReason ?? "policy-or-evidence" };
        }

        var batch = new EquipmentBatch(m);
        for (var n = 0; n < lines.Length; n++)
        {
            var line = lines[n] with { Passkey = m.Passkey, Declaration = statements?[n], Ink = m.Ink, JointReceipt = m.Ink != null };
            var result = await BookLine(site, view, keys, line, offline, Fingerprint(line.Id), batch);
            if (result is not IValueHttpResult { Value: GuardReceipt receipt }) return result;
            // TenantStore rolls back the whole interactive request on error.
            // A signed offline report instead keeps each original and result.
            if (offline == null && receipt.State != "accepted") return Changed();
            outcomes.Add(new(line.Id, receipt.State!));
        }
        return Receipt();
    }

    private static Guid AssignedEmployee(IDataProtectionProvider keys, Guid org, Guid site, Guid loan, JsonElement person) =>
        new(EquipmentKey(keys, org, site, loan, "employee").Unprotect(person.GetProperty("employee").GetBytesFromBase64()));

    private async Task<IResult> PersonalEquipment(Guid site, EquipmentView view, IDataProtectionProvider keys, Guid employee)
    {
        if (await EmployeeHomeAsync(employee, ReadPersonnel) == null) return GuardUnavailable();
        var loans = await EquipmentRows("""
            SELECT i.id,p.ciphertext,(e.document->>'first')::bigint,
                EXISTS (SELECT FROM secpal.equipment_part s WHERE (s.tenant_id,s.site_id,s.event_id,s.kind)=
                    ($1,$2,coalesce(e.batch_id,e.id),'signature'))
            FROM secpal.equipment_item i JOIN secpal.equipment_event e ON
                (e.tenant_id,e.site_id,e.item_id,e.id)=(i.tenant_id,i.site_id,i.id,(i.projection->>'loan')::uuid)
            JOIN secpal.equipment_part p ON (p.tenant_id,p.site_id,p.event_id,p.kind)=(e.tenant_id,e.site_id,e.id,'person')
            WHERE i.tenant_id=$1 AND i.site_id=$2 AND i.projection->>'personal'='true'
            """, r => (Item: r.GetGuid(0), Person: r.GetFieldValue<byte[]>(1), Issued: r.GetInt64(2), Signed: r.GetBoolean(3)),
            tenant, site);
        var byId = view.Items.ToDictionary(i => i.Id);
        var result = new List<object>();
        foreach (var loan in loans)
        {
            var item = byId[loan.Item];
            var current = item.Current;
            using var person = JsonDocument.Parse(PartKey(keys, site, current.Loan!.Value, "person").Unprotect(loan.Person));
            if (AssignedEmployee(keys, tenant, site, current.Loan.Value, person.RootElement) != employee) continue;
            result.Add(new
            {
                loan.Item,
                item.Details.Name,
                item.Details.Kind,
                current.Loan,
                current.Due,
                current.Status,
                current.Case,
                loan.Issued,
                view.Zone,
                view.Now,
                signed = Allows(view.Permissions, EquipmentHistory | EquipmentEvidence) ? loan.Signed : (bool?)null,
                passkey = Allows(view.Permissions, EquipmentHistory | EquipmentEvidence) && loan.Signed
                    && person.RootElement.TryGetProperty("passkey", out var passkey) && passkey.GetBoolean()
            });
        }
        return Results.Ok(result);
    }
}
