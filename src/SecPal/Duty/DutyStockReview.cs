// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;

namespace SecPal.Tenants;

// A current assessment for an authorized history page. No identities, foreign
// receipt numbers, movement notes or signatures enter this projection.
internal sealed record DutyStockReview(Guid Declaration, Guid Item, Guid? Place, string Reason);

internal sealed record DutyStockAssessment(bool Reassess, bool? Linked);

internal sealed partial class TenantWork
{
    // Only the result for this person's original travels with a preparation.
    // No movement, reason, foreign identifier or count leaves the history query.
    internal async Task<Dictionary<Guid, DutyStockAssessment>> AssessDutyReceipts(Guid site, IDataProtectionProvider keys,
        IEnumerable<DutyDocument> history)
    {
        var originals = history.Where(d => d.Brief.Stock != null && d.Statement.Decision is "accepted" or "refused").ToArray();
        if (originals.Length == 0) return [];
        var changed = (await ReviewDutyStock(site, keys, originals)).Select(r => r.Declaration).ToHashSet();
        var linked = (await LinkedDutyStock(site, keys, originals)).ToHashSet();
        return originals.ToDictionary(d => d.Id, d => new DutyStockAssessment(changed.Contains(d.Id),
            d.Brief.Stock!.Movements is { Length: > 0 } && !d.Brief.Stock.Units.Any(u => u.Unresolved)
                ? linked.Contains(d.Id) : null));
    }

    private sealed record DutyStockWindow(Guid Id, DutyInventory Stock, DateTime Prepared, long First, long Last)
    {
        internal static DutyStockWindow From(DutyDocument d)
        {
            if (!GuardInput.Timestamp(d.Capture?.Prepared ?? d.Received, out var prepared))
                throw new CryptographicException("Invalid stock snapshot time");
            return new(d.Id, d.Brief.Stock!, prepared.UtcDateTime,
                DutyEpoch(d.Capture?.Earliest ?? d.Received), DutyEpoch(d.Capture?.Latest ?? d.Received));
        }
    }

    private sealed record DutyArrival(Guid Id, Guid Item, Guid? Material, Guid? SourcePlace, Guid? TargetPlace,
        Guid? Previous, Guid? Target, string State, string Kind, string First, string Last);
    private sealed record DutyStockLine(long? Occurred, StockRecord? Stock, SealInput? Seal);

    // Event time may be earlier than capture, even for an online booking.
    // Read only the protected movement part, never the person or proof part.
    private DutyStockLine? StockLine(Guid site, Guid id, JsonElement document, byte[] nonce,
        byte[]? ciphertext, IDataProtectionProvider keys)
    {
        if (ciphertext == null) return null;
        var bytes = PartKey(keys, site, id, "movement").Unprotect(ciphertext);
        try
        {
            if (Convert.ToHexStringLower(EquipmentDigest(nonce, Encoding.UTF8.GetString(bytes)))
                != document.GetProperty("seals").GetProperty("movement").GetString()) throw new CryptographicException();
            return JsonSerializer.Deserialize<DutyStockLine>(bytes, GuardInput.Json) ?? throw new CryptographicException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal async Task<DutyStockReview[]> ReviewDutyStock(Guid site, IDataProtectionProvider keys,
        IEnumerable<DutyDocument> history)
    {
        var windows = history.Where(d => d.Statement.Decision is "accepted" or "refused" && d.Brief.Stock != null)
            .Select(DutyStockWindow.From).ToArray();
        if (windows.Length == 0) return [];
        var items = windows.SelectMany(w => w.Stock.Units).Select(u => u.Item).Distinct().ToArray();
        var changes = new HashSet<DutyStockReview>();
        await EquipmentRows("""
            SELECT e.id,e.received,e.document,e.nonce,e.checkpoint,p.ciphertext
            FROM secpal.equipment_event e LEFT JOIN secpal.equipment_part p ON
                (p.tenant_id,p.site_id,p.event_id,p.kind)=(e.tenant_id,e.site_id,e.id,'movement')
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.received>$3 AND (e.item_id=ANY($4) OR e.material_id=ANY($4))
                AND e.document->>'kind'<>'decline' AND (e.state<>'withheld' OR NOT EXISTS (
                    SELECT FROM secpal.equipment_event d WHERE d.tenant_id=e.tenant_id AND d.site_id=e.site_id
                        AND d.document->>'target'=e.id::text AND d.document->>'kind'='decline' AND d.state='accepted'))
            """, r =>
        {
            var id = r.GetGuid(0);
            var received = r.GetDateTime(1);
            var doc = r.GetFieldValue<JsonElement>(2);
            var nonce = r.GetFieldValue<byte[]>(3);
            if (doc.GetProperty("tenant").GetGuid() != tenant || doc.GetProperty("site").GetGuid() != site
                || doc.GetProperty("id").GetGuid() != id || !GuardIntegrity.Checkpoint(id, 1,
                    GuardIntegrity.RequestFingerprint(doc, nonce), GuardIntegrity.Genesis).SequenceEqual(r.GetFieldValue<byte[]>(4)))
                throw new CryptographicException("Equipment checkpoint mismatch");
            var arrival = doc.Deserialize<DutyArrival>(GuardInput.Json)!;
            var line = StockLine(site, id, doc, nonce, r.IsDBNull(5) ? null : r.GetFieldValue<byte[]>(5), keys);
            // The retained header bounds capture only. A now erased part
            // could have specified an earlier occurrence.
            long? start = line == null ? null : line.Occurred ?? long.Parse(arrival.First);
            long? end = line == null ? null : line.Occurred ?? long.Parse(arrival.Last);
            foreach (var w in windows)
            {
                if (received <= w.Prepared) continue;
                var known = w.Stock.Movements ?? [];
                if (known.Any(m => m.Id == id)) continue;
                foreach (var unit in w.Stock.Units)
                {
                    if (unit.Last == id || unit.SealVersion == id || unit.Basis == id || unit.SealBasis == id) continue;
                    if (unit.Kind == "material")
                    {
                        if (unit.Item != arrival.Material && unit.Item != arrival.Item) continue;
                        if (arrival.SourcePlace.HasValue && unit.Place != arrival.SourcePlace && unit.Place != arrival.TargetPlace) continue;
                    }
                    else if (unit.Item != arrival.Item) continue;
                    var corrected = arrival.Kind == "correct" && arrival.Target is Guid target &&
                        (unit.Last == target || unit.SealVersion == target || known.Any(m => m.Id == target));
                    var competes = known.Any(m => m.Touches(unit) && (unit.Kind == "material"
                        ? m.StockPrevious == (line?.Stock?.Input.Previous ?? arrival.Previous)
                        : m.Seal && line?.Seal != null && m.SealPrevious == line.Seal.Previous
                            || m.Kind != "seal" && arrival.Kind != "seal" && m.Previous == arrival.Previous));
                    if (start > w.Last && !corrected && !competes) continue;
                    if (line == null)
                    {
                        changes.Add(new(w.Id, unit.Item, unit.Place, "unavailable"));
                        if (!corrected && arrival.State == "accepted") continue;
                    }
                    var reason = arrival.State != "accepted" ? "unresolved" : corrected ? "corrected"
                        : competes ? "competing" : end < w.First ? "earlier" : "overlap";
                    changes.Add(new(w.Id, unit.Item, unit.Place, reason));
                }
            }
            return id;
        }, tenant, site, windows.Min(w => w.Prepared), items);
        return changes.OrderBy(c => c.Declaration).ThenBy(c => c.Item).ThenBy(c => c.Place)
            .ThenBy(c => c.Reason, StringComparer.Ordinal).ToArray();
    }
}
