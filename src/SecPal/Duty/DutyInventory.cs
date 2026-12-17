// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

// Use the verified physical projection. Do not retain recipients, receipt data,
// movement permissions, label digests or the administrative catalogue.
internal sealed record DutyUnit(Guid Item, Guid Revision, string Name, string Kind, string? Inventory, string? Mark,
    string Status, Guid? Place, Guid? Parent, Guid? Last, string Condition, bool Usable, bool Incomplete, Guid? Case,
    string? Balance, string? Unit, bool Indivisible, string? Seal, string? Integrity, Guid? SealVersion, Guid? SealCase, bool Uncertain,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Pending = false,
    Guid? Basis = null, Guid? SealBasis = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Unresolved = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Opening = null)
{
    internal (Guid, Guid?) Slot => (Item, Kind == "material" ? Place : null);
}

// One signed source per visible movement line. Individual custody, seals
// and material streams have distinct predecessor relationships.
internal sealed record DutyMovement(Guid Id, Guid Item, string Kind, Guid? Previous, Guid? Material, Guid? StockPrevious,
    Guid? From, Guid? Destination, bool Seal, Guid? SealPrevious, string Digest, string? Amount)
{
    internal bool Touches(DutyUnit unit) => unit.Kind == "material"
        ? Material == unit.Item && (From == unit.Place || Destination == unit.Place)
        : Item == (unit.Parent ?? unit.Item);
}

internal sealed record DutyBooking(Guid Movement, Guid Item, Guid Book, Guid Entry, Guid Version, string Occurred)
{
    internal bool Current(DutyUnit unit) => unit.Item == Item && !unit.Uncertain && !unit.Pending
        && (unit.Last == Movement || unit.SealVersion == Movement);
}

internal sealed record DutyInventory(Guid Policy, string[] Checks, Place[] Places, DutyUnit[] Units,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyMovement[]? Movements = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyBooking[]? Bookings = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? JournalBook = null)
{
    internal DutyInventory ForBook(Guid? book)
    {
        var current = Bookings?.Where(b => b.Book == book && Units.Any(b.Current)).ToArray();
        return this with
        {
            Bookings = current is { Length: > 0 } ? current : null,
            JournalBook = JournalBook == book ? book : null
        };
    }

    internal bool PendingBooking(Guid id) =>
        JournalBook != null && Movements?.Any(m => m.Id == id && Units.Any(u => u.Pending && !u.Unresolved
            && u.Parent == null && m.Touches(u) && (u.Last == id || u.SealVersion == id))) == true;

    // A journal link attests one movement. Trace its own predecessor
    // streams to the prepared heads. Later or unrelated operations do
    // not decide this link or clear outstanding stock in the receipt.
    internal DutyMovement[] BookingChain(Guid id)
    {
        if (!PendingBooking(id) || Movements == null) return [];
        var needed = new HashSet<DutyMovement>();
        var visiting = new HashSet<Guid>();

        bool Visit(DutyMovement line)
        {
            if (needed.Contains(line)) return true;
            if (!visiting.Add(line.Id)) return false;
            if (line.Material is Guid material)
            {
                var row = Units.FirstOrDefault(u => u.Item == material && u.Kind == "material" && line.Touches(u));
                if (row == null || line.Item == material && line.Previous != line.StockPrevious
                    || !DependsOn(line.StockPrevious, row.Basis, m => m.Material == material, m => m.StockPrevious)) return false;
            }
            if (line.Item != line.Material)
            {
                var unit = Units.FirstOrDefault(u => u.Item == line.Item && u.Parent == null);
                if (unit == null || line.Kind != "seal" && !DependsOn(line.Previous, unit.Basis,
                        m => m.Item == line.Item && m.Kind != "seal", m => m.Previous)
                    || line.Seal && !DependsOn(line.SealPrevious, unit.SealBasis,
                        m => m.Item == line.Item && m.Seal, m => m.SealPrevious)) return false;
            }
            visiting.Remove(line.Id);
            return needed.Add(line);
        }

        bool DependsOn(Guid? prior, Guid? basis, Func<DutyMovement, bool> stream, Func<DutyMovement, Guid?> parent)
        {
            if (Movements.Count(m => stream(m) && parent(m) == prior) != 1) return false;
            return prior == basis || prior != null
                && Movements.SingleOrDefault(m => m.Id == prior && stream(m)) is { } previous && Visit(previous);
        }

        return Visit(Movements.Single(m => m.Id == id)) ? needed.ToArray() : [];
    }

    internal string Digest() => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(this, GuardInput.Json)));

    internal bool Accepts(DutyUnit[]? changes, DutyMovement[]? movements = null)
    {
        if (changes == null) return movements == null;
        var catalog = Units.DistinctBy(u => u.Item).ToDictionary(u => u.Item);
        var places = Places.Select(p => p.Id).ToHashSet();
        if (changes.Length == 0 || !changes.All(c => c is { Pending: true, Uncertain: true, Opening: null }
            && catalog.TryGetValue(c.Item, out var item)
            && (c.Revision, c.Kind, c.Name, c.Inventory, c.Mark, c.Parent, c.Unit, c.Indivisible, c.Basis, c.SealBasis) ==
                (item.Revision, item.Kind, item.Name, item.Inventory, item.Mark, item.Parent, item.Unit, item.Indivisible, item.Basis, item.SealBasis)
            && (c.Place == null || places.Contains(c.Place.Value))
            && (c.Kind != "material" || c.Place != null && c.Status == "material" && Equipment.ValidBalance(c.Balance)))
            || changes.DistinctBy(c => c.Slot).Count() != changes.Length) return false;
        // Ambiguous or hidden operations can mark a unit uncertain, never
        // change its amount or custody without a corresponding visible source.
        var prior = Units.ToDictionary(u => u.Slot);
        if (movements != null && (movements.Any(m => m == null || m.Id == Guid.Empty || m.Digest is not { Length: 64 }
            || !m.Digest.All(char.IsAsciiHexDigit) || !changes.Any(m.Touches)
            || m.Material is Guid material && (!Equipment.ValidBalance(m.Amount) || m.From == null || !changes.Any(c => c.Slot == (material, m.From))
                || m.Destination != null && !changes.Any(c => c.Slot == (material, m.Destination))))
            || movements.DistinctBy(m => m.Id).Count() != movements.Length)) return false;
        return changes.All(c => movements?.Any(m => m.Touches(c)) == true
            || prior.TryGetValue(c.Slot, out var basis) && c == (basis with { Pending = true, Uncertain = true, Unresolved = c.Unresolved }));
    }

    internal DutyInventory WithPending(DutyUnit[]? changes, DutyMovement[]? movements = null)
    {
        var merged = Units.ToDictionary(u => u.Slot);
        foreach (var row in changes ?? [])
            merged[row.Slot] = row with
            {
                Pending = true,
                Uncertain = true,
                Opening = row.Kind == "material" ? merged.GetValueOrDefault(row.Slot)?.Balance ?? "0" : null
            };
        return this with
        {
            Units = merged.Values.Where(u => u.Status != "retired" || u.Pending).GroupBy(u => u.Item).SelectMany(g => g).ToArray(),
            Movements = movements
        };
    }

    // Follow signed predecessors, independently of transfer and array order.
    // Branches, missing predecessors and cycles all require further review.
    internal bool Linked()
    {
        var sources = Movements ?? [];
        var pending = Units.Where(u => u.Pending).ToArray();
        if (sources.Length == 0 || pending.Length == 0 || sources.DistinctBy(m => m.Id).Count() != sources.Length
            || sources.Any(m => m.Material == m.Item && m.Previous != m.StockPrevious)
            || pending.Any(u => u.Unresolved || u.Status == "uncertain" || !sources.Any(m => m.Touches(u))
                || u.Parent != null && !pending.Any(p => p.Item == u.Parent))) return false;
        static bool Chain(IEnumerable<(Guid Id, Guid? Prior)> stream, Guid? head, Guid? expected)
        {
            var remaining = stream.ToList();
            while (remaining.Count > 0)
            {
                var next = remaining.Where(m => m.Prior == head).ToArray();
                if (next.Length != 1) return false;
                remaining.Remove(next[0]);
                head = next[0].Id;
            }
            return head == expected;
        }
        foreach (var row in pending.Where(r => r.Parent == null))
        {
            if (row.Kind == "material")
            {
                var stream = sources.Where(m => m.Material == row.Item).ToArray();
                var remaining = stream.ToList();
                var head = row.Basis;
                var balance = row.Opening;
                Guid? last = null;
                while (remaining.Count != 0)
                {
                    var next = remaining.Where(m => m.StockPrevious == head).ToArray();
                    if (next.Length != 1) return false;
                    remaining.Remove(next[0]);
                    head = next[0].Id;
                    if (!next[0].Touches(row)) continue;
                    last = head;
                    balance = Equipment.ProjectBalance(balance, next[0], row.Place);
                    if (balance == null) return false;
                }
                if (last == null || last != row.Last || balance != row.Balance) return false;
                continue;
            }
            var moves = sources.Where(m => m.Item == row.Item);
            if (!Chain(moves.Where(m => m.Kind != "seal").Select(m => (m.Id, m.Previous)), row.Basis, row.Last)
                || !Chain(moves.Where(m => m.Seal).Select(m => (m.Id, m.SealPrevious)), row.SealBasis, row.SealVersion)) return false;
        }
        return true;
    }

    internal static DutyInventory? Project(EquipmentView view, bool includeRetired = false)
    {
        var units = new List<DutyUnit>();
        foreach (var item in view.Items)
        {
            var c = item.Current;
            if (!includeRetired && c.Status == "retired") continue;
            var d = item.Details;
            // Keep contained and missing members under their set. A place is
            // inspected in its own right and contributes no unit to its contents.
            var unit = new DutyUnit(item.Id, item.Revision, d.Name, d.Kind, d.Inventory, d.Mark,
                d.Kind == "place" ? "place" : c.Status == "issued" && c.Personal ? "personal" : c.Status,
                d.Kind == "place" ? item.Id : c.Status == "stored" && c.Loan == null ? c.Place : null,
                item.ContainedIn, c.Last, c.Condition, c.Usable, c.Incomplete, c.Case, null, d.Unit, d.DisposableSeal,
                item.Seal?.Number, item.Seal?.Status, item.Seal?.Last, item.Seal?.Case, item.SealUncertain || c.Status == "uncertain",
                Basis: c.Last, SealBasis: item.Seal?.Last);
            if (d.Kind != "material")
            {
                units.Add(unit);
                continue;
            }
            var levels = c.Levels is { Length: > 0 } ? c.Levels : [new StockLevel(d.Home, "0", null)];
            foreach (var level in levels.OrderBy(l => l.Place))
                units.Add(unit with
                {
                    Place = level.Place,
                    Balance = level.Balance,
                    Last = level.Last,
                    Status = "material",
                    Case = level.Case,
                    Uncertain = level.Stale
                });
        }
        return units.Count == 0 ? null : new(view.Revision, view.Policy?.Checks ?? [], view.Places, units.ToArray());
    }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record DutyReading(Guid Item, Guid? Place, string? Identity = null, string? Other = null,
    Guid? Found = null, string? Access = null, string? Condition = null, string? Function = null, string? Usability = null,
    string? Integrity = null, string? Number = null, string? Quantity = null, string? Note = null)
{
    internal static bool Valid(DutyInventory? inventory, DutyReading[]? readings)
    {
        if (readings is null or []) return true;
        if (inventory == null || readings.Length > inventory.Units.Length) return false;
        var available = inventory.Units.ToDictionary(u => (u.Item, u.Place));
        foreach (var r in readings)
        {
            if (r == null || !available.Remove((r.Item, r.Place), out var unit)
                || r.Identity is not (null or "seen" or "missing" or "different")
                || r.Identity != null && unit.Kind is "material" or "place"
                || (r.Identity == "different") != (r.Other != null) || !GuardInput.Text(r.Other, 120, r.Other != null)
                || r.Found is Guid found && (r.Identity is not ("seen" or "different") || !inventory.Places.Any(p => p.Id == found))
                || r.Access is not (null or "yes" or "limited" or "no")
                || r.Condition is not (null or "good" or "damaged" or "defective")
                || r.Function is not (null or "working" or "failed")
                || r.Usability is not (null or "yes" or "no")
                || r.Integrity is not (null or "intact" or "broken" or "missing")
                || r.Integrity == "missing" && r.Number != null
                || !GuardInput.Text(r.Number, 120, r.Number != null) || !GuardInput.Text(r.Note, 500)
                || r.Quantity != null && (unit.Kind == "material" ? !Equipment.CountedAmount(r.Quantity, unit.Indivisible)
                    : unit.Parent != null || unit.Status != "stored" || !inventory.Checks.Contains("quantity")
                        || r.Quantity.Length is < 1 or > 7 || !r.Quantity.All(char.IsAsciiDigit)
                        || int.Parse(r.Quantity, System.Globalization.CultureInfo.InvariantCulture) > 1000000))
                return false;
        }
        return true;
    }
}

internal static partial class Equipment
{
    internal static string? ProjectBalance(string? start, DutyMovement movement, Guid? place)
    {
        if (!Amount(start, out var before) || !Amount(movement.Amount, out var quantity)) return null;
        var delta = movement.Kind switch
        {
            "supply" or "adjust" => quantity,
            "count" or "settle" => 0,
            "relocate" when movement.Destination == place => quantity,
            _ => -quantity
        };
        return Exact(before + delta);
    }

    internal static bool ValidBalance(string? value) => Amount(value, out _);

    internal static bool CountedAmount(string value, bool indivisible) =>
        Amount(value, out var quantity) && quantity >= 0 && (!indivisible || quantity == decimal.Truncate(quantity));
}

internal sealed partial class TenantWork
{
    private sealed record DutyMovementEnvelope(Guid Endpoint, Guid Tenant, Guid Site, Movement Movement);
    private sealed record DutyMovementProof(OfflineGuardProvenance? Offline);

    private (Guid Endpoint, DutyMovement Source)? MovementSource(Guid site, Guid id, Guid root, byte[] ciphertext, IDataProtectionProvider keys)
    {
        var proof = PartKey(keys, site, root, "proof").Unprotect(ciphertext);
        try
        {
            var offline = JsonSerializer.Deserialize<DutyMovementProof>(proof, GuardInput.Json)?.Offline;
            if (offline == null || offline.WithholdingReason != null) return null;
            var payload = Convert.FromBase64String(offline.EndpointPayload);
            try
            {
                if (Convert.ToHexStringLower(SHA256.HashData(payload)) != offline.EndpointPayloadDigest) return null;
                var signed = JsonSerializer.Deserialize<DutyMovementEnvelope>(payload, GuardInput.Json);
                if (signed?.Movement == null || signed.Movement.Id != root || signed.Tenant != tenant || signed.Site != site) return null;
                var move = root == id ? signed.Movement : signed.Movement.Additional?.SingleOrDefault(m => m.Id == id);
                if (move == null) return null;
                return (signed.Endpoint, new(id, move.Item, move.Kind, move.Previous, move.Stock?.Material, move.Stock?.Previous,
                    move.Stock?.Place, move.Stock?.Destination, move.Seal != null, move.Seal?.Previous, offline.EndpointPayloadDigest, move.Stock?.Amount));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(proof);
        }
    }

    // Re-evaluate late arrivals against accepted equipment originals. This
    // status is separate from the worker's immutable, provisional expectation.
    internal async Task<Guid[]> LinkedDutyStock(Guid site, IDataProtectionProvider keys, IEnumerable<DutyDocument> history)
    {
        var candidates = history.Where(d => d.Capture != null && d.Brief.Stock?.Linked() == true).ToArray();
        if (candidates.Length == 0) return [];
        var ids = candidates.SelectMany(d => d.Brief.Stock!.Movements!).Select(m => m.Id).Distinct().ToArray();
        var accepted = await VerifiedDutyMovements(site, keys, ids);
        return candidates.Where(d => d.Endpoint is Guid endpoint && d.Brief.Stock!.Movements!.All(m => accepted.Contains((endpoint, m))))
            .Select(d => d.Id).ToArray();
    }

    private async Task<HashSet<(Guid Endpoint, DutyMovement Source)>> VerifiedDutyMovements(Guid site, IDataProtectionProvider keys, Guid[] ids)
    {
        var rows = await EquipmentRows("""
            SELECT e.id,p.event_id,p.ciphertext FROM secpal.equipment_event e
            JOIN secpal.equipment_part p ON (p.tenant_id,p.site_id,p.event_id,p.kind)=
                (e.tenant_id,e.site_id,coalesce(e.batch_id,e.id),'proof')
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.id=ANY($3) AND e.state='accepted'
                AND NOT coalesce((e.document->>'historical')::boolean,false)
            """, r => MovementSource(site, r.GetGuid(0), r.GetGuid(1), r.GetFieldValue<byte[]>(2), keys), tenant, site, ids);
        return rows.OfType<(Guid Endpoint, DutyMovement Source)>().ToHashSet();
    }

    internal async Task<DutyInventory> WithDutyBookings(Guid site, DutyInventory stock, Guid[] books, bool offline, bool journal = false)
    {
        if (offline && journal && books.Length > 0)
        {
            var general = await EquipmentRows("""
                SELECT id FROM secpal.guard_book
                WHERE tenant_id=$1 AND site_id=$2 AND general AND archived_at IS NULL AND id=ANY($3)
                """, r => r.GetGuid(0), tenant, site, books);
            if (general is [var book]) stock = stock with { JournalBook = book };
        }
        var ids = stock.Units.SelectMany(u => new[] { u.Last, u.SealVersion }).OfType<Guid>().Distinct().ToArray();
        if (ids.Length == 0 || books.Length == 0) return stock;
        var sources = await EquipmentRows(offline
            ? "SELECT * FROM secpal.offline_duty_movements($1) WHERE book=ANY($2) ORDER BY movement"
            : "SELECT * FROM secpal.duty_movements($3,$4,$1) WHERE book=ANY($2) ORDER BY movement",
            r => new DutyBooking(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetGuid(3), r.GetGuid(4), GuardInput.Instant(r.GetDateTime(5))),
            offline ? [ids, books] : [ids, books, tenant, site]);
        var active = sources.Where(b => stock.Units.Any(b.Current)).ToArray();
        return active.Length == 0 ? stock : stock with { Bookings = active };
    }

    private async Task<bool> DutyStockAccess(Guid site) =>
        await CanChangeSiteAsync(site, ReadSites | ReadEquipment) && Allows(await GuardPermissionsAsync(site), ReadEquipment);
}
