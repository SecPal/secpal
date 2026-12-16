// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;

namespace SecPal.Tenants;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record StockInput(Guid Material, Guid Place, string Amount, Guid? Destination = null,
    string? Expected = null, Guid? Basis = null, Guid? Previous = null, Guid? Case = null);
internal sealed record StockLevel(Guid Place, string Balance, Guid? Last, Guid? Case = null,
    string? Counted = null, string? Expected = null, bool Stale = false, long? ReviewedThrough = null, Guid? Review = null);
internal sealed record StockRecord(Guid Id, string Kind, long At, StockInput Input, string Balance,
    string? DestinationBalance, bool Stale, Guid? Discrepancy, string Unit,
    Guid? Overlap = null, Guid? DestinationOverlap = null);
internal sealed record StockPlan(EquipmentItem Material, Custody Next, StockRecord Record);

internal static partial class Equipment
{
    internal static bool QuantityAction(string kind) => kind is "supply" or "consume" or "relocate" or "count" or "adjust" or "settle";

    // Wire values are plain decimal strings. The bounds leave space for
    // addition without rounding even at the projection limit (21 + 6 digits).
    private static bool Amount(string? value, out decimal amount)
    {
        amount = 0;
        if (value is not { Length: > 0 and <= 29 } || value.EndsWith('.')) return false;
        var digits = value.AsSpan(value[0] == '-' ? 1 : 0);
        var point = digits.IndexOf('.');
        return (point < 0 ? digits.Length : point) is >= 1 and <= 21
            && (point < 0 || digits.Length - point <= 7)
            && !digits.ContainsAnyExcept("0123456789.")
            && decimal.TryParse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint,
                CultureInfo.InvariantCulture, out amount);
    }

    private static string Exact(decimal value) => value.ToString("0.######", CultureInfo.InvariantCulture);

    internal static StockPlan? PlanStock(EquipmentView view, EquipmentItem item, Movement m, long first, long last)
    {
        if (m.Stock is not { } input || !m.Confirmed || m.Id == Guid.Empty || m.Id == m.Previous
            || m.Revision != item.Revision || view.Policy == null || m.Policy != view.Revision
            || (view.Permissions & (long)Required(m)) != (long)Required(m)
            || !Amount(input.Amount, out var quantity) || !view.Places.Any(p => p.Id == input.Place)
            || first > last || m.Late != m.Occurred.HasValue || m.Occurred is < 1 || m.Occurred > last
            || !Optional(m.Reason, 250) || m.Late && m.Reason == null) return null;
        var material = view.Items.SingleOrDefault(i => i.Id == input.Material && i.Details.Kind == "material");
        if (material?.Details.Unit is not { } unit || material.Details.DisposableSeal && quantity != decimal.Truncate(quantity)) return null;
        var seal = m.Kind == "seal";
        if (seal)
        {
            if (!material.Details.DisposableSeal || input.Amount != "1" || m.Seal?.Action is not ("apply" or "reseal")
                || !StandaloneSeal(view, item, m, last)) return null;
        }
        else if (!QuantityAction(m.Kind) || item != material || m.Previous != input.Previous ||
            m != new Movement(m.Id, m.Item, m.Revision, m.Policy, m.Previous, m.Kind, true,
                Reason: m.Reason, Occurred: m.Occurred, Late: m.Late, Stock: input)) return null;

        var levels = (material.Current.Levels ?? []).ToDictionary(l => l.Place);
        StockLevel Level(Guid place) => levels.GetValueOrDefault(place) ?? new(place, "0", null);
        var source = Level(input.Place);
        if (!Amount(source.Balance, out var balance)) throw new InvalidDataException();
        var count = m.Kind == "count";
        var settle = m.Kind == "settle";
        var correction = settle || m.Kind == "adjust";
        if (input.Previous == m.Id || input.Basis == m.Id
            || (m.Kind == "relocate") != input.Destination.HasValue
            || (count ? quantity < 0 : settle ? quantity != 0 : correction ? quantity == 0 : quantity <= 0)
            || (count || correction ? !Amount(input.Expected, out _) : input.Expected != null || input.Basis != null)
            || (correction ? input.Case != source.Case : input.Case != null)
            || correction && (m.Reason == null || m.Late || input.Basis != source.Last || source.Balance != input.Expected)
            || settle && (source.Case == null || balance < 0)) return null;

        // Receipts, consumption and transfers are deltas, even when another
        // device has moved stock. Counts describe the basis the operator saw.
        var stale = count && (input.Basis != source.Last || input.Expected != source.Balance || m.Late);
        var delta = m.Kind switch
        {
            "supply" or "adjust" => quantity,
            "count" or "settle" => 0,
            _ => -quantity
        };
        var after = balance + delta;
        var next = Exact(after);
        if (!Amount(next, out _)) return null;
        // An unseen delta may already have been included in a physical count
        // or adjustment. Preserve both originals and flag both affected bins.
        Guid? Overlap(StockLevel level) => !count && !correction && level.ReviewedThrough >= (m.Occurred ?? first)
            && (m.Late || input.Previous != material.Current.Last && input.Previous != level.Last) ? level.Review : null;
        var overlap = Overlap(source);
        var discrepancy = after < 0 || overlap != null || count && (stale || quantity != balance);
        var open = discrepancy ? source.Case ?? m.Id : correction ? null : source.Case;
        levels[input.Place] = new(input.Place, next, m.Id, open,
            count ? Exact(quantity) : correction ? null : source.Counted,
            count ? input.Expected : correction ? null : source.Expected,
            overlap != null || (count ? stale : !correction && source.Stale),
            count || correction ? Math.Max(source.ReviewedThrough ?? 0, m.Occurred ?? last) : source.ReviewedThrough,
            count || correction ? m.Id : source.Review);
        Guid? destinationOverlap = null;
        string? destination = null;
        if (input.Destination is Guid target)
        {
            if (target == input.Place || !view.Places.Any(p => p.Id == target)) return null;
            var other = Level(target);
            if (!Amount(other.Balance, out var there)) throw new InvalidDataException();
            destination = Exact(there + quantity);
            if (!Amount(destination, out _)) return null;
            destinationOverlap = Overlap(other);
            levels[target] = other with
            {
                Balance = destination, Last = m.Id,
                Case = destinationOverlap == null ? other.Case : other.Case ?? m.Id,
                Stale = destinationOverlap != null || other.Stale
            };
        }
        return new(material, material.Current with { Levels = levels.Values.OrderBy(l => l.Place).ToArray(), Last = m.Id },
            new(m.Id, m.Kind, m.Occurred ?? first, input, next, destination, stale, open, unit, overlap, destinationOverlap));
    }
}

internal sealed partial class TenantWork
{
    internal Task<StockRecord[]> StockHistory(Guid site, IDataProtectionProvider keys) =>
        EquipmentRows("""
            SELECT e.id,p.ciphertext FROM secpal.equipment_event e JOIN secpal.equipment_part p
              ON (p.tenant_id,p.site_id,p.event_id,p.kind)=(e.tenant_id,e.site_id,e.id,'movement')
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.material_id IS NOT NULL
            ORDER BY e.received DESC,e.id LIMIT 100
            """, r => DecodeStock(site, keys, r.GetGuid(0), r.GetFieldValue<byte[]>(1)), tenant, site);

    private StockRecord DecodeStock(Guid site, IDataProtectionProvider keys, Guid id, byte[] ciphertext)
    {
        using var part = JsonDocument.Parse(PartKey(keys, site, id, "movement").Unprotect(ciphertext));
        return part.RootElement.GetProperty("stock").Deserialize<StockRecord>(GuardInput.Json)!;
    }
}
