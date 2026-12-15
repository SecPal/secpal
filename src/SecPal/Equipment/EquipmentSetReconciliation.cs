// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.DataProtection;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    // Match the exact unit available to the original operator. Do not select
    // a composition by intake time, by label or just by today's list of IDs.
    internal static MovementDecision? HistoricalDecision(EquipmentView view, EquipmentItem item,
        Movement m, BeforeAssembly[] before, long boundary, long issued, long first, long last)
    {
        var old = before.SingleOrDefault(i => i.Item == item.Id);
        if (old == null || old.Current.Status != "stored" || old.Current.AssembledAt > issued
            || old.Revision != m.Revision || old.Rule != item.RuleRevision || issued > first || last >= boundary
            || m.Emergency || m.Kind is not ("issue" or "return" or "found" or "observe" or "discrepancy")) return null;
        var prior = item with { Revision = old.Revision, Members = old.Members, ContainedIn = null, Current = old.Current };
        var original = view.Items.ToDictionary(i => i.Id);
        foreach (var id in old.Members ?? [])
        {
            if (!original.TryGetValue(id, out var key) || key.RuleRevision != before.Single(i => i.Item == id).Rule)
                return null;
            original[id] = key with { ContainedIn = item.Id };
        }
        var decision = Equipment.Decide(view with { Items = original.Values.ToArray() }, prior, m, first, last);
        // The later physical assembly already established custody. Preserve
        // the earlier evidence without opening a loan or inventing a return.
        return decision is { Hold: null } ? decision with { Next = item.Current } : null;
    }

    private async Task<(MovementDecision Decision, Guid? Composition, bool Historical)> ReconcileSet(
        Guid site, IDataProtectionProvider keys, EquipmentView view, EquipmentItem item, Movement m,
        long issued, long first, long last, string? hold)
    {
        if (item.ContainedIn == null && (item.Current.AssembledAt == null || item.Current.AssembledAt <= issued))
            return (Equipment.Reconcile(view, item, m, first, last, hold), item.Current.Composition, false);

        var changes = await Compositions(site, keys, """
            AND c.starts > $4 AND (c.item_id=$3 OR EXISTS (SELECT FROM secpal.equipment_component k
                WHERE (k.tenant_id,k.site_id,k.composition_id,k.key_id)=($1,$2,c.id,$3)))
            ORDER BY c.starts LIMIT 1
            """, item.Id, issued);
        var change = changes.SingleOrDefault()?.Record;
        var before = change?.Before.SingleOrDefault(i => i.Item == item.Id);
        var composition = before?.Members == null ? null : before.Current.Composition;
        if (composition is Guid prior && (await Compositions(site, keys, "AND c.id=$3 AND c.item_id=$4", prior, item.Id)).Length != 1)
        {
            composition = null;
            hold ??= "composition";
        }
        if (change != null && hold == null && HistoricalDecision(view, item, m, change.Before, change.Starts,
            issued, first, last) is { } settled)
            return (settled, composition, true);

        // A genuine disagreement can involve several present units. Only
        // affect the original keys and their current custodians. Preserve
        // active loans, even when the reported operation was a return.
        var through = hold == "capture-time" ? view.Now : last;
        var byId = view.Items.ToDictionary(i => i.Id);
        var next = item.Current;
        if (m.Confirmed && (m.Kind is "issue" or "observe" or "discrepancy" || m.Inspection == "incomplete"))
        {
            var affected = (before?.Members ?? m.Members ?? []).Append(item.Id)
                .Where(id => id == item.Id || byId.TryGetValue(id, out var key) && key.Details.Kind == "key")
                .Select(id => byId[id].ContainedIn ?? id).Distinct();
            foreach (var id in affected)
            {
                var current = byId[id];
                if (current.Current.AssembledAt > through || current.Current.Earliest > through
                    && current.Current.Status == "stored") continue;
                var uncertain = Equipment.Uncertain(current.Current, m.Id, through);
                if (id == item.Id) next = uncertain;
                else await SaveCustody(site, keys, current, uncertain);
            }
        }
        return (new(next, hold ?? "composition"), composition, false);
    }
}
