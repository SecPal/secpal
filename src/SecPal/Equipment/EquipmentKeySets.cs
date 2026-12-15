// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using SecPal.Work;
using Npgsql;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    // Do not archive people, rules or signatures here. A prior revision can
    // be reconstructed only while its independently managed rules still match.
    internal sealed record BeforeAssembly(Guid Item, Guid Revision, Guid Rule, Custody Current, Guid[]? Members);
    private sealed record Assembly(Guid Id, Guid Item, Guid PlaceId, long Starts, Guid[] Members,
        BeforeAssembly[] Before, long ForgetAfter);
    private sealed record ClosedAssembly(long Ends, long Expires);
    private sealed record Composition(Assembly Record, Guid? Operator, long? Ends);

    private const string CompositionQuery = """
        SELECT c.site_id,c.id,c.item_id,c.place_id,c.starts,c.registration,c.operator_proof,c.forget_after,
            c.ends,c.expires,c.retirement,
            ARRAY(SELECT k.key_id FROM secpal.equipment_component k
                WHERE (k.tenant_id,k.site_id,k.composition_id)=(c.tenant_id,c.site_id,c.id) ORDER BY k.key_id)
        FROM secpal.equipment_composition c WHERE c.tenant_id=$1
        """;

    private static Composition ReadComposition(NpgsqlDataReader r, IDataProtectionProvider keys, Guid org)
    {
        var site = r.GetGuid(0);
        var id = r.GetGuid(1);
        T Open<T>(int index, string part) => Decode<T>(Encoding.UTF8.GetString(
            EquipmentKey(keys, org, site, id, part).Unprotect(r.GetFieldValue<byte[]>(index))));
        var record = Open<Assembly>(5, "assembly");
        var closed = r.IsDBNull(8) ? null : Open<ClosedAssembly>(10, "separation");
        if (record.Id != id || record.Item != r.GetGuid(2) || record.PlaceId != r.GetGuid(3)
            || record.Starts != r.GetInt64(4) || !record.Members.SequenceEqual(r.GetFieldValue<Guid[]>(11))
            || record.ForgetAfter != new DateTimeOffset(r.GetDateTime(7)).ToUnixTimeMilliseconds()
            || closed != null && (closed.Ends != r.GetInt64(8)
                || closed.Expires != new DateTimeOffset(r.GetDateTime(9)).ToUnixTimeMilliseconds()))
            throw new CryptographicException("Unconfirmed key set");
        return new(record, r.IsDBNull(6) ? null : Open<Guid>(6, "assembler"), closed?.Ends);
    }

    private Task<Composition[]> Compositions(Guid site, IDataProtectionProvider keys, string filter, params object[] args) =>
        EquipmentRows(CompositionQuery + " AND c.site_id=$2 " + filter, r => ReadComposition(r, keys, tenant), [tenant, site, .. args]);

    private static Guid SetRevision(EquipmentItem set, Guid[] members, Dictionary<Guid, EquipmentItem> items) =>
        new(SHA256.HashData(Encoding.UTF8.GetBytes(Encode(new
        {
            set.RuleRevision,
            set.Current.Composition,
            members = members.Select(id => new { id, items[id].RuleRevision })
        }))).AsSpan(0, 16));

    private static EquipmentItem[] ProjectSets(EquipmentItem[] stock, Composition[] compositions)
    {
        var items = stock.ToDictionary(i => i.Id);
        var sets = compositions.ToDictionary(c => c.Record.Item, c => c.Record);
        var parents = sets.Values.SelectMany(s => s.Members.Select(k => (Key: k, Set: s))).ToDictionary(p => p.Key, p => p.Set);
        var absent = stock.SelectMany(i => i.Current.Absent ?? []).ToHashSet();
        foreach (var set in sets.Values)
            if (items[set.Item].Details.Kind != "keyset" || set.Members.Any(id => items[id].Details.Kind != "key"))
                throw new CryptographicException("Invalid key set identity");
        return stock.Select(item =>
        {
            var c = item.Current;
            var set = sets.GetValueOrDefault(item.Id);
            var parent = parents.GetValueOrDefault(item.Id);
            var record = set ?? parent;
            if (record?.Id != c.Composition || record != null && record.Starts != c.AssembledAt
                || (c.Status == "contained") != (parent != null)
                || c.Absent != null && c.Absent.Except(set?.Members ?? []).Any())
                throw new CryptographicException("Inconsistent key set custody");
            if (item.Details.Kind == "keyset")
            {
                var members = set?.Members ?? [];
                return item with { Members = members, Revision = SetRevision(item, members, items) };
            }
            if (parent == null)
                return item.Details.Kind == "key" && c.AssembledAt.HasValue
                    ? item with
                    {
                        Revision = new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(
                        Encode(new { item.RuleRevision, c.AssembledAt }))).AsSpan(0, 16))
                    }
                    : item;
            var missing = absent.Contains(item.Id);
            return item with
            {
                ContainedIn = parent.Item,
                Current = c with { Status = missing ? "missing" : "contained", Usable = false, Place = null }
            };
        }).ToArray();
    }

    private async Task<IResult> CompositionHistory(Guid site, IDataProtectionProvider keys, EquipmentItem item, long mask)
    {
        var rows = await Compositions(site, keys, """
            AND (c.item_id=$3 OR EXISTS (SELECT FROM secpal.equipment_component k
                WHERE (k.tenant_id,k.site_id,k.composition_id,k.key_id)=($1,$2,c.id,$3)))
            ORDER BY c.starts DESC LIMIT 100
            """, item.Id);
        return Results.Ok(rows.Select(c => new
        {
            c.Record.Id,
            c.Record.Item,
            c.Record.Starts,
            c.Ends,
            c.Record.Members,
            c.Record.PlaceId,
            operatorId = Allows(mask, EquipmentEvidence) ? c.Operator : null
        }));
    }

    private async Task SaveCustody(Guid site, IDataProtectionProvider keys, EquipmentItem item, Custody next)
    {
        var encoded = Encode(next);
        if (await EquipmentSql("""
            UPDATE secpal.equipment_item SET projection=$4::jsonb,latest=$5,protected_projection=$7 WHERE tenant_id=$1 AND site_id=$2 AND id=$3
                AND latest IS NOT DISTINCT FROM $6::uuid
            """, tenant, site, item.Id, encoded, PersonnelInput.Db(next.Last), PersonnelInput.Db(item.Current.Last),
            PartKey(keys, site, item.Id, "current").Protect(Encoding.UTF8.GetBytes(encoded))) != 1)
            throw new InvalidOperationException("Concurrent equipment custody change");
    }

    internal static bool FitsSetCapture(Guid[] members)
    {
        // Two copies cover both the list plus receipt text and the list
        // plus all missing IDs. Android may escape every base64 slash.
        // Allow 6 KiB for the assertion (including 1024 client-data bytes)
        // and capture metadata, 8 KiB for bounded text including its copy
        // in the declaration (<= 1133 UTF-16 units at 6 bytes), and 2 KiB
        // for movement field names, IDs, timestamps and fixed wording.
        const int raster = 2 * ((5120 + 2) / 3 * 4);
        return 2L * Encoding.UTF8.GetByteCount(Encode(members)) + raster + (6 + 8 + 2) * 1024
            <= OfflineUploads.PayloadLimit;
    }

    private async Task<IResult> Compose(Guid site, EquipmentView view, IDataProtectionProvider keys,
        EquipmentItem set, EquipmentChange input)
    {
        var stamp = (await EquipmentRows("SELECT statement_timestamp()", r => r.GetDateTime(0))).Single();
        if (!SecPal.Work.OfflineTiming.Reliable(stamp)) return GuardLocked();
        var at = new DateTimeOffset(stamp).ToUnixTimeMilliseconds();
        bool Present(Custody c) => c is { Status: "stored", Loan: null, Case: null, Incomplete: false, Usable: true }
            && c.Place == input.PlaceId && c.Latest < at;
        if (set.Members == null || set.Revision != input.Revision || !input.Confirmed || input.PlaceId is not Guid place
            || !Present(set.Current) || input.Members is not { } requested
            || view.Policy?.Categories is not { } days) return Changed();
        var attachedKeys = requested.ToHashSet();
        var members = attachedKeys.Order().ToArray();
        if (requested.Length != members.Length || members.SequenceEqual(set.Members)) return Changed();
        var items = view.Items.ToDictionary(i => i.Id);
        foreach (var key in members)
            if (!items.TryGetValue(key, out var item) || item.Details.Kind != "key"
                || item.ContainedIn != set.Id && (item.ContainedIn != null || !Present(item.Current))) return Changed();

        // Whole-site grant size depends on the roster and other stock.
        // Only this unit's movement must fit independently of either.
        if (!FitsSetCapture(members))
            return Results.UnprocessableEntity(new TenantDenial("equipment_capacity"));
        var id = Guid.NewGuid();
        var instant = DateTimeOffset.FromUnixTimeMilliseconds(at);
        var forget = instant.AddDays(days["person"]);
        var affected = set.Members.Union(members).ToArray();
        var before = affected.Append(set.Id).Select(k => items[k])
            .Select(i => new BeforeAssembly(i.Id, i.Revision, i.RuleRevision, i.Current, i.Members)).ToArray();
        var record = new Assembly(id, set.Id, place, at, members, before, forget.ToUnixTimeMilliseconds());
        byte[] Seal(Guid revision, string purpose, object value) =>
            PartKey(keys, site, revision, purpose).Protect(Encoding.UTF8.GetBytes(Encode(value)));
        if (set.Current.Composition is Guid old)
        {
            var expires = instant.AddDays(days["movement"]);
            if (await EquipmentSql("""
                UPDATE secpal.equipment_composition SET active=false,ends=$4,expires=$5,retirement=$6
                WHERE tenant_id=$1 AND site_id=$2 AND id=$3 AND active AND starts<$4
                """, tenant, site, old, at, expires.UtcDateTime,
                Seal(old, "separation", new ClosedAssembly(at, expires.ToUnixTimeMilliseconds()))) != 1) return Changed();
        }
        await EquipmentSql("""
            INSERT INTO secpal.equipment_composition(tenant_id,site_id,item_id,id,place_id,starts,registration,operator_proof,forget_after)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            """, tenant, site, set.Id, id, place, at, Seal(id, "assembly", record), Seal(id, "assembler", membershipId), forget.UtcDateTime);
        await EquipmentSql("""
            INSERT INTO secpal.equipment_component(tenant_id,site_id,item_id,composition_id,key_id)
                SELECT $1,$2,$3,$4,unnest($5::uuid[])
            """, tenant, site, set.Id, id, members);

        // Physical observation at the named place is the custody boundary.
        // No individual return events or additional loans are recorded.
        await SaveCustody(site, keys, set, set.Current with
        {
            Composition = id,
            AssembledAt = at,
            CompleteFrom = null,
            Earliest = at,
            Latest = at,
            Status = members.Length == 0 ? "unchecked" : "stored",
            Usable = members.Length != 0,
            Place = members.Length == 0 ? null : place,
            Condition = members.Length == 0 ? "unchecked" : set.Current.Condition
        });
        foreach (var key in affected)
        {
            var item = items[key];
            var attached = attachedKeys.Contains(key);
            var next = item.Current with
            {
                Composition = attached ? id : null,
                AssembledAt = at,
                Earliest = at,
                Latest = at,
                Status = attached ? "contained" : "stored",
                Place = attached ? null : place,
                Condition = set.Current.Condition == "damaged" ? "damaged" : item.Current.Condition,
                Usable = !attached
            };
            await SaveCustody(site, keys, item, next);
        }
        return Results.NoContent();
    }
}
