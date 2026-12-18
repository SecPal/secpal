// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record EquipmentChange(string Action, Place? Place = null, Party? Party = null, Individual? Item = null,
    Guid? Id = null, Guid? Revision = null, IssueRule? Rule = null, Emergency? Emergency = null, EquipmentPolicy? Policy = null,
    string? Reason = null, long? Until = null, LabelInput? Label = null, Guid? Retire = null,
    Guid[]? Members = null, Guid? PlaceId = null, bool Confirmed = false, int Offset = 0);

internal static partial class TenantEndpoints
{
    internal static void MapEquipment(RouteGroupBuilder read, RouteGroupBuilder write, GuardWork run, bool browser)
    {
        read.MapGet("/equipment", (HttpContext http, [Microsoft.AspNetCore.Mvc.FromServices] TenantStore store,
            Guid membershipId, Guid site, [Microsoft.AspNetCore.Mvc.FromServices] IDataProtectionProvider keys) =>
            run(http, store, membershipId, w => w.EquipmentAsync(site, keys, null, null, browser))).Produces<EquipmentView>();
        write.MapPost("/equipment", (HttpContext http, [Microsoft.AspNetCore.Mvc.FromServices] TenantStore store,
            Guid membershipId, Guid site, [Microsoft.AspNetCore.Mvc.FromServices] IDataProtectionProvider keys, Movement movement) =>
            run(http, store, membershipId, w => w.EquipmentAsync(site, keys, movement, null, browser))).Produces<GuardReceipt>();
        write.MapPost("/equipment-receipt", (HttpContext http, [Microsoft.AspNetCore.Mvc.FromServices] TenantStore store,
            Guid membershipId, Guid site, [Microsoft.AspNetCore.Mvc.FromServices] IDataProtectionProvider keys,
            [Microsoft.AspNetCore.Mvc.FromServices] Passkeys passkeys,
            [Microsoft.AspNetCore.Mvc.FromServices] Microsoft.Extensions.Caching.Memory.IMemoryCache attempts, ReceiptInput input) =>
            run(http, store, membershipId, w => w.ConfirmEquipment(site, keys, passkeys, attempts, input,
                !browser && http.Request.Headers["SecPal-Receipt-Selection"] == "1")));
        if (browser)
            write.MapPost("/equipment-admin", (HttpContext http, [Microsoft.AspNetCore.Mvc.FromServices] TenantStore store,
                Guid membershipId, Guid site, [Microsoft.AspNetCore.Mvc.FromServices] IDataProtectionProvider keys, EquipmentChange input) =>
                run(http, store, membershipId, w => w.EquipmentAsync(site, keys, null, input, true)));
    }
}

internal sealed partial class TenantWork
{
    private static string Encode<T>(T value) => JsonSerializer.Serialize(value, GuardInput.Json);
    private static T Decode<T>(string value) => JsonSerializer.Deserialize<T>(value, GuardInput.Json)!;

    private async Task<int> EquipmentSql(string sql, params object[] args)
    {
        await using var q = connection.Command(sql, args);
        return await q.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<T[]> EquipmentRows<T>(string sql, Func<NpgsqlDataReader, T> read, params object[] args)
    {
        await using var q = connection.Command(sql, args);
        return await TenantStore.ReadAsync(q, read, cancellationToken);
    }

    internal Task<Guid[]> OwnExceptions(Guid site, Guid member) =>
        EquipmentRows("SELECT id FROM secpal.equipment_item WHERE tenant_id=$1 AND site_id=$2 AND approved_by=$3",
            r => r.GetGuid(0), tenant, site, member);

    private static EquipmentItem[] RestrictExceptions(EquipmentItem[] items, Guid[] blocked)
    {
        var excluded = blocked.ToHashSet();
        return items.Select(i => excluded.Contains(i.Id) ? i with { Rules = i.Rules with { Emergency = null } } : i).ToArray();
    }

    internal async Task<EquipmentView> EquipmentSnapshot(Guid site, long mask, IDataProtectionProvider keys, bool browser = false, bool processing = false, bool managingLabels = false)
    {
        await EquipmentSql("""
            SELECT set_config('secpal.equipment_tenant',$1,true),set_config('secpal.equipment_site',$2,true)
            """, tenant.ToString(), site.ToString());
        var config = (await EquipmentRows("""
            SELECT secpal.equipment_zone($1,$2),s.settings::text,l.settings::text,l.revision
            FROM (VALUES(1)) dummy(n) LEFT JOIN secpal.equipment_standard s ON s.tenant_id=$1
            LEFT JOIN secpal.equipment_policy l ON l.tenant_id=$1 AND l.site_id=$2
            """, r => (Zone: r.GetString(0), Standard: r.IsDBNull(1) ? null : Decode<EquipmentPolicy>(r.GetString(1)),
            Local: r.IsDBNull(2) ? null : Decode<EquipmentPolicy>(r.GetString(2)), Revision: r.IsDBNull(3) ? Guid.Empty : r.GetGuid(3)), tenant, site)).Single();
        var policy = config.Standard?.Effective(config.Local);
        var places = await EquipmentRows("SELECT id,name,control FROM secpal.equipment_place WHERE tenant_id=$1 AND site_id=$2 ORDER BY name,id",
            r => new Place(r.GetGuid(0), r.GetString(1), r.GetString(2)), tenant, site);
        var parties = await EquipmentRows("SELECT id,name,kind,employee_id FROM secpal.equipment_party WHERE tenant_id=$1 AND site_id=$2 ORDER BY name,id",
            r => new Party(r.GetGuid(0), r.GetString(1), r.GetString(2), processing && !r.IsDBNull(3) ? r.GetGuid(3) : null), tenant, site);
        var items = await EquipmentRows("""
            SELECT i.id,i.details::text,i.revision,i.rules::text,i.projection::text,p.event_id,p.ciphertext,i.protected_projection
            FROM secpal.equipment_item i LEFT JOIN secpal.equipment_part p ON
              (p.tenant_id,p.site_id,p.event_id,p.kind)=(i.tenant_id,i.site_id,(i.projection->>'loan')::uuid,'person')
            WHERE i.tenant_id=$1 AND i.site_id=$2 ORDER BY i.details->>'name',i.id
            """, r =>
        {
            var custody = Decode<Custody>(r.GetString(4));
            VerifyProjection(keys, tenant, site, r.GetGuid(0), custody, r.IsDBNull(7) ? null : r.GetFieldValue<byte[]>(7));
            if (custody.Loan.HasValue && r.IsDBNull(5)) throw new CryptographicException("Missing open custody");
            var details = Decode<Individual>(r.GetString(1));
            if (!browser || !Allows(mask, ManageEquipment))
                details = details with { Owner = "", ManagedBy = "" };
            return new EquipmentItem(r.GetGuid(0), details, r.GetGuid(2), Decode<IssueRule>(r.GetString(3)),
            custody, r.IsDBNull(5) ? null : JsonSerializer.Deserialize<JsonElement>(
                PartKey(keys, site, r.GetGuid(5), "person").Unprotect(r.GetFieldValue<byte[]>(6))).GetProperty("recipient").GetString());
        }, tenant, site);
        items = ProjectSets(items, await Compositions(site, keys, "AND c.active"));
        var seals = (await SealRows(site, keys, "AND ends IS NULL")).ToDictionary(s => s.Item, s => s.State);
        var disputed = (await EquipmentRows("""
            SELECT DISTINCT e.item_id FROM secpal.equipment_event e WHERE e.tenant_id=$1 AND e.site_id=$2
                AND e.state='withheld' AND e.document->>'hold'='seal-conflict'
                AND NOT EXISTS (SELECT FROM secpal.equipment_event d WHERE d.tenant_id=$1 AND d.site_id=$2
                    AND d.document->>'target'=e.id::text AND d.document->>'kind'='decline' AND d.state='accepted')
            """, r => r.GetGuid(0), tenant, site)).ToHashSet();
        if (seals.Count > 0 || disputed.Count > 0)
            items = items.Select(i => i with { Seal = seals.GetValueOrDefault(i.Id), SealUncertain = disputed.Contains(i.Id) }).ToArray();
        if (membershipId != Guid.Empty && !processing && !browser)
            items = RestrictExceptions(items, await OwnExceptions(site, membershipId));
        var labels = processing ? [] : (await Labels(site, keys, "AND ends IS NULL ORDER BY id")).Select(a => a.Label).ToArray();
        if (!processing && disputed.Count > 0)
            labels = labels.Where(l => !disputed.Contains(l.Item) || seals.GetValueOrDefault(l.Item)?.Label != l.Id).ToArray();
        var admin = browser && Allows(mask, EquipmentRetention);
        var rules = browser && (mask & (long)(ManageEquipmentRules | ApproveEquipmentException)) != 0;
        var revision = new Guid(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { config.Revision, policy })).AsSpan(0, 16));
        return new(BaseRights(mask), new DateTimeOffset(now).ToUnixTimeMilliseconds(), config.Zone, revision,
            admin || processing || managingLabels ? policy : policy is null ? null : new(policy.Receipt, null, null, "", policy.Journal, policy.Checks ?? []), places,
            rules || Allows(mask, IssueEquipment) ? parties : [], items, admin ? config.Standard : null, admin ? config.Local : null,
            LabelScope: site, Labels: labels, StockEnabled: true);
    }

    internal async Task<IResult> EquipmentAsync(Guid site, IDataProtectionProvider keys, Movement? m, EquipmentChange? input, bool browser)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadEquipment)) return GuardUnavailable();
        var mask = await GuardPermissionsAsync(site);
        if (!Allows(mask, ReadEquipment) || !await GuardAdmittedAsync()) return GuardUnavailable();
        if (input?.Action is "label" or "compose" && !Allows(mask, ManageEquipment)
            || input?.Action is "labels" or "compositions" && !Allows(mask, EquipmentHistory)) return GuardUnavailable();
        var view = await EquipmentSnapshot(site, mask, keys, browser, m != null, input?.Action is "label" or "compose");
        if (m != null) return await BookEquipment(site, view, keys, m, null);
        if (input == null)
        {
            if ((mask & (long)(IssueEquipment | ManageEquipmentRules | ApproveEquipmentException)) == 0)
                view = view with { Items = view.Items.Select(i => i with { Rules = IssueRule.Closed }).ToArray() };
            return Results.Ok(view with
            {
                Blocked = await OwnExceptions(site, membershipId),
                History = Allows(mask, EquipmentHistory) ? await StockHistory(site, keys) : null
            });
        }
        if (!browser) return GuardUnavailable();
        if (input.Action == "personal" && input.Id is Guid employee) return await PersonalEquipment(site, view, keys, employee);
        if (input.Action is "history" or "proof" or "export" or "seals") return await EquipmentHistoryAsync(site, view, keys, input);
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        var item = view.Items.SingleOrDefault(i => i.Id == input.Id);
        if (item?.Details.Kind is "place" or "material" && input.Action is "rule" or "exception" or "label") return GuardUnavailable();
        var id = Guid.NewGuid();
        switch (input.Action)
        {
            case "compose" when item != null && Allows(mask, ManageEquipment):
                return await Compose(site, view, keys, item, input);
            case "compositions" when item != null && Allows(mask, EquipmentHistory):
                return await CompositionHistory(site, keys, item, mask);
            case "labels" when item != null && Allows(mask, EquipmentHistory):
                var history = await Labels(site, keys, "AND item_id=$3 ORDER BY starts DESC,id", item.Id);
                return Results.Ok(history.Select(a => new
                {
                    a.Label,
                    a.Replacement,
                    registeredBy = Allows(mask, EquipmentEvidence) ? a.RegisteredBy : (Guid?)null,
                    retiredBy = Allows(mask, EquipmentEvidence) ? a.RetiredBy : null
                }));
            case "label" when item != null && Allows(mask, ManageEquipment) && view.Policy != null:
                return await ChangeLabel(site, view, keys, item, input);
            case "standard" when Allows(Permissions, EquipmentRetention) && input.Policy is { } standard && standard.Valid(true):
                await EquipmentSql("""
                    INSERT INTO secpal.equipment_standard VALUES ($1,$2::jsonb)
                    ON CONFLICT(tenant_id) DO UPDATE SET settings=excluded.settings
                    """, tenant, Encode(standard with { Journal = false }));
                break;
            case "local" when Allows(mask, EquipmentRetention) && input.Policy is { } local && local.Valid(false):
                if (view.Standard?.Effective(local) == null) return Changed();
                if (local.Journal && (!Allows(mask, ManageGuardBooks) || await JournalTarget(site) is null)) return GuardUnavailable();
                await EquipmentSql("""
                    INSERT INTO secpal.equipment_policy(tenant_id,site_id,revision,settings) VALUES ($1,$2,$3,$4::jsonb)
                    ON CONFLICT(tenant_id,site_id) DO UPDATE SET settings=excluded.settings,revision=excluded.revision,configured_at=statement_timestamp()
                    """, tenant, site, id, Encode(local));
                break;
            case "place" when Allows(mask, ManageEquipment) && input.Place is { Control: "shared" or "exclusive" or "partial" } place
                && Equipment.Valid(place.Name):
                if (await EquipmentSql("INSERT INTO secpal.equipment_place VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                    tenant, site, id, place.Name, place.Control) != 1) return Changed();
                await EquipmentSql("""
                    INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
                    VALUES ($1,$2,$3,$3,$4::jsonb,$5,$6::jsonb,$7::jsonb)
                    """, tenant, site, id, Encode(new Individual(place.Name, "place", id, "", "", null, null, null)),
                    Guid.NewGuid(), Encode(IssueRule.Closed), Encode(new Custody()));
                break;
            case "party" when Allows(mask, ManageEquipmentRules) && input.Party is { } party:
                var name = party.Name;
                if (party.Kind == "employee" && party.Employee != null && Allows(Permissions, ReadPersonnel))
                {
                    name = (await EquipmentRows("SELECT given_name || ' ' || family_name FROM secpal.employee WHERE tenant_id=$1 AND id=$2",
                        r => r.GetString(0), tenant, party.Employee.Value)).SingleOrDefault();
                }
                else if (party.Employee != null || party.Kind is not ("company" or "person")) return GuardUnavailable();
                if (name == null || !Equipment.Valid(name) || await EquipmentSql("""
                    INSERT INTO secpal.equipment_party VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING
                    """, tenant, site, id, party.Kind, PersonnelInput.Db(party.Employee), name) != 1) return Changed();
                break;
            case "forget" when Allows(mask, ManageEquipmentRules) && input.Id.HasValue:
                if (view.Items.Any(i => i.Rules.Emergency?.Recipient.Party == input.Id || i.Rules.Allowed.Any(a => a.Party == input.Id)))
                    return Changed();
                await EquipmentSql("DELETE FROM secpal.equipment_party WHERE tenant_id=$1 AND site_id=$2 AND id=$3", tenant, site, input.Id.Value);
                break;
            case "item" when Allows(mask, ManageEquipment) && input.Item is { Kind: "key" or "radio" or "keyset" or "equipment" or "material" } d
                && view.Places.Any(p => p.Id == d.Home) && Equipment.Valid(d.Name) && Equipment.Optional(d.Owner) && Equipment.Optional(d.ManagedBy)
                && (d.Kind == "material" ? Equipment.Valid(d.Unit, 40) && (!d.DisposableSeal || d.Unit == "seal") : d.Unit == null && !d.DisposableSeal)
                && Equipment.Optional(d.Serial) && Equipment.Optional(d.Inventory) && Equipment.Optional(d.Mark):
                await EquipmentSql("""
                    INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
                    VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7::jsonb,$8::jsonb)
                    """, tenant, site, id, d.Home, Encode(d), Guid.NewGuid(), Encode(IssueRule.Closed), Encode(new Custody()));
                break;
            case "rule" or "exception" when item != null && item.Revision == input.Revision:
                var rule = input.Action == "rule" && Allows(mask, ManageEquipmentRules) && input.Rule is { } change
                    ? change with { Emergency = item.Rules.Emergency }
                    : input.Action == "exception" && Allows(mask, ApproveEquipmentException)
                        ? item.Rules with { Emergency = input.Emergency is { } e ? e with { Approval = id } : null } : null;
                if (rule == null || !rule.Valid(view.Parties)) return GuardUnavailable();
                await EquipmentSql("UPDATE secpal.equipment_item SET rules=$4::jsonb,revision=$5, approved_by=CASE WHEN $6 THEN $7::uuid ELSE approved_by END WHERE tenant_id=$1 AND site_id=$2 AND id=$3",
                    tenant, site, item.Id, Encode(rule), id, input.Action == "exception", PersonnelInput.Db(rule.Emergency == null ? (Guid?)null : membershipId));
                break;
            case "hold" when Allows(mask, EquipmentRetention) && input.Id.HasValue && Equipment.Valid(input.Reason, 250)
                && input.Until is >= 0 and <= 253402300799999:
                if (await EquipmentSql("""
                    INSERT INTO secpal.equipment_hold(tenant_id,site_id,event_id,member_id,reason,until_at)
                    SELECT tenant_id,site_id,id,$4,$5,$6 FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND id=$3
                    """, tenant, site, input.Id.Value, membershipId, input.Reason!, DateTimeOffset.FromUnixTimeMilliseconds(input.Until.Value).UtcDateTime) != 1)
                    return GuardUnavailable();
                break;
            default: return GuardUnavailable();
        }
        return Results.NoContent();
    }
}
