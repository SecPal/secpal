// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using SecPal.Identity;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private IDataProtector PartKey(IDataProtectionProvider keys, Guid site, Guid id, string kind) =>
        EquipmentKey(keys, tenant, site, id, kind);

    private static byte[] EquipmentDigest(byte[] nonce, string value) =>
        GuardIntegrity.RequestFingerprint(JsonSerializer.SerializeToElement(value), nonce);

    private async Task<(Guid Book, GuardTemplate Template)?> JournalTarget(Guid site)
    {
        var category = new Guid(0x5ec00000, 0x20, 0x40, new byte[8]);
        var template = (await GuardTemplatesAsync(site)).SingleOrDefault(t => t.CategoryId == category);
        if (template is not { Enabled: true, ConfidentialDefault: false, Form: { Fields.Length: 0, AttachmentsRequired: false } }) return null;
        await using var q = connection.Command("""
            SELECT id FROM secpal.guard_book WHERE tenant_id=$1 AND site_id=$2 AND general AND archived_at IS NULL
              AND secpal.guard_retention_days($1,$2,$3) IS NOT NULL
            """, tenant, site, category);
        return await q.ExecuteScalarAsync(cancellationToken) is Guid book ? (book, template) : null;
    }

    private async Task MapMovement(Guid site, Movement m, Guid entry, long at, Guid book, GuardTemplate template)
    {
        var occurrence = DateTimeOffset.FromUnixTimeMilliseconds(at);
        var version = Guid.NewGuid();
        var content = new GuardContent(m.Kind == "seal" ? "Plombennachweis" : "Bestandsbewegung", $"SecPal · {m.Kind} {m.Seal?.Action}".TrimEnd(), JsonSerializer.SerializeToElement(new { }));
        var stream = new GuardStream(entry, book, template.CategoryId, template.Version, actor, null, version, null, null, false, false,
            GuardInput.WithOffset(occurrence), content, template.Form);
        await EquipmentSql("""
            INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,
                creator_membership,occurred_at,last_event,last_change,last_received)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10)
            """, tenant, site, entry, book, template.CategoryId, template.Version, membershipId, occurrence.UtcDateTime, version, now);
        await AppendGuardEvidenceAsync(site, stream, version, [], "recorded", null, null, content, entry,
            JsonSerializer.SerializeToElement(new { entry }), [], equipment: true);
    }

    private async Task<IResult> BookLine(Guid site, EquipmentView view, IDataProtectionProvider keys, Movement m,
        OfflineGuardProvenance? offline, string body, EquipmentBatch? batch)
    {
        var item = view.Items.SingleOrDefault(i => i.Id == m.Item);
        if (item == null || view.Policy?.Categories is not { } days) return GuardUnavailable();
        var first = offline == null ? view.Now : DateTimeOffset.Parse(offline.CaptureEarliest).ToUnixTimeMilliseconds();
        var last = offline == null ? view.Now : DateTimeOffset.Parse(offline.CaptureLatest).ToUnixTimeMilliseconds();
        if (m.Emergency) view = view with { Blocked = await OwnExceptions(site, membershipId) };
        EquipmentLabel? binding = null;
        var hold = offline?.WithholdingReason;
        var issued = offline == null ? first : offline.Authority is { } authority
            ? DateTimeOffset.Parse(authority.IssuedAt).ToUnixTimeMilliseconds() : 0;
        if (m.Label is Guid labelId)
        {
            var candidate = (await Labels(site, keys, "AND item_id=$3 AND id=$4", item.Id, labelId)).SingleOrDefault()?.Label;
            // A preceding protected replacement on the same endpoint can
            // mint an operational label after grant issuance.
            var local = offline != null && candidate != null && candidate.Starts > issued && WorkEndpoint.HasValue
                && (await SealRows(site, keys, "AND item_id=$3 AND id=$4", item.Id, labelId))
                    .SingleOrDefault()?.Endpoint == WorkEndpoint;
            if (candidate == null || item.SealUncertain && item.Seal?.Label == labelId || !(local
                ? candidate.Starts <= first && (candidate.Ends == null || last < candidate.Ends)
                : candidate.Covers(item.Id, issued, first, last))
                || m.Occurred is long occurred && occurred < candidate.Starts
                || offline == null && candidate.Ends != null)
            {
                if (offline == null) return Changed();
                hold ??= "identification";
            }
            else binding = candidate;
        }
        Guid? composition = item.ContainedIn == null ? item.Current.Composition : null;
        var historical = false;
        MovementDecision? decision;
        var plan = await PlanSeal(site, keys, view, item, m, first, last, offline == null ? null : issued);
        if (offline == null && plan.Error != null)
            return plan.Error == "seal-conflict" ? Changed() : Results.UnprocessableEntity();
        hold ??= plan.Error;
        StockPlan? stock = null;
        if (m.Stock != null || Equipment.QuantityAction(m.Kind))
        {
            if (hold == null) stock = Equipment.PlanStock(view, item, m, first, last);
            if (stock == null)
            {
                if (offline == null) return Results.UnprocessableEntity();
                hold ??= "stock-conflict";
            }
        }
        if (m.Kind == "seal")
        {
            composition = null;
            historical = plan.Historical;
            decision = new(item.Current, hold);
        }
        else if (m.Stock != null || Equipment.QuantityAction(m.Kind))
            decision = new(stock?.Next ?? item.Current, hold);
        else if (offline == null) decision = Equipment.Decide(view, item, m, first, last);
        else (decision, composition, historical) = await ReconcileSet(site, keys, view, item, m, issued, first, last, hold);
        if (decision == null) return Results.UnprocessableEntity();
        if (decision.Hold == null && plan.Next is { } updated)
            await SaveSeal(site, keys, item, updated, first, days["movement"]);
        if (stock != null && m.Kind == "seal") await SaveCustody(site, keys, stock.Material, stock.Next);
        var sealId = decision.Hold == null ? plan.Reference : null;
        var scope = m.Members;
        var annotation = m.Kind is "correct" or "decline";
        if (m.Target is Guid target && annotation)
        {
            var source = (await EquipmentRows("""
                SELECT e.composition_id,p.ciphertext,e.state='withheld' AND NOT EXISTS (
                    SELECT FROM secpal.equipment_event d WHERE d.tenant_id=$1 AND d.site_id=$2
                      AND d.document->>'target'=$3::uuid::text AND d.document->>'kind'='decline' AND d.state='accepted')
                FROM secpal.equipment_event e LEFT JOIN secpal.equipment_part p
                ON (e.tenant_id,e.site_id,e.id,'person')=(p.tenant_id,p.site_id,p.event_id,p.kind)
                WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.id=$3 AND e.item_id=$4
                """, r => new
            {
                Composition = r.IsDBNull(0) ? (Guid?)null : r.GetGuid(0),
                Owner = r.IsDBNull(1) ? null : r.GetFieldValue<byte[]>(1),
                Pending = r.GetBoolean(2)
            }, tenant, site, target, m.Item)).SingleOrDefault();
            if (source == null || m.Kind == "decline" && !source.Pending
                || m.Kind == "correct" && (source.Owner == null || JsonSerializer.Deserialize<JsonElement>(
                    PartKey(keys, site, target, "person").Unprotect(source.Owner)).GetProperty("membershipId").GetGuid() != membershipId))
                return GuardUnavailable();
            // The referenced event determines the affected keys. Today's set
            // could contain different keys or have been separated entirely.
            composition = source.Composition;
            if (composition is Guid original)
                scope = (await Compositions(site, keys, "AND c.id=$3 AND c.item_id=$4", original, item.Id)).Single().Record.Members;
            else if (item.Members != null) scope = [];
        }
        var state = decision.Hold == null ? "accepted" : "withheld";
        var journal = state == "accepted" && view.Policy.Journal && batch?.Journaled != true ? Guid.NewGuid() : (Guid?)null;
        var mapping = journal != null ? await JournalTarget(site) : null;
        if (journal.HasValue && mapping == null) return Changed();
        var nonce = RandomNumberGenerator.GetBytes(32);
        var fingerprint = EquipmentDigest(nonce, body);
        var memberIds = m.Members?.ToHashSet();
        var root = batch?.Original.Id == m.Id;
        // A stock export can disclose the operational party, but it does not
        // grant access to the personnel directory's cross-site identifier.
        var employee = m.Personal && view.Parties.SingleOrDefault(p => p.Id == m.Person)?.Employee is Guid reference
            ? PartKey(keys, site, m.Id, "employee").Protect(reference.ToByteArray()) : null;
        var parts = new Dictionary<string, string>
        {
            ["person"] = m.Passkey == null
                ? Encode(new { membershipId, actor, m.Person, m.Visitor, m.Company, employee, decision.Recipient })
                : Encode(new { membershipId, actor, m.Person, employee, decision.Recipient, passkey = true }),
            ["movement"] = Encode(new
            {
                m.Id,
                m.Item,
                m.Kind,
                m.Previous,
                m.Target,
                m.Revision,
                m.Policy,
                m.Place,
                m.Source,
                stock = stock?.Record,
                m.Condition,
                m.Usable,
                m.Due,
                m.Personal,
                m.Emergency,
                m.Affiliation,
                m.Late,
                m.Occurred,
                m.Missing,
                m.Label,
                members = scope,
                m.Inspection,
                m.Absent,
                m.Quantity,
                m.Identity,
                m.CheckedCondition,
                m.Seal,
                sealCase = plan.PriorCase,
                sealHistorical = plan.Historical,
                sealAfter = decision.Hold == null ? plan.Next : null,
                composition,
                historical,
                binding,
                next = historical || annotation || m.Kind == "seal" || item.Details.Kind == "material" ? null : decision.Next
            }),
            ["proof"] = Encode(new
            {
                proposal = decision.Hold == null ? null : m.Stock,
                m.Confirmed,
                m.Reason,
                m.Purpose,
                WorkEndpoint,
                offline = batch == null || root ? offline : null,
                rules = decision.Hold == null && !annotation ? item.Rules : null,
                memberRules = decision.Hold == null && memberIds != null
                    ? view.Items.Where(i => memberIds.Contains(i.Id)).Select(i => new { i.Id, i.Rules }) : null,
                view.Policy
            })
        };
        if (m.Passkey is { } receipt && (batch == null || root))
            parts["signature"] = Encode(new
            {
                m.Id,
                m.Item,
                m.Members,
                method = "passkey-uv-v1",
                receipt.Declaration,
                receipt.Attempt,
                receipt.VerifiedAt,
                receipt.Challenge,
                receipt.AssertionDigest,
                // Preserve the original relationship even after reassignment. A
                // stock export must not disclose cross-site personnel identifiers.
                recipientBinding = PartKey(keys, site, m.Id, "receipt-recipient").Protect(Encode(receipt.Recipient))
            });
        if (m.Ink != null && (batch == null || root))
            parts["signature"] = Encode(new { m.Id, m.Item, m.Members, declaration = batch?.Original.Declaration ?? m.Declaration, m.Ink });
        // The signed envelope contains both recipient and (sometimes) ink. It cannot
        // outlive either. Keep the salted commitment independent of disclosure.
        var durations = new Dictionary<string, int>(days);
        durations["proof"] = Math.Min(days["person"], days["proof"]);
        if (offline != null)
        {
            if (m.Ink != null) durations["proof"] = Math.Min(durations["proof"], days["signature"]);
        }
        durations["signature"] = Math.Min(days["signature"], days["person"]);
        if (m.Passkey != null) durations["signature"] = Math.Min(durations["signature"], days["proof"]);
        var seals = parts.ToDictionary(x => x.Key, x => Convert.ToHexStringLower(EquipmentDigest(nonce, x.Value)));
        var accepted = decision.Hold == null ? (await EquipmentRows("SELECT statement_timestamp()", r => r.GetDateTime(0))).Single() : (DateTime?)null;
        if (offline != null && accepted is DateTime stamp && !SecPal.Work.OfflineTiming.Reliable(stamp)) return GuardLocked();
        var document = JsonSerializer.SerializeToElement(new
        {
            format = "secpal-equipment-v1",
            tenant,
            site,
            m.Item,
            m.Id,
            m.Kind,
            m.Previous,
            batch = batch?.Original.Id,
            batchCheckpoint = batch?.Checkpoint,
            scope = root ? batch!.Original.Additional!.Prepend(batch.Original).Select(l => new { l.Id, l.Item }) : null,
            m.Target,
            state,
            decision.Hold,
            material = stock?.Material.Id,
            sourcePlace = stock?.Record.Input.Place ?? (decision.Hold == null ? m.Source : null),
            targetPlace = stock?.Record.Input.Destination ?? (decision.Hold == null ? m.Place : null),
            labelId = binding?.Id,
            sealId,
            composition,
            m.Revision,
            historical,
            first = first.ToString(),
            last = last.ToString(),
            received = GuardInput.Instant(now),
            accepted = accepted.HasValue ? GuardInput.Instant(accepted.Value) : null,
            journal,
            seals,
            digest = Convert.ToHexStringLower(fingerprint)
        }, GuardInput.Json);
        var checkpoint = GuardIntegrity.Checkpoint(m.Id, 1, GuardIntegrity.RequestFingerprint(document, nonce), GuardIntegrity.Genesis);
        await EquipmentSql("""
            INSERT INTO secpal.equipment_event(tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint,journal,label_id,composition_id,seal_id,batch_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,$14)
            """, tenant, site, item.Id, m.Id, state, nonce, fingerprint, document.GetRawText(), checkpoint, PersonnelInput.Db(journal), PersonnelInput.Db(binding?.Id), PersonnelInput.Db(composition), PersonnelInput.Db(sealId), PersonnelInput.Db(batch?.Original.Id));
        if (root) batch!.Checkpoint = checkpoint;
        if (journal.HasValue && batch != null) batch.Journaled = true;
        foreach (var (kind, value) in parts)
            await EquipmentSql("""
                INSERT INTO secpal.equipment_part VALUES ($1,$2,$3,$4,$5,$6)
                """, tenant, site, m.Id, kind, PartKey(keys, site, m.Id, kind).Protect(Encoding.UTF8.GetBytes(value)), now.AddDays(durations[kind]));
        if (item.Current != decision.Next) await SaveCustody(site, keys, item, decision.Next);
        if (mapping is { } destination) await MapMovement(site, m, journal!.Value, m.Occurred ?? first, destination.Book, destination.Template);
        return Results.Ok(new GuardReceipt(m.Id, m.Id, state));
    }

    private async Task<IResult> EquipmentHistoryAsync(Guid site, EquipmentView view, IDataProtectionProvider keys, EquipmentChange input)
    {
        if (!Allows(view.Permissions, EquipmentHistory) || input.Id is not Guid id) return GuardUnavailable();
        if (input.Action == "seals")
        {
            var assignments = await SealRows(site, keys, "AND item_id=$3 ORDER BY starts DESC,id LIMIT 100", id);
            return Results.Ok(assignments.Select(a => new
            {
                a.State.Id,
                a.State.Number,
                a.State.Starts,
                a.Ends,
                a.State.Status,
                a.State.Kind
            }));
        }
        if (input.Action == "history" && input.Offset >= 0)
            return Results.Ok(await EquipmentRows("""
                SELECT id,received,CASE WHEN state='withheld' AND EXISTS (SELECT FROM secpal.equipment_event d
                    WHERE d.tenant_id=$1 AND d.site_id=$2 AND d.document->>'target'=e.id::text AND d.document->>'kind'='decline' AND d.state='accepted')
                    THEN 'declined' ELSE state END,document->>'kind',document->>'hold',coalesce(journal,(SELECT j.journal FROM secpal.equipment_event j
                        WHERE (j.tenant_id,j.site_id,j.batch_id)=($1,$2,e.batch_id) AND j.journal IS NOT NULL)),item_id,
                    coalesce((document->>'historical')::boolean,false),batch_id,
                    (SELECT p.ciphertext FROM secpal.equipment_part p WHERE e.material_id IS NOT NULL AND
                      (p.tenant_id,p.site_id,p.event_id,p.kind)=($1,$2,e.id,'movement'))
                    FROM secpal.equipment_event e
                WHERE tenant_id=$1 AND site_id=$2 AND (item_id=$3 OR material_id=$3 OR EXISTS (
                    SELECT FROM secpal.equipment_component k WHERE (k.tenant_id,k.site_id,k.key_id)=($1,$2,$3)
                    AND k.item_id=e.item_id AND k.composition_id=e.composition_id))
                ORDER BY (state='withheld' AND NOT EXISTS (SELECT FROM secpal.equipment_event d
                    WHERE d.tenant_id=$1 AND d.site_id=$2 AND d.document->>'target'=e.id::text
                        AND d.document->>'kind'='decline' AND d.state='accepted')) DESC,received DESC,id LIMIT 100 OFFSET $4
                """, r => new
            {
                id = r.GetGuid(0),
                stock = r.IsDBNull(9) ? null : DecodeStock(site, keys, r.GetGuid(0), r.GetFieldValue<byte[]>(9)),
                item = r.GetGuid(6),
                historical = r.GetBoolean(7),
                batch = r.IsDBNull(8) ? (Guid?)null : r.GetGuid(8),
                received = r.GetDateTime(1),
                state = r.GetString(2),
                kind = r.GetString(3),
                reason = r.IsDBNull(4) ? null : r.GetString(4),
                journal = r.IsDBNull(5) ? null : r.GetGuid(5).ToString()
            }, tenant, site, id, input.Offset));
        if (!Allows(view.Permissions, EquipmentEvidence) || input.Action == "export" && !Allows(view.Permissions, EquipmentExport)
            || !GuardCriticalHardwareVerified) return GuardUnavailable();
        var row = await EquipmentEvidenceAsync(site, id, keys);
        if (row == null) return GuardUnavailable();
        var batch = row.Document.TryGetProperty("batch", out var b) && b.ValueKind == JsonValueKind.String ? b.GetGuid() : (Guid?)null;
        var shared = batch is Guid first && first != id ? await EquipmentEvidenceAsync(site, first, keys, true) : null;
        if (batch != null && batch != id && (shared == null || !BoundToBatch(row.Document, shared.Document, shared.Checkpoint)))
            return GuardLocked();
        if (input.Action == "export")
            return Results.Ok(new { row.Document, row.Nonce, row.Checkpoint, row.Parts, shared });
        // The operational viewer receives no export package or offline credentials.
        JsonElement? Field(string kind, string field)
        {
            var source = kind == "signature" ? shared ?? row : row;
            var part = source.Parts.SingleOrDefault(p => p.Kind == kind);
            return part != null && JsonSerializer.Deserialize<JsonElement>(part.Value).TryGetProperty(field, out var value)
                ? value : null;
        }
        return Results.Ok(new
        {
            batch,
            scope = batch == null ? (JsonElement?)null : (shared ?? row).Document.GetProperty("scope"),
            kind = Field("movement", "kind"),
            proposal = Field("proof", "proposal"),
            condition = Field("movement", "next") is { ValueKind: JsonValueKind.Object } next
                ? next.GetProperty("condition") : Field("movement", "condition"),
            usable = Field("movement", "next") is { ValueKind: JsonValueKind.Object } result
                ? result.GetProperty("usable") : Field("movement", "usable"),
            personal = Field("movement", "personal"),
            recipient = Field("person", "recipient"),
            operatorId = Field("person", "membershipId"),
            purpose = Field("proof", "purpose"),
            reason = Field("proof", "reason"),
            missing = Field("movement", "missing"),
            stock = Field("movement", "stock"),
            source = Field("movement", "source"),
            place = Field("movement", "place"),
            seal = Field("movement", "seal"),
            sealCase = Field("movement", "sealCase"),
            sealHistorical = Field("movement", "sealHistorical"),
            occurred = Field("movement", "occurred") is { ValueKind: JsonValueKind.Number } occurred
                ? occurred.GetInt64() : long.Parse(row.Document.GetProperty("first").GetString()!),
            latest = long.Parse(row.Document.GetProperty("last").GetString()!),
            quantity = Field("movement", "quantity"),
            identity = Field("movement", "identity"),
            checkedCondition = Field("movement", "checkedCondition"),
            members = Field("movement", "members") ?? (shared == null ? Field("signature", "members") : null),
            inspection = Field("movement", "inspection"),
            absent = Field("movement", "absent"),
            method = Field("signature", "method"),
            declaration = Field("signature", "declaration"),
            ink = Field("signature", "ink")
        });
    }

    private sealed record EquipmentPart(string Kind, string Value, DateTime Expires);
    private sealed record EquipmentPackage(JsonElement Document, byte[] Nonce, byte[] Checkpoint, EquipmentPart[] Parts);

    private static bool BoundToBatch(JsonElement line, JsonElement root, byte[] checkpoint) =>
        line.GetProperty("batchCheckpoint").GetBytesFromBase64().SequenceEqual(checkpoint)
        && line.GetProperty("batch").GetGuid() == root.GetProperty("id").GetGuid()
        && root.GetProperty("batch").GetGuid() == root.GetProperty("id").GetGuid()
        && root.GetProperty("scope").EnumerateArray().Any(l => l.GetProperty("id").GetGuid() == line.GetProperty("id").GetGuid()
            && l.GetProperty("item").GetGuid() == line.GetProperty("item").GetGuid());

    private async Task<EquipmentPackage?> EquipmentEvidenceAsync(Guid site, Guid id, IDataProtectionProvider keys, bool shared = false)
    {
        var row = (await EquipmentRows("""
            SELECT nonce,document,checkpoint FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND id=$3
            """, r => (Nonce: r.GetFieldValue<byte[]>(0), Document: r.GetFieldValue<JsonElement>(1), Checkpoint: r.GetFieldValue<byte[]>(2)),
            tenant, site, id)).SingleOrDefault();
        if (row.Nonce == null) return null;
        if (row.Document.GetProperty("tenant").GetGuid() != tenant || row.Document.GetProperty("site").GetGuid() != site
            || row.Document.GetProperty("id").GetGuid() != id
            || !GuardIntegrity.Checkpoint(id, 1, GuardIntegrity.RequestFingerprint(row.Document, row.Nonce), GuardIntegrity.Genesis)
                .SequenceEqual(row.Checkpoint)) throw new CryptographicException("Equipment checkpoint mismatch");
        var parts = await EquipmentRows("""
            SELECT kind,ciphertext,expires FROM secpal.equipment_part WHERE tenant_id=$1 AND site_id=$2 AND event_id=$3
              AND (NOT $4 OR kind IN ('signature','proof'))
            """, r =>
        {
            var kind = r.GetString(0);
            var value = Encoding.UTF8.GetString(PartKey(keys, site, id, kind).Unprotect(r.GetFieldValue<byte[]>(1)));
            if (Convert.ToHexStringLower(EquipmentDigest(row.Nonce, value)) != row.Document.GetProperty("seals").GetProperty(kind).GetString())
                throw new CryptographicException();
            return new EquipmentPart(kind, value, r.GetDateTime(2));
        }, tenant, site, id, shared);
        return new(row.Document, row.Nonce, row.Checkpoint, parts);
    }
}
