// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private static IDataProtector EquipmentKey(IDataProtectionProvider keys, Guid org, Guid site, Guid id, string kind) =>
        keys.CreateProtector("SecPal.Equipment.v1", org.ToString(), site.ToString(), id.ToString(), kind);

    private static void VerifyProjection(IDataProtectionProvider keys, Guid org, Guid site, Guid item,
        Custody custody, byte[]? protectedProjection)
    {
        if (protectedProjection == null ? custody != new Custody()
            : EquipmentKey(keys, org, site, item, "current").Unprotect(protectedProjection).AsSpan()
                .SequenceEqual(Encoding.UTF8.GetBytes(Encode(custody))) == false)
            throw new CryptographicException("Unconfirmed equipment projection");
    }

    private static async Task VerifyBatches(NpgsqlConnection db, Guid org)
    {
        // A group can outlive individual disclosures and even spent events.
        // Verify all surviving checkpoints, including a root with no parts.
        await using var q = db.Command("""
            SELECT e.site_id,e.id,e.item_id,e.nonce,e.document,e.checkpoint,e.batch_id,
                NOT EXISTS (SELECT FROM jsonb_array_elements(NULLIF(e.document->'scope','null')) l
                    WHERE NOT EXISTS (SELECT FROM secpal.equipment_event c
                        WHERE (c.tenant_id,c.site_id,c.batch_id,c.id,c.item_id)=
                        ($1,e.site_id,e.id,(l->>'id')::uuid,(l->>'item')::uuid))
                    AND NOT EXISTS (SELECT FROM secpal.equipment_spent s
                        WHERE (s.tenant_id,s.site_id,s.token)=($1,e.site_id,sha256(uuid_send((l->>'id')::uuid)))))
            FROM secpal.equipment_event e WHERE e.tenant_id=$1 AND e.batch_id IS NOT NULL
            ORDER BY e.site_id,e.batch_id,(e.id=e.batch_id) DESC
            """, org);
        await using var rows = await q.ExecuteReaderAsync();
        JsonElement root = default;
        byte[] checkpoint = [];
        while (await rows.ReadAsync())
        {
            var id = rows.GetGuid(1);
            var document = rows.GetFieldValue<JsonElement>(4);
            var seal = rows.GetFieldValue<byte[]>(5);
            if (!rows.GetBoolean(7) || document.GetProperty("id").GetGuid() != id
                || document.GetProperty("item").GetGuid() != rows.GetGuid(2)
                || document.GetProperty("site").GetGuid() != rows.GetGuid(0) || document.GetProperty("tenant").GetGuid() != org
                || !GuardIntegrity.Checkpoint(id, 1, GuardIntegrity.RequestFingerprint(document, rows.GetFieldValue<byte[]>(3)),
                    GuardIntegrity.Genesis).SequenceEqual(seal))
                throw new CryptographicException("Invalid equipment group");
            if (id == rows.GetGuid(6))
            {
                root = document;
                checkpoint = seal;
                var scope = root.GetProperty("scope");
                if (scope.GetArrayLength() < 2 || scope[0].GetProperty("id").GetGuid() != id)
                    throw new CryptographicException("Invalid equipment scope");
            }
            else if (!BoundToBatch(document, root, checkpoint))
                throw new CryptographicException("Unbound equipment movement");
        }
    }

    internal static async Task<int> VerifyEquipmentAsync(NpgsqlDataSource database, IDataProtectionProvider keys, Guid org)
    {
        await using var db = await database.OpenConnectionAsync();
        await using var transaction = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead);
        await using (var readOnly = db.Command("SET TRANSACTION READ ONLY"))
            await readOnly.ExecuteNonQueryAsync();

        await VerifyBatches(db, org);
        var inventory = new Dictionary<Guid, List<EquipmentItem>>();
        await using (var items = db.Command("""
            SELECT i.site_id,i.id,i.projection::text,i.protected_projection,i.latest,p.event_id,i.details::text,i.revision,i.rules::text,p.ciphertext
            FROM secpal.equipment_item i LEFT JOIN secpal.equipment_part p ON
              (p.tenant_id,p.site_id,p.event_id,p.kind)=(i.tenant_id,i.site_id,(i.projection->>'loan')::uuid,'person')
            WHERE i.tenant_id=$1
            """, org))
        await using (var reader = await items.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                var current = Decode<Custody>(reader.GetString(2));
                VerifyProjection(keys, org, reader.GetGuid(0), reader.GetGuid(1), current,
                    reader.IsDBNull(3) ? null : reader.GetFieldValue<byte[]>(3));
                if (current.Last != (reader.IsDBNull(4) ? (Guid?)null : reader.GetGuid(4))
                    || current.Loan != (reader.IsDBNull(5) ? (Guid?)null : reader.GetGuid(5)))
                    throw new InvalidOperationException("Inconsistent current loan");
                var site = reader.GetGuid(0);
                if (current.Personal)
                {
                    if (current.Loan is not Guid loan) throw new CryptographicException("Missing personal loan");
                    using var person = JsonDocument.Parse(EquipmentKey(keys, org, site, loan, "person")
                        .Unprotect(reader.GetFieldValue<byte[]>(9)));
                    if (AssignedEmployee(keys, org, site, loan, person.RootElement) == Guid.Empty)
                        throw new CryptographicException("Missing employee reference");
                }
                if (!inventory.TryGetValue(site, out var stock)) inventory.Add(site, stock = []);
                stock.Add(new(reader.GetGuid(1), Decode<Individual>(reader.GetString(6)), reader.GetGuid(7),
                    Decode<IssueRule>(reader.GetString(8)), current));
            }
        }

        var sets = new Dictionary<(Guid Site, Guid Id), Composition>();
        await using (var records = db.Command(CompositionQuery, org))
        await using (var reader = await records.ExecuteReaderAsync())
            while (await reader.ReadAsync())
            {
                var record = ReadComposition(reader, keys, org);
                sets.Add((reader.GetGuid(0), record.Record.Id), record);
            }
        foreach (var (site, stock) in inventory)
            ProjectSets(stock.ToArray(), sets.Where(p => p.Key.Site == site && p.Value.Ends == null)
                .Select(p => p.Value).ToArray());

        var seals = new Dictionary<(Guid Site, Guid Id), SealProof>();
        await using (var records = db.Command(SealQuery, org))
        await using (var reader = await records.ExecuteReaderAsync())
            while (await reader.ReadAsync())
            {
                var seal = ReadSeal(reader, keys, org);
                seals.Add((reader.GetGuid(0), seal.State.Id), seal);
            }
        var active = seals.Where(p => p.Value.Ends == null && p.Value.State.Label != null)
            .ToDictionary(p => p.Key, p => p.Value);
        await using (var labels = db.Command(LabelQuery, org))
        await using (var reader = await labels.ExecuteReaderAsync())
            while (await reader.ReadAsync())
            {
                var label = ReadLabel(reader, keys, org).Label;
                var key = (reader.GetGuid(0), label.Id);
                if (active.Remove(key, out var current))
                {
                    if (label != new EquipmentLabel(current.State.Id, current.Item, current.State.Kind!,
                        current.State.Digest!, current.State.Starts))
                        throw new CryptographicException("Seal label mismatch");
                }
                else if (label.Ends == null && seals.ContainsKey(key))
                    throw new CryptographicException("Retired seal label is active");
            }
        if (active.Count > 0) throw new CryptographicException("Missing active seal label");

        await using var parts = db.Command("""
            SELECT e.site_id,e.id,e.item_id,e.nonce,e.document,e.checkpoint,p.kind,p.ciphertext,p.expires,e.label_id,e.seal_id
            FROM secpal.equipment_event e JOIN secpal.equipment_part p
              ON (p.tenant_id,p.site_id,p.event_id)=(e.tenant_id,e.site_id,e.id)
            WHERE e.tenant_id=$1
            """, org);
        await using var rows = await parts.ExecuteReaderAsync();
        var signatures = 0;
        while (await rows.ReadAsync())
        {
            var site = rows.GetGuid(0);
            var id = rows.GetGuid(1);
            var nonce = rows.GetFieldValue<byte[]>(3);
            var document = rows.GetFieldValue<JsonElement>(4);
            var kind = rows.GetString(6);
            var assignment = document.TryGetProperty("labelId", out var label) && label.ValueKind == JsonValueKind.String
                ? label.GetGuid() : (Guid?)null;
            var sealId = document.TryGetProperty("sealId", out var reference) && reference.ValueKind == JsonValueKind.String
                ? reference.GetGuid() : (Guid?)null;
            if (sealId != (rows.IsDBNull(10) ? (Guid?)null : rows.GetGuid(10))
                || sealId is Guid source && (!seals.TryGetValue((site, source), out var registered)
                    || registered.Item != rows.GetGuid(2)))
                throw new CryptographicException("Invalid seal reference");
            if (assignment != (rows.IsDBNull(9) ? (Guid?)null : rows.GetGuid(9))
                || document.GetProperty("tenant").GetGuid() != org || document.GetProperty("site").GetGuid() != site
                || document.GetProperty("id").GetGuid() != id || document.GetProperty("item").GetGuid() != rows.GetGuid(2)
                || !GuardIntegrity.Checkpoint(id, 1, GuardIntegrity.RequestFingerprint(document, nonce), GuardIntegrity.Genesis)
                    .SequenceEqual(rows.GetFieldValue<byte[]>(5)))
                throw new CryptographicException("Equipment checkpoint mismatch");
            var original = EquipmentKey(keys, org, site, id, kind).Unprotect(rows.GetFieldValue<byte[]>(7));
            try
            {
                if (Convert.ToHexStringLower(EquipmentDigest(nonce, Encoding.UTF8.GetString(original)))
                    != document.GetProperty("seals").GetProperty(kind).GetString())
                    throw new CryptographicException("Equipment disclosure mismatch");
                if (kind == "movement" && document.TryGetProperty("material", out var material) && material.ValueKind == JsonValueKind.String)
                {
                    using var data = JsonDocument.Parse(original);
                    var record = data.RootElement.GetProperty("stock").Deserialize<StockRecord>(GuardInput.Json)!;
                    var details = inventory[site].Single(i => i.Id == material.GetGuid()).Details;
                    if (record.Id != id || record.Input.Material != material.GetGuid() || details.Kind != "material"
                        || details.Unit != record.Unit || record.Input.Place != document.GetProperty("sourcePlace").GetGuid()
                        || record.Input.Destination != document.GetProperty("targetPlace").Deserialize<Guid?>()
                        || record.Kind == "seal" && (!details.DisposableSeal || sealId == null || record.Input.Amount != "1"))
                        throw new CryptographicException("Invalid stock binding");
                }
                if (kind == "movement" && sealId != null)
                {
                    using var data = JsonDocument.Parse(original);
                    var operation = data.RootElement.GetProperty("seal").Deserialize<SealInput>(GuardInput.Json)!;
                    var prior = seals[(site, sealId.Value)].State;
                    if ((operation.Assignment ?? id) != prior.Id || (operation.Expected ?? operation.Number) != prior.Number)
                        throw new CryptographicException("Seal observation mismatch");
                    if (data.RootElement.GetProperty("sealAfter").Deserialize<SealState>(GuardInput.Json) is { } after
                        && (!seals.TryGetValue((site, after.Id), out var result) || result.Item != rows.GetGuid(2)
                            || result.State.Number != after.Number || result.State.Starts != after.Starts
                            || result.State.Last == id && result.State != after))
                        throw new CryptographicException("Seal outcome mismatch");
                }
                if (document.TryGetProperty("composition", out var composition) && composition.ValueKind == JsonValueKind.String
                    && document.GetProperty("state").GetString() == "accepted")
                {
                    if (!sets.TryGetValue((site, composition.GetGuid()), out var set) || set.Record.Item != rows.GetGuid(2))
                        throw new CryptographicException("Missing movement composition");
                    if (kind is "movement" or "signature")
                    {
                        using var data = JsonDocument.Parse(original);
                        var ids = data.RootElement.GetProperty("members").EnumerateArray().Select(e => e.GetGuid());
                        if (!set.Record.Members.SequenceEqual(ids))
                            throw new CryptographicException("Movement composition mismatch");
                    }
                }
                if (kind == "signature")
                {
                    using var signature = JsonDocument.Parse(original);
                    var receipt = signature.RootElement;
                    var valid = receipt.TryGetProperty("method", out var method)
                        ? method.GetString() == "passkey-uv-v1" && !receipt.TryGetProperty("ink", out _)
                            && document.GetProperty("kind").GetString() == "issue"
                            && document.GetProperty("state").GetString() == "accepted"
                            && receipt.GetProperty("attempt").GetGuid().Version == 4
                            && receipt.GetProperty("declaration").GetString() is { Length: > 0 }
                            && receipt.GetProperty("challenge").GetBytesFromBase64().Length == 32
                            && receipt.GetProperty("assertionDigest").GetBytesFromBase64().Length == 32
                        : Equipment.Marked(receipt.GetProperty("ink").GetBytesFromBase64());
                    if (receipt.GetProperty("id").GetGuid() != id || receipt.GetProperty("item").GetGuid() != rows.GetGuid(2) || !valid)
                        throw new CryptographicException("Invalid receipt");
                    if (receipt.TryGetProperty("recipientBinding", out var binding))
                    {
                        var recipient = Decode<ReceiptRecipient>(EquipmentKey(keys, org, site, id, "receipt-recipient")
                            .Unprotect(binding.GetString()!));
                        if (recipient.Party == Guid.Empty || recipient.Employee == Guid.Empty
                            || recipient.Link == Guid.Empty || recipient.Membership == Guid.Empty)
                            throw new CryptographicException("Missing receipt recipient");
                    }
                    signatures++;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(original);
            }
        }
        return signatures;
    }
}
