// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;
using System.Text.Json;

internal static class KeySetReconciliationFixture
{
    private sealed record Scenario(Guid Tenant, Guid Site, Guid Member, EquipmentView Before, EquipmentView After, Movement? Check = null);

    // Exercise the post-verification booking boundary against real, protected
    // compositions from the browser fixture. This does not simulate FIDO or
    // qualify a device. All writes are confined to this rollback transaction.
    internal static async Task ExerciseAsync(string scenarioFile)
    {
        var scenario = JsonSerializer.Deserialize<Scenario>(
            await File.ReadAllTextAsync(scenarioFile), GuardInput.Json)!;
        var settings = IdentitySettings.Read(new ConfigurationBuilder().AddEnvironmentVariables().Build())!;
        var keys = IdentityKeyBinding.OpenKeyRing(settings);
        var file = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var db = new NpgsqlConnection((await File.ReadAllTextAsync(file)).Trim());
        await db.OpenAsync();
        await using var tx = await db.BeginTransactionAsync();
        var (tenant, site, member, before, after, inspection) = scenario;
        await TenantStore.LockAsync(db, "tenant", tenant.ToByteArray(bigEndian: true), default);
        var work = new TenantWork(db, tenant, member, Guid.NewGuid(), DateTime.UtcNow, default, false, [], default)
        {
            WorkEndpoint = Guid.NewGuid()
        };
        var original = before.Items.Single(i => i.Members != null && (inspection == null || i.Id == inspection.Item));
        var current = after.Items.Single(i => i.Id == original.Id);
        // API revisions include membership. Rehydrate the underlying rule
        // revisions just as EquipmentSnapshot does before projecting sets.
        foreach (var (index, item) in after.Items.Index())
        {
            await using var read = new NpgsqlCommand("SELECT revision FROM secpal.equipment_item WHERE tenant_id=$1 AND site_id=$2 AND id=$3", db);
            read.Parameters.AddWithValue(tenant);
            read.Parameters.AddWithValue(site);
            read.Parameters.AddWithValue(item.Id);
            after.Items[index] = item with { RuleRevision = (Guid)(await read.ExecuteScalarAsync())! };
        }
        var courier = before.Parties.Single(p => p.Name == "Courier");
        Movement Issue()
        {
            var movement = new Movement(Guid.NewGuid(), original.Id, original.Revision, before.Revision, original.Current.Last,
                "issue", true, Person: courier.Id, Purpose: "Rounds", Due: before.Now + 3600000, Members: original.Members,
                Ink: Enumerable.Repeat((byte)13, 5120).ToArray());
            return movement with { Declaration = Equipment.Declaration(original, movement, courier.Name) };
        }
        static string At(long ms) => GuardInput.Instant(DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime);
        var proof = new OfflineGuardProvenance(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "fixture",
            "fixture", At(before.Now), At(before.Now), At(before.Now), "fixture", "", "", "", "")
        {
            Authority = new(Guid.NewGuid(), Guid.NewGuid(), "fixture", At(before.Now), At(before.Now + 3600000))
        };
        async Task Book(Movement move, OfflineGuardProvenance capture, string state)
        {
            var result = await work.BookEquipment(site, after, keys, move, capture);
            if (result is not IValueHttpResult { Value: GuardReceipt receipt } || receipt.State != state)
                throw new InvalidOperationException($"Unexpected delayed set decision, expected {state}");
        }
        if (inspection != null)
        {
            // The assignment changed while disconnected. Test the original
            // identifier and the seal interval independently of each other.
            await Book(inspection, proof, "accepted");
            await Book(inspection, proof, "accepted");
            var manual = inspection with { Id = Guid.NewGuid(), Label = null };
            await Book(manual, proof with { CaptureLatest = At(current.Seal!.Starts) }, "withheld");
            await Book(manual with { Id = Guid.NewGuid() }, proof with { WithholdingReason = "authority-changed" }, "withheld");
            await Book(manual with { Id = Guid.NewGuid(), Policy = Guid.NewGuid() }, proof, "withheld");
            await Book(manual with { Id = Guid.NewGuid(), Seal = inspection.Seal! with { Previous = Guid.NewGuid() } }, proof, "withheld");
            var competitor = manual with
            {
                Id = Guid.NewGuid(),
                Seal = new("reseal", original.Seal!.Id, original.Seal.Last, original.Seal.Number, Number: "000099")
            };
            await Book(competitor, proof, "withheld");
            var review = new Movement(Guid.NewGuid(), current.Id, current.Revision, after.Revision, current.Current.Last,
                "decline", true, Target: competitor.Id, Reason: "Confirmed the other assignment on site");
            var result = await work.BookEquipment(site, after, keys, review, null);
            if (result is not IValueHttpResult { Value: GuardReceipt { State: "accepted" } })
                throw new InvalidOperationException("Failed to review competing seal");
            await Book(competitor, proof, "declined");

            await using var history = new NpgsqlCommand("""
                SELECT count(*) FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3
                    AND seal_id=$4 AND label_id=$4 AND state='accepted' AND document->>'historical'='true'
                """, db);
            history.Parameters.AddWithValue(tenant);
            history.Parameters.AddWithValue(site);
            history.Parameters.AddWithValue(original.Id);
            history.Parameters.AddWithValue(original.Seal.Id);
            if ((long)(await history.ExecuteScalarAsync())! != 1)
                throw new InvalidOperationException("Lost or duplicated historical seal evidence");
            await using var active = new NpgsqlCommand("""
                SELECT count(*) FROM secpal.equipment_seal s JOIN secpal.equipment_item i
                    ON (i.tenant_id,i.site_id,i.id)=(s.tenant_id,s.site_id,s.item_id)
                WHERE s.tenant_id=$1 AND s.site_id=$2 AND s.item_id=$3 AND s.id=$4 AND s.ends IS NULL
                    AND (i.projection->>'loan')::uuid=$5 AND i.latest=$6
                """, db);
            active.Parameters.AddWithValue(tenant);
            active.Parameters.AddWithValue(site);
            active.Parameters.AddWithValue(current.Id);
            active.Parameters.AddWithValue(current.Seal.Id);
            active.Parameters.AddWithValue(current.Current.Loan!.Value);
            active.Parameters.AddWithValue(current.Current.Last!.Value);
            if ((long)(await active.ExecuteScalarAsync())! != 1)
                throw new InvalidOperationException("Delayed inspection changed a later seal or loan");
            await tx.RollbackAsync();
            Console.WriteLine("Historical seal assignment, label scope, replay, expiry, revocation and competing replacement passed.");
            return;
        }

        var released = original.Members!.Except(current.Members!).Single();
        // The released key still requires a signed receipt. A stale revision
        // on the radio must preserve both captures and only withhold that line.
        await tx.SaveAsync("batch");
        var key = after.Items.Single(i => i.Id == released);
        var radio = after.Items.Single(i => i.Details.Kind == "radio");
        Movement Line(EquipmentItem item) => new(Guid.NewGuid(), item.Id, item.Revision, after.Revision,
            item.Current.Last, "issue", true, Person: courier.Id, Due: after.Now + 3600000);
        var loan = Line(key);
        var stale = Line(radio) with { Revision = Guid.NewGuid() };
        var batch = loan with
        {
            Declaration = Equipment.Declaration(key, loan, courier.Name) + "\n" + Equipment.Declaration(radio, stale, courier.Name),
            Ink = Enumerable.Repeat((byte)13, 5120).ToArray(),
            Additional = [stale]
        };
        var capture = proof with
        {
            CaptureEarliest = At(after.Now),
            CaptureLatest = At(after.Now),
            PersonalProofAt = At(after.Now),
            Authority = proof.Authority! with { IssuedAt = At(after.Now) }
        };
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var result = await work.BookEquipment(site, after, keys, batch, capture);
            if (result is not IValueHttpResult { Value: GuardReceipt { State: "withheld",
                Outcomes: [{ State: "accepted" } accepted, { State: "withheld" } held] } }
                || accepted.Id != loan.Id || held.Id != stale.Id)
                throw new InvalidOperationException("Lost individual outcomes on mixed batch or replay");
        }
        await using var saved = db.Command("""
            SELECT count(*) FROM secpal.equipment_event e JOIN secpal.equipment_item i
                ON (i.tenant_id,i.site_id,i.id)=(e.tenant_id,e.site_id,e.item_id)
            WHERE e.tenant_id=$1 AND e.site_id=$2 AND e.document->>'batch'=$3::uuid::text
                AND ((e.id=$3 AND e.state='accepted' AND i.projection->>'loan'=e.id::text)
                  OR (e.id=$4 AND e.state='withheld' AND i.projection->>'status'='uncertain'
                      AND i.projection->>'loan' IS NULL))
            """, tenant, site, loan.Id, stale.Id);
        if ((long)(await saved.ExecuteScalarAsync())! != 2)
            throw new InvalidOperationException("Mixed batch changed the wrong loan");
        if (await work.BookEquipment(site, after, keys, batch, capture with { EndpointPayloadDigest = "other" })
            is not IStatusCodeHttpResult { StatusCode: 409 })
            throw new InvalidOperationException("Reused a batch receipt for another capture");
        var reviewRadio = new Movement(Guid.NewGuid(), radio.Id, radio.Revision, after.Revision, radio.Current.Last,
            "decline", true, Target: stale.Id, Reason: "Reviewed the stale radio report");
        if (await work.BookEquipment(site, after, keys, reviewRadio, null)
            is not IValueHttpResult { Value: GuardReceipt { State: "accepted" } }
            || await work.BookEquipment(site, after, keys, batch, capture)
            is not IValueHttpResult { Value: GuardReceipt { State: "declined",
                Outcomes: [{ State: "accepted" }, { State: "declined" }] } })
            throw new InvalidOperationException("Resolution did not preserve the accepted companion line");
        await tx.RollbackAsync("batch");

        var first = Issue();
        await Book(first, proof, "accepted");
        await Book(first, proof, "accepted");
        await Book(Issue(), proof, "withheld");
        await using var check = new NpgsqlCommand("""
            SELECT count(*) FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3
                AND composition_id=$4 AND document->>'historical'='true' AND state='accepted'
            """, db);
        check.Parameters.AddWithValue(tenant);
        check.Parameters.AddWithValue(site);
        check.Parameters.AddWithValue(original.Id);
        check.Parameters.AddWithValue(original.Current.Composition!.Value);
        if ((long)(await check.ExecuteScalarAsync())! != 1) throw new InvalidOperationException("Historical issue replayed");
        await Book(Issue(), proof with { CaptureLatest = At(after.Now) }, "withheld");
        await using var conflict = new NpgsqlCommand("""
            SELECT count(*) FROM secpal.equipment_item WHERE tenant_id=$1 AND site_id=$2 AND projection->>'status'='uncertain'
                AND ((id=$3 AND projection->>'loan'=$4::uuid::text) OR (id=$5 AND projection->>'loan' IS NULL))
            """, db);
        conflict.Parameters.AddWithValue(tenant);
        conflict.Parameters.AddWithValue(site);
        conflict.Parameters.AddWithValue(current.Id);
        conflict.Parameters.AddWithValue(current.Current.Loan!.Value);
        conflict.Parameters.AddWithValue(released);
        if ((long)(await conflict.ExecuteScalarAsync())! != 2) throw new InvalidOperationException("Conflicting set released stock");
        await tx.RollbackAsync();
        Console.WriteLine("Historical set scope, replay, competing issue and overlapping assembly passed.");
    }
}
