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
    private sealed record Scenario(Guid Tenant, Guid Site, Guid Member, EquipmentView Before, EquipmentView After);

    // Exercise the post-verification booking boundary against real, protected
    // compositions from the browser fixture. This does not simulate FIDO or
    // qualify a device. All writes are confined to this rollback transaction.
    internal static async Task ExerciseAsync(string directory)
    {
        var scenario = JsonSerializer.Deserialize<Scenario>(
            await File.ReadAllTextAsync(Path.Combine(directory, "set-reconciliation.json")), GuardInput.Json)!;
        var settings = IdentitySettings.Read(new ConfigurationBuilder().AddEnvironmentVariables().Build())!;
        var keys = IdentityKeyBinding.OpenKeyRing(settings);
        var file = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var db = new NpgsqlConnection((await File.ReadAllTextAsync(file)).Trim());
        await db.OpenAsync();
        await using var tx = await db.BeginTransactionAsync();
        var (tenant, site, member, before, after) = scenario;
        await TenantStore.LockAsync(db, "tenant", tenant.ToByteArray(bigEndian: true), default);
        var work = new TenantWork(db, tenant, member, Guid.NewGuid(), DateTime.UtcNow, default, false, [], default)
        {
            WorkEndpoint = Guid.NewGuid()
        };
        var original = before.Items.Single(i => i.Members != null);
        var current = after.Items.Single(i => i.Id == original.Id);
        var released = original.Members!.Except(current.Members!).Single();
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
