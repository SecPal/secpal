// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;
using System.Text.Json;

internal static class StockFixture
{
    private sealed record Scenario(Guid Tenant, Guid Site, Guid Member, EquipmentView View, Guid Material, Guid A, Guid B);

    // Reuse the post-verification boundary. The browser has already committed
    // A=17, B=1. Each ordering starts with those same protected projections.
    internal static async Task ExerciseAsync(string path, bool dutyOnly = false)
    {
        var (tenant, site, member, original, material, a, b) =
            JsonSerializer.Deserialize<Scenario>(await File.ReadAllTextAsync(path), GuardInput.Json)!;
        var settings = IdentitySettings.Read(new ConfigurationBuilder().AddEnvironmentVariables().Build())!;
        var keys = IdentityKeyBinding.OpenKeyRing(settings);
        var file = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var db = new NpgsqlConnection((await File.ReadAllTextAsync(file)).Trim());
        await db.OpenAsync();
        await using var tx = await db.BeginTransactionAsync();
        await TenantStore.LockAsync(db, "tenant", tenant.ToByteArray(bigEndian: true), default);
        var received = DateTimeOffset.UtcNow;
        var work = new TenantWork(db, tenant, member, Guid.NewGuid(), received.UtcDateTime, default, false, [], default)
        {
            WorkEndpoint = Guid.NewGuid()
        };
        var baseline = original.Items.Single(i => i.Id == material);
        var current = baseline;
        var view = original with { Now = received.ToUnixTimeMilliseconds(), Policy = original.Policy! with { Journal = false } };
        static void Check(bool ok)
        {
            if (!ok) throw new InvalidOperationException("Stock reconciliation failed");
        }
        StockLevel Level(Guid place) => current.Current.Levels!.Single(x => x.Place == place);
        static string At(long ms) => GuardInput.Instant(DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime);
        // The browser fetched this snapshot after committing both supplies.
        // Place the synthetic events between that preparation and fixture entry.
        var preparedAt = original.Now;
        var step = (view.Now - preparedAt) / 6;
        Check(step > 0);
        var earliest = At(preparedAt + step);
        var latest = At(preparedAt + 2 * step);
        var capture = new OfflineGuardProvenance(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "fixture",
            "fixture", earliest, latest, At(preparedAt + 3 * step), "fixture", "", "", "", "")
        {
            Authority = new(Guid.NewGuid(), Guid.NewGuid(), "fixture", At(preparedAt), At(preparedAt + 5 * step))
        };
        Movement Move(string kind, string amount, Guid? source = null, Guid? destination = null)
        {
            var place = source ?? a;
            var basis = kind is "count" or "adjust";
            var previous = current.Current.Last;
            return new(Guid.NewGuid(), material, current.Revision, view.Revision, previous, kind, true,
                Reason: kind == "adjust" ? "Recount" : null,
                Stock: new(material, place, amount, destination, basis ? Level(place).Balance : null,
                    basis ? Level(place).Last : null, previous, kind == "adjust" ? Level(place).Case : null));
        }
        async Task Book(Movement m, OfflineGuardProvenance? offline = null, string state = "accepted")
        {
            var result = await work.BookEquipment(site, view with { Items = [current] }, keys, m, offline);
            Check(result is IValueHttpResult { Value: GuardReceipt receipt } && receipt.State == state);
            await using var read = db.Command("""
                SELECT projection::text FROM secpal.equipment_item WHERE tenant_id=$1 AND site_id=$2 AND id=$3
                """, tenant, site, material);
            current = current with { Current = JsonSerializer.Deserialize<Custody>((string)(await read.ExecuteScalarAsync())!, GuardInput.Json)! };
        }
        foreach (var bad in new[] { "0", "-1", "1e4", "0.1234567", "NaN", "" })
            Check(Equipment.PlanStock(view, current, Move("consume", bad), view.Now, view.Now) == null);
        await tx.SaveAsync("original");
        if (dutyOnly)
        {
            var inventory = DutyInventory.Project(view)!;
            var atA = inventory.Units.Single(u => u.Item == material && u.Place == a);
            var atB = inventory.Units.Single(u => u.Item == material && u.Place == b);
            var first = Move("consume", "2");
            var second = Move("consume", "3");
            second = second with { Previous = first.Id, Stock = second.Stock! with { Previous = first.Id } };
            (OfflineGuardProvenance Proof, DutyMovement Link) Evidence(Movement move)
            {
                var bytes = JsonSerializer.SerializeToUtf8Bytes(new { tenant, site, endpoint = work.WorkEndpoint, movement = move }, GuardInput.Json);
                var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
                return (capture with { EndpointPayload = Convert.ToBase64String(bytes), EndpointPayloadDigest = hash },
                    new(move.Id, move.Item, move.Kind, move.Previous, material, move.Stock!.Previous, a, null, false, null, hash, move.Stock.Amount));
            }
            var early = Evidence(first);
            var delayed = Evidence(second);
            DutyUnit[] changes = [atA with { Pending = true, Uncertain = true, Balance = "12", Last = second.Id }];
            DutyMovement[] movements = [delayed.Link, early.Link];
            Check(inventory.Accepts(changes, movements));
            var observed = inventory.WithPending(changes, movements);
            Check(observed.Linked() && observed.Units.Contains(atB));
            var brief = new DutyBrief("Test", "Warehouse", null, "Europe/Berlin", [], [], Stock: observed);
            var id = Guid.NewGuid();
            var receipt = new DutyDocument("secpal-duty-v1", tenant, site, member, Guid.NewGuid(), work.WorkEndpoint, id,
                At(view.Now), At(view.Now), brief, new(id, null, "fixture", "accepted", null, true),
                Capture: new(earliest, latest, At(preparedAt), "fixture"));
            async Task<bool> Linked(DutyDocument document) => (await work.LinkedDutyStock(site, keys, [document])).SequenceEqual([id]);
            Check(!await Linked(receipt));
            Check(!(await work.ReviewDutyStock(site, keys, [receipt])).Any(r => r.Item == material));
            await Book(second, delayed.Proof);
            Check(!await Linked(receipt));
            // An independent declaration excludes the local movement references.
            // Its confirmed inventory remains the same across all assessments.
            var independent = receipt with { Brief = brief with { Stock = inventory } };
            async Task<bool> Review(DutyDocument document, string reason) =>
                (await work.ReviewDutyStock(site, keys, [document])).Where(r => r.Item == material)
                    .SequenceEqual([new DutyStockReview(id, material, a, reason)]);
            Check(await Review(independent, "overlap"));
            Check(await Review(independent with { Capture = null }, "earlier"));
            Check(!(await work.ReviewDutyStock(site, keys, [receipt])).Any(r => r.Item == material));
            await Book(first, early.Proof);
            Check(await Linked(receipt));
            Check((await work.AssessDutyReceipts(site, keys, [receipt]))[id] == new DutyStockAssessment(false, true));
            Check(Level(a).Balance == "12" && Level(b).Balance == "1");
            Check(!await Linked(receipt with { Endpoint = Guid.NewGuid() }));
            Check(!await Linked(receipt with
            {
                Brief = brief with { Stock = observed with { Movements = [delayed.Link, early.Link with { Digest = new string('b', 64) }] } }
            }));
            await tx.RollbackAsync("original");
            current = baseline;
            await Book(first, early.Proof);
            await Book(second, delayed.Proof with { WithholdingReason = "authority-changed" }, "withheld");
            Check(!await Linked(receipt) && Level(b).Balance == "1");
            Check((await work.ReviewDutyStock(site, keys, [independent])).Any(r =>
                r == new DutyStockReview(id, material, a, "unresolved")));
            await tx.RollbackAsync("original");
            current = baseline;
            var prior = independent with { Capture = null, Received = At(preparedAt + 4 * step) };
            var backdated = Move("consume", "1") with { Occurred = preparedAt + 3 * step, Late = true, Reason = "Earlier use" };
            await Book(backdated);
            Check(await Review(prior, "earlier"));
            var beforeIssue = prior with { Id = Guid.NewGuid(), Received = At(preparedAt + step) };
            var assessments = await work.AssessDutyReceipts(site, keys, [beforeIssue, prior]);
            Check(assessments[beforeIssue.Id] == new DutyStockAssessment(false, null));
            Check(assessments[prior.Id] == new DutyStockAssessment(true, null));
            await using (var age = db.Command("""
                UPDATE secpal.equipment_part SET expires=statement_timestamp()-interval '1 second'
                WHERE tenant_id=$1 AND site_id=$2 AND event_id=$3 AND kind='movement'
                """, tenant, site, backdated.Id))
                Check(await age.ExecuteNonQueryAsync() == 1);
            await using (var expire = db.Command("SELECT secpal.expire_equipment_events($1,$2)", tenant, site))
                await expire.ExecuteNonQueryAsync();
            Check(await Review(prior, "unavailable"));
            await tx.RollbackAsync("original");
            current = baseline;
            var book = Guid.NewGuid();
            var category = new Guid(0x5ec00000, 0x20, 0x40, new byte[8]);
            var template = Guid.NewGuid();
            await using (var setup = db.Command("""
                INSERT INTO secpal.guard_book(tenant_id,site_id,id,name,general) VALUES($1,$2,$3,'Stock',true);
                """, tenant, site, book))
                await setup.ExecuteNonQueryAsync();
            await using (var group = db.Command("INSERT INTO secpal.guard_category VALUES($1,$2,NULL)", tenant, category))
                await group.ExecuteNonQueryAsync();
            await using (var form = db.Command("""
                INSERT INTO secpal.guard_template VALUES($1,$2,NULL,$3,NULL,
                    '{"label":{"original":"Stock entry"},"fields":[]}',true,false)
                """, tenant, category, template))
                await form.ExecuteNonQueryAsync();
            await using (var retention = db.Command("INSERT INTO secpal.guard_retention_policy VALUES($1,$2,$3,30)", tenant, site, category))
                await retention.ExecuteNonQueryAsync();
            view = view with { Policy = view.Policy! with { Journal = true } };
            var used = Move("consume", "2");
            var proof = Evidence(used);
            var prepared = await work.WithDutyBookings(site, inventory, [book], true, true);
            Check(prepared.JournalBook == book);
            var local = prepared.WithPending([atA with { Pending = true, Uncertain = true, Balance = "15", Last = used.Id }], [proof.Link]);
            var localCheck = new DutyCheck(Guid.NewGuid(), "exception", false, "Replacement used", null, null, "entry", Movement: used.Id);
            var waiting = receipt with
            {
                Brief = brief with { Stock = local, Book = "Stock" },
                Statement = receipt.Statement with { Book = book, Checks = [localCheck] }
            };
            Task<DutyPosting?> Match(DutyDocument d) => work.MatchDutyMovement(site, d, localCheck, keys);
            Check(await Match(waiting) == null);
            await Book(used, proof.Proof);
            var linked = await Match(waiting);
            Check(linked?.Movement == used.Id && linked == await Match(waiting));
            Check(await Match(waiting with { Endpoint = Guid.NewGuid() }) == null);
            Check(await Match(waiting with { Statement = waiting.Statement with { Book = Guid.NewGuid() } }) == null);
            var active = DutyInventory.Project(view with { Items = [current] })!;
            var covered = await work.WithDutyBookings(site, active, [book], false);
            var booking = covered.Bookings!.Single();
            Check(booking.Movement == used.Id && booking.Item == material && booking.Book == book);
            Check(linked?.Entry == booking.Entry && linked.Version == booking.Version);
            await using (var count = db.Command("""
                SELECT count(*) FROM secpal.guard_entry WHERE tenant_id=$1 AND site_id=$2 AND book_id=$3
                """, tenant, site, book))
                Check((long)(await count.ExecuteScalarAsync())! == 1);
            Check((await work.WithDutyBookings(site, active, [Guid.NewGuid()], false)).Bookings == null);
            var point = new DutyPoint(Guid.NewGuid(), "Consumption", true, false, false, false, null,
                new("entry", category, template, "Stock entry"));
            var declared = brief with
            {
                Book = "Stock",
                Stock = covered,
                Plan = new DutyPlan(Guid.NewGuid(), 1, false, false, DateTime.UtcNow, [point])
            };
            var answer = new DutyCheck(point.Id, "exception", false, "Replacement used", null, null, Movement: used.Id);
            Check(DutyCheck.Valid(declared, [answer], 0));
            Check(!DutyCheck.Valid(declared, [answer with { Journal = "entry" }], 0));
            Check(!DutyCheck.Valid(declared, [answer with { Movement = first.Id }], 0));
            Check(!DutyCheck.Valid(declared with { Stock = covered.ForBook(null) }, [answer], 0));
            Check(DutyCheck.Valid(declared, [answer with { Movement = null, Journal = "entry" }], 0));
            await tx.RollbackAsync();
            Console.WriteLine("Verified separate stock locations, delayed dependencies and journal references.");
            return;
        }
        await Book(Move("consume", "7"));
        var ten = current;
        await tx.SaveAsync("ten");
        foreach (var onlineFirst in new[] { true, false })
        {
            var first = Move("consume", "3");
            var second = Move("consume", "4");
            if (onlineFirst) await Book(first);
            await Book(second, capture);
            if (!onlineFirst) await Book(first);
            await Book(second, capture);
            Check(Level(a).Balance == "3" && Level(a).Case == null);
            foreach (var reason in new[] { "authority-changed", "capture-time" })
                await Book(Move("consume", "5"), capture with { WithholdingReason = reason }, "withheld");
            Check(Level(a).Balance == "3");
            await tx.RollbackAsync("ten");
            current = ten;
        }
        foreach (var incoming in new[] { true, false })
        {
            var delayed = incoming ? Move("relocate", "2", b, a) : Move("consume", "2");
            var count = Move("count", "8");
            await Book(count);
            Check(Level(a).Case == count.Id && Level(a).Balance == "10");
            var adjustment = Move("adjust", "-2");
            await Book(adjustment);
            Check(Level(a).Balance == "8" && Level(a).Case == null);
            await Book(delayed, capture);
            Check(Level(a).Balance == (incoming ? "10" : "6") && Level(a).Stale && Level(a).Case == delayed.Id);
            await tx.RollbackAsync("ten");
            current = ten;
            await Book(delayed, capture);
            await Book(count, capture);
            Check(Level(a).Stale && Level(a).Case == count.Id);
            await Book(adjustment, capture, "withheld");
            Check(Level(a).Balance == (incoming ? "12" : "8") && Level(a).Case == count.Id);
            await tx.RollbackAsync("ten");
            current = ten;
        }
        var interrupted = Move("relocate", "2", a, b);
        await Book(interrupted);
        await tx.RollbackAsync("ten");
        current = ten;
        await Book(interrupted);
        Check(Level(a).Balance == "8" && Level(b).Balance == "3");
        await tx.RollbackAsync("original");
        current = baseline;
        var adjustmentProposal = Move("adjust", "-3");
        var proposal = adjustmentProposal with { Stock = adjustmentProposal.Stock! with { Basis = Guid.NewGuid() } };
        await Book(proposal, capture, "withheld");
        Check(Level(a).Balance == "17" && Level(b).Balance == "1");
        // The authorized browser must still reach the earlier reason and
        // discrepancy after more than one page of subsequent observations.
        for (var n = 0; n < 101; ++n) await Book(Move("count", "17"));
        await tx.CommitAsync();
        await File.WriteAllTextAsync(Path.Combine(Path.GetDirectoryName(path)!, "stock-proposal"), proposal.Id.ToString());
        Console.WriteLine("Stock deltas, lost reply, both orders, withdrawal, time, count overlap and rollback passed.");
    }
}
