// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static class DutyRecoveryFixture
{
    private sealed record Arrival(Movement Movement, OfflineGuardProvenance Proof);

    internal static async Task ExerciseExpiryAsync(Guid receipt, Guid role)
    {
        // At even the earliest possible erasure an online request, including
        // the full allowance for clock skew, cannot create a new declaration.
        var accepted = DateTime.UtcNow;
        var online = Guid.CreateVersion7(accepted.AddMinutes(5));
        if (!GuardInput.FreshRequest(online, accepted) || GuardInput.FreshRequest(online, accepted.AddDays(1)))
            throw new InvalidOperationException("Online request lifetime exceeds minimum retention");

        var file = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        var connection = (await File.ReadAllTextAsync(file)).Trim();
        await using var worker = new NpgsqlConnection(connection);
        await using var holder = new NpgsqlConnection(connection);
        await worker.OpenAsync();
        await holder.OpenAsync();
        await using var setup = await worker.BeginTransactionAsync();
        await using var gate = await holder.BeginTransactionAsync();
        // Keep the entire synthetic grant and order change private to this transaction.
        await using var shorten = worker.Command("""
            UPDATE secpal.tenant_assignment SET valid_until=clock_timestamp()+interval '2 seconds'
            WHERE role_id=$1 AND revoked_at IS NULL RETURNING valid_until
            """, role);
        var expires = (DateTime)(await shorten.ExecuteScalarAsync())!;
        await using var bind = worker.Command("""
            UPDATE secpal.duty_erasure SET mandate=secpal.duty_erase_mandate(tenant_id,site_id,membership_id,statement_timestamp())
            WHERE declaration=$1 AND request_id=(SELECT request_id FROM secpal.duty_erasure
                WHERE declaration=$1 ORDER BY recorded DESC LIMIT 1) RETURNING tenant_id
            """, receipt);
        var tenant = (Guid)(await bind.ExecuteScalarAsync())!;
        await using var eligible = worker.Command("""
            SELECT ordered AND eligible<=statement_timestamp() FROM secpal.duty_disposition($1) WHERE original=$2
            """, tenant, receipt);
        if (await eligible.ExecuteScalarAsync() is not true) throw new InvalidOperationException("Expected effective order");
        await TenantStore.LockAsync(holder, "tenant", tenant.ToByteArray(bigEndian: true), default);
        await using var purge = worker.Command("SELECT secpal.duty_purge($1,10)::text", tenant);
        var execution = purge.ExecuteScalarAsync();
        await using var waiting = holder.Command("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", worker.ProcessID);
        await using var live = holder.Command("SELECT clock_timestamp()<$1", expires);
        while (await waiting.ExecuteScalarAsync() is not true)
        {
            if (execution.IsCompleted || await live.ExecuteScalarAsync() is not true)
                throw new InvalidOperationException("Expected a waiting execution");
            await Task.Delay(20);
        }
        if (await live.ExecuteScalarAsync() is not true) throw new InvalidOperationException("Grant expired before wait");
        await using var delay = holder.Command("SELECT pg_sleep_until($1)", expires);
        await delay.ExecuteNonQueryAsync();
        await gate.RollbackAsync();
        using var result = JsonDocument.Parse((string)(await execution)!);
        await using var retained = worker.Command("SELECT EXISTS (SELECT FROM secpal.duty_event WHERE id=$1)", receipt);
        if (result.RootElement.GetProperty("decided").GetDateTime() < expires
            || result.RootElement.GetProperty("targets").GetArrayLength() != 0
            || await retained.ExecuteScalarAsync() is not true)
            throw new InvalidOperationException("Grant expired while waiting for the tenant lock");
        await setup.RollbackAsync();
        Console.WriteLine("Verified duty order expiry across a tenant lock wait and online request lifetime.");
    }

    // Only the synthetic integration database. Exercise persistence immediately
    // after authority verification, without claiming physical FIDO qualification.
    internal static async Task ExerciseAsync(Guid receipt, bool pending = false, bool held = false, bool aged = false, bool notice = false,
        bool photo = false, string? movementFile = null, bool deliver = false, bool amend = false, Guid? historicalReviewer = null)
    {
        var config = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var keys = IdentityKeyBinding.OpenKeyRing(IdentitySettings.Read(config)!);
        var file = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var db = new NpgsqlConnection((await File.ReadAllTextAsync(file)).Trim());
        await db.OpenAsync();
        await using var tx = await db.BeginTransactionAsync();
        await using var lookup = db.Command("SELECT document FROM secpal.duty_event WHERE id=$1", receipt);
        var raw = (string)(await lookup.ExecuteScalarAsync())!;
        var basis = JsonSerializer.Deserialize<DutyDocument>(raw, GuardInput.Json)!;
        var tenant = basis.Tenant;
        var site = basis.Site;
        var membership = basis.Membership;
        await TenantStore.LockAsync(db, "tenant", tenant.ToByteArray(bigEndian: true), default);
        await using var head = db.Command("""
            SELECT position,checkpoint FROM secpal.duty_event WHERE tenant_id=$1 AND site_id=$2 ORDER BY position DESC LIMIT 1
            """, tenant, site);
        await using var row = await head.ExecuteReaderAsync();
        if (!await row.ReadAsync()) throw new InvalidOperationException();
        var position = row.GetInt64(0);
        var checkpoint = row.GetFieldValue<byte[]>(1);
        await row.CloseAsync();
        // The authorized stock snapshot cannot predate the stock it contains.
        var now = DateTime.UtcNow.AddDays(aged ? -20 : photo ? -5 : 0);
        var start = new DateTimeOffset(now).ToUnixTimeMilliseconds() - 10_000;
        if (pending || notice || amend)
        {
            if (!GuardInput.Timestamp(basis.Received, out var prepared)) throw new InvalidOperationException();
            start = prepared.ToUnixTimeMilliseconds() + 1;
            var until = DateTimeOffset.FromUnixTimeMilliseconds(start + 6006) - DateTimeOffset.UtcNow;
            if (until > TimeSpan.Zero) await Task.Delay(until);
            now = DateTime.UtcNow;
        }
        var endpoint = deliver ? basis.Endpoint!.Value : Guid.NewGuid();
        var work = new TenantWork(db, tenant, membership, basis.Account, now, default, false, [], default)
        {
            WorkEndpoint = endpoint
        };
        async Task<EquipmentView> PreparedStock() => JsonSerializer.Deserialize<EquipmentView>(
            await File.ReadAllTextAsync(movementFile + ".stock"), GuardInput.Json)!;
        if (deliver)
        {
            var arrived = JsonSerializer.Deserialize<Arrival>(await File.ReadAllTextAsync(movementFile!), GuardInput.Json)!;
            var view = await PreparedStock();
            var outcome = await work.BookEquipment(site, view with { Policy = view.Policy! with { Journal = true } },
                keys, arrived.Movement, arrived.Proof);
            if (outcome is not IValueHttpResult { Value: GuardReceipt { State: "accepted" } }) throw new InvalidOperationException("Movement rejected");
            await tx.CommitAsync();
            Console.WriteLine(arrived.Movement.Id);
            return;
        }
        var id = Guid.NewGuid();
        var grant = Guid.NewGuid();
        var policy = Guid.NewGuid();
        var installation = Guid.NewGuid();
        var fingerprint = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        string Stamp(long age) => GuardInput.Instant(DateTimeOffset.FromUnixTimeMilliseconds(start + age).UtcDateTime);
        var brief = basis.Brief with { Notices = [], Sources = [], Stock = null, JournalReady = null };
        if (aged || photo) brief = brief with { Plan = null };
        var prior = Guid.NewGuid();
        if (pending)
            brief = brief with { Notices = [new DutyNotice(prior, "Prepared gate notice", DateTimeOffset.FromUnixTimeMilliseconds(start).UtcDateTime, null)] };
        if (notice)
        {
            if (basis.Statement is not { Decision: "notice", Minutes: null, Note: { } text } ||
                !GuardInput.Timestamp(basis.Received, out var published)) throw new InvalidOperationException();
            brief = brief with { Notices = [new DutyNotice(basis.Id, text, published.UtcDateTime, null)], Plan = null };
        }
        var book = basis.Statement.Book;
        var statement = new DutyInput(id, book, OfflineDutyArea.Digest(book, brief), "accepted", "Synthetic offline recovery", true);
        if (brief.Plan?.Points is [var point] && point.Journal is { } journal)
            statement = statement with
            {
                Checks = [new DutyCheck(point.Id, "exception", false, "New damage during offline inspection", null, null, journal.Kind, point.Report?.Required)]
            };
        var duty = new OfflineDutyInput(statement, brief, [], Stock: basis.Brief.Stock);
        if (pending)
        {
            var inventory = duty.Stock!;
            var source = inventory.Units.Single(u => u.Kind == "material" && u.Balance == "17");
            var missing = Guid.NewGuid();
            var hash = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            var consume = new DutyMovement(missing, source.Item, "consume", source.Basis, source.Item,
                source.Basis, source.Place, null, false, null, hash, "2");
            duty = duty with
            {
                Active = [prior],
                OutdatedNotices = true,
                Provisional = [
                    new DutyObservation(Guid.NewGuid(), "Local gate correction", "notice", prior,
                        DateTimeOffset.FromUnixTimeMilliseconds(start + 60_000).UtcDateTime),
                    new DutyObservation(Guid.NewGuid(), "", "withdrawn", prior)
                ],
                Changes = [source with { Balance = "15", Pending = true, Uncertain = true, Last = missing }],
                Movements = [consume],
                Statement = statement with { Readings = [new(source.Item, source.Place, Quantity: "14")] }
            };
            var authority = new OfflineDutyAuthority("fixture", start + 8000, [statement.Revision],
                Stock: new("stock", start + 8000, inventory.Digest()));
            if (!duty.Valid(authority, id, start + 6006) || duty.Valid(authority, id, start + 8000))
                throw new InvalidOperationException("Duty stock admission failed");
        }
        if (notice)
        {
            statement = statement with
            {
                Decision = "notice", Note = "Use east gate", Target = basis.Id, Reason = "Private route correction", Minutes = "5"
            };
            duty = new OfflineDutyInput(statement, brief, [basis.Id]);
            var writer = new OfflineDutyAuthority("", 0, [statement.Revision], NoticeRevision: "synthetic", NoticeUntil: start + 8000);
            if (!duty.Valid(writer, id, start + 6006)) throw new InvalidOperationException("Notice window mismatch");
        }
        if (amend)
        {
            var change = DutyChange.From(basis, raw, receipt);
            brief = DutyChange.Context(basis.Brief);
            statement = new DutyInput(id, book, basis.Statement.Revision, "supplemented", "Private later reading", true,
                receipt, "Second count");
            duty = new OfflineDutyInput(statement, brief, [], Change: change);
            var authority = new OfflineDutyAuthority("synthetic", start + 8000, [OfflineDutyArea.Digest(book, brief)], Change: change);
            bool Valid(DutyInput input) => (duty with { Statement = input }).Valid(authority, id, start + 6006);
            if (!Valid(statement) || !Valid(statement with { Decision = "corrected" })
                || !Valid(statement with { Decision = "cancelled", Note = null })
                || Valid(statement with { Reason = null }) || Valid(statement with { Target = Guid.NewGuid() })
                || duty.Valid(authority with { Change = null }, id, start + 6006)
                || duty.Valid(authority, id, start + 8000))
                throw new InvalidOperationException("Personal amendment scope or validity mismatch");
        }
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (movementFile != null)
        {
            var view = await PreparedStock();
            var stock = await work.WithDutyBookings(site, DutyInventory.Project(view)!, [book!.Value], true, true);
            var material = stock.Units.Single(u => u.Kind == "material" && u.Balance == "16");
            var cabinet = stock.Units.Single(u => u.Kind == "place" && u.Name == "Cabinet B");
            var move = new Movement(Guid.NewGuid(), material.Item, material.Revision, view.Revision, material.Basis, "consume", true,
                Stock: new(material.Item, material.Place!.Value, "1", Previous: material.Basis));
            var body = JsonSerializer.SerializeToUtf8Bytes(new { tenant, site, endpoint, movement = move }, GuardInput.Json);
            var hash = SHA256.HashData(body);
            var evidence = new OfflineGuardProvenance(installation, grant, policy, "synthetic-restore", fingerprint,
                Stamp(3100), Stamp(3800), Stamp(3003), Convert.ToHexStringLower(hash), Convert.ToBase64String(body),
                Convert.ToBase64String(signer.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence)),
                Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo()), "")
            {
                Authority = new OfflineGuardAuthority(Guid.NewGuid(), Guid.NewGuid(), "synthetic", Stamp(0), Stamp(8000))
            };
            await File.WriteAllTextAsync(movementFile, JsonSerializer.Serialize(new Arrival(move, evidence), GuardInput.Json));
            var other = Guid.NewGuid();
            var plan = JsonSerializer.Deserialize<DutyPlan>(await File.ReadAllTextAsync(movementFile + ".plan"), GuardInput.Json)!;
            brief = brief with { Plan = plan };
            var finding = new DutyCheck(plan.Points.Single().Id, "exception", false, "Replacement used", null, null, "entry", Movement: move.Id);
            statement = statement with { Checks = [finding], Revision = OfflineDutyArea.Digest(book, brief) };
            duty = new OfflineDutyInput(statement, brief, [], Stock: stock,
                Changes: [material with { Balance = "15", Last = move.Id, Pending = true, Uncertain = true },
                    cabinet with { SealVersion = other, Pending = true, Uncertain = true }],
                Movements: [new(move.Id, move.Item, move.Kind, move.Previous, move.Item, move.Previous,
                    material.Place, null, false, null, evidence.EndpointPayloadDigest, "1"),
                    new(other, cabinet.Item, "seal", cabinet.Basis, null, null, null, null, true, cabinet.SealBasis,
                        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)), null)]);
            if (!stock.Accepts(duty.Changes, duty.Movements) || !duty.EffectiveBrief().Stock!.Linked())
                throw new InvalidOperationException("Invalid stock fixture");
        }
        var encoded = (await Console.In.ReadToEndAsync()).Trim();
        var bytes = Convert.FromBase64String(encoded);
        if (photo && bytes.Length == 0) throw new InvalidOperationException("Expected a synthetic photograph");
        GuardAttachmentInput[]? uploads = null;
        OfflineGuardOriginal[]? originals = null;
        if (bytes.Length != 0)
        {
            if (!GuardAttachmentValidation.Available.JpegReady)
                throw new InvalidOperationException("The duty fixture requires the synthetic guard-validator and JPEG decoder.");
            uploads = [new("captured", bytes, Stamp(5000))];
            originals = [new("image/jpeg", bytes.Length.ToString(System.Globalization.CultureInfo.InvariantCulture),
                Convert.ToHexStringLower(SHA256.HashData(bytes)), "captured", Stamp(5000))];
        }
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            grant, installation, endpoint, tenant, site, policy, membership, credentialFingerprint = fingerprint,
            proofEarliest = start + 897, proofLatest = start + 3003, captureEarliest = start + 3894, captureLatest = start + 6006,
            timing = new OfflineTiming(100, 2000, 5000), record = new { requestId = id }, duty, originals
        }, GuardInput.Json);
        var digest = SHA256.HashData(payload);
        var provenance = new OfflineGuardProvenance(installation, grant, policy, "synthetic-restore", fingerprint,
            Stamp(3894), Stamp(6006), Stamp(3003), Convert.ToHexStringLower(digest), Convert.ToBase64String(payload),
            Convert.ToBase64String(signer.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence)),
            Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo()), "")
        {
            WithholdingReason = held ? "authority-changed" : null,
            Authority = new OfflineGuardAuthority(Guid.NewGuid(), Guid.NewGuid(), "synthetic", Stamp(0), Stamp(8000))
        };
        var protection = new GuardAttachmentProtection(keys);
        var storage = new GuardAttachmentStorage(config);
        var result = await TenantWork.WithGuardValidationAsync(check =>
            work.WithUploads(check).StoreVerifiedDuty(site, duty, keys, protection, storage, uploads, originals, provenance,
                (position, checkpoint, null, false), amend ? basis : null));
        if (result is not IValueHttpResult { Value: GuardReceipt receiptState } || receiptState.State != (held ? "withheld" : "accepted"))
            throw new InvalidOperationException($"Duty fixture acceptance failed with HTTP {(result as IStatusCodeHttpResult)?.StatusCode}.");
        var repeated = await work.StoreVerifiedDuty(site, duty, keys, protection, storage, uploads, originals, provenance,
            (position + 1, null, digest, !held));
        if (repeated is not IValueHttpResult { Value: GuardReceipt replay } || replay != receiptState) throw new InvalidOperationException();
        if (uploads != null)
        {
            var changed = await work.StoreVerifiedDuty(site, duty, keys, protection, storage, null, originals, provenance,
                (position + 1, null, digest, !held));
            if (changed is not IStatusCodeHttpResult { StatusCode: 409 }) throw new InvalidOperationException();
        }
        if (historicalReviewer is Guid handler)
        {
            // Historical synthetic review for the actual retention service.
            // Live personal verification and review are exercised separately.
            if (!held || handler == membership) throw new InvalidOperationException();
            var reviewed = now.AddMinutes(1);
            var request = Guid.CreateVersion7(reviewed);
            var input = new DutyReviewInput(request, book, provenance.EndpointPayloadDigest, "excluded", "Independent fixture review");
            await using var sealedArchive = db.Command("""
                SELECT evidence::jsonb->>'commitment' FROM secpal.duty_capture
                WHERE tenant_id=$1 AND membership_id=$2 AND request_id=$3 AND declaration IS NULL
                """, tenant, membership, id);
            var commitment = (string)(await sealedArchive.ExecuteScalarAsync())!;
            var decision = JsonSerializer.Serialize(new
            {
                author = membership, original = id, commitment, input, recorded = GuardInput.Instant(reviewed)
            }, GuardInput.Json);
            var protectedReview = keys.CreateProtector("SecPal.Duty.Review.v1", tenant.ToString(), site.ToString(),
                handler.ToString(), request.ToString()).Protect(decision);
            await using var write = db.Command("""
                INSERT INTO secpal.duty_review(tenant_id,site_id,membership_id,request_id,author,original,recorded,proof)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                """, tenant, site, handler, request, membership, id, reviewed, protectedReview);
            await write.ExecuteNonQueryAsync();
        }
        await tx.CommitAsync();
        Console.WriteLine(id);
    }
}
