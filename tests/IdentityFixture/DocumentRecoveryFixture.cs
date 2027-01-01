// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using static SecPal.Documents.DocumentStatus;

internal static partial class PersonalDocumentFixture
{
    // The failed deletion and the following startup run in different
    // processes. Only the parent holds the still-authorized USER session.
    internal static async Task ErasureProcessAsync(string directory, string phase)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var control = Path.Combine(directory, "control");
        Check(File.GetUnixFileMode(Directory.GetFiles(control, "*.slot").Single()) == UnixFileMode.UserRead,
            "read-only synthetic slot required");
        await using var runtime = NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_RUNTIME_CONNECTION_FILE")!));
        using var store = new DocumentStorage(control, Path.Combine(directory, "content"),
            File.ReadAllBytes(Path.Combine(directory, "wrapping-key")));
        using var service = new PersonalDocuments(runtime, new IdentityProcess(), Origin, store,
            new Converter { Convert = _ => throw new InvalidOperationException() }, TimeProvider.System,
            NullLogger<PersonalDocuments>.Instance);
        var id = store.Slots().Single();
        if (phase == "restart")
        {
            Check(store.Closed(id) && store.Find(id) is null, "deny before startup sweep");
            try { await service.SweepAsync(); }
            catch (IOException) { return; }
            throw new InvalidOperationException("Startup must fail while slot cannot be erased.");
        }
        using var item = store.Find(id)!;
        Check(item.Status == Accepted && item.Expires > DateTimeOffset.UtcNow, "early purpose end");
        try { await service.EraseAsync(item.Case); }
        catch (UnauthorizedAccessException)
        {
            Check(store.Closed(item.Case.Id) && store.Find(item.Case.Id) is null, "deny on failed slot truncate");
            return;
        }
        throw new InvalidOperationException("Failed slot truncate must surface.");
    }

    private static async Task ReceiptRecoveryAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, DocumentCase target)
    {
        if (!OperatingSystem.IsLinux()) return;
        var control = Directory.CreateDirectory(Path.Combine(directory, "control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "content")).FullName;
        File.WriteAllBytes(Path.Combine(control, ".lock"), []);
        var key = RandomNumberGenerator.GetBytes(32);
        var clock = new Clock();
        DocumentStorage Storage() => new(control, content, key);
        var converter = new Converter { Convert = _ => Task.FromResult(Unclear()) };
        PersonalDocuments Service(DocumentStorage vault) => new(runtime, process, Origin, vault,
            converter, clock, NullLogger<PersonalDocuments>.Instance);
        foreach (var phase in new[] { "first", "fresh", "write", "rename", "published", "resubmitted", "final", "deadline" })
        {
            var request = target with { Id = Guid.NewGuid(), DeleteAt = clock.Now.AddHours(1) };
            await IssueAsync(db, request);
            var path = Path.Combine(control, $"{request.Id:N}.next");
            Guid slot, view = default;
            DocumentProof old;
            using (var vault = Storage())
            using (var service = Service(vault))
            {
                if (phase is "fresh" or "write")
                {
                    Check(await service.SubmitAsync(session, request, [1]) == Queued, "initial receipt");
                    clock.Now = clock.Now.AddMinutes(15);
                    await service.SweepAsync();
                    Check(vault.Closed(request.Id), "first receipt stays closed");
                }
                old = await ProofAsync(service, session, request, request.DeleteAt);
                slot = vault.Destination(request.Id).Slot;
                if (phase is "first" or "fresh" or "deadline")
                {
                    // Stop at the actual storage boundary: source flushed, queued slot not published.
                    using var entry = new DocumentEntry(request, clock.Now, Queued, SHA256.HashData(new byte[] { 2 }),
                        RandomNumberGenerator.GetBytes(32), Attempt: old.Attempt)
                    { SlotId = slot };
                    vault.StageOriginal(entry, [2]);
                    Check(vault.ReadOriginal(entry) is [2], "staged original");
                    if (phase == "deadline") clock.Now = request.DeleteAt;
                }
                else
                {
                    Check(await service.SubmitAsync(session, request, [2], attempt: old.Attempt, proof: old) == Queued &&
                        await service.ResumeAsync(session, request, proof: old) == LegibilityUnclear, "review before expiry");
                    using var item = vault.Find(request.Id)!;
                    view = item.ViewId;
                    clock.Now = item.Expires;
                    var mode = File.GetUnixFileMode(control);
                    if (phase != "rename") File.SetUnixFileMode(control, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                    else Directory.CreateDirectory(path);
                    try
                    {
                        var failed = false;
                        try { await service.SweepAsync(); }
                        catch (IOException) { failed = true; }
                        Check(failed && vault.Closed(slot) && vault.FindSlot(slot) is null &&
                            !Directory.EnumerateFileSystemEntries(content).Any(), "immediate deletion despite " + phase);
                    }
                    finally
                    {
                        File.SetUnixFileMode(control, mode);
                        if (phase == "rename") Directory.Delete(path);
                    }
                }
            }

            if (phase == "final")
            {
                using var vault = Storage();
                using var service = Service(vault);
                Check(await service.EraseAsync(request), "purpose end while retry publication is pending");
            }

            Guid? attempt = null;
            if (phase is "published" or "resubmitted")
                attempt = await PublishedAsync(request, old, phase == "resubmitted");
            for (var restart = 0; restart < 2 && phase is "first" or "fresh" or "write" or "rename"; restart++)
            {
                using var vault = Storage();
                using var service = Service(vault);
                await service.SweepAsync();
                var offer = await service.DescribeAsync(session, request, (_, _, _) => "", default);
                Check(vault.Closed(slot) && vault.FindSlot(slot) is null && vault.Closed(request.Id) &&
                    !Directory.EnumerateFileSystemEntries(content).Any() &&
                    !File.Exists(path + ".tmp") && !File.Exists(Path.Combine(control, $"{slot:N}.slot.tmp")) &&
                    await service.SubmitAsync(session, request, [2], attempt: old.Attempt, proof: old) == Unavailable &&
                    await service.DecideAsync(session, request, view, true, old, 2) == Unavailable &&
                    !await service.WritePageAsync(session, request, 1, new DefaultHttpContext(), view, old),
                    "no stale receipt or review: " + phase);
                attempt ??= offer?.Attempt;
                Check(offer is { Status: "open", ReviewId: null, PageCount: 0 } && offer.Attempt == attempt &&
                    offer.Attempt != old.Attempt && offer.Attempt != Guid.Empty &&
                    offer.DeleteAt == request.DeleteAt && offer.RetentionUntil == request.DeleteAt, "one fresh offer: " + phase);
                if (restart == 0) continue;
                if (phase is "fresh" or "write")
                    Check(await service.SubmitAsync(session, request, [3], attempt: offer!.Attempt,
                        proof: new(offer.Attempt, offer.Epoch, request.DeleteAt)) == Queued, "fresh submission");
                Check(await service.EraseAsync(request), "final erasure including unused offer");
            }
            for (var restart = 0; restart < 2; restart++)
            {
                using var vault = Storage();
                using var service = Service(vault);
                await service.SweepAsync();
                Check(await service.DescribeAsync(session, request, (_, _, _) => "", default) is null &&
                    await service.SubmitAsync(session, request, [4], attempt: attempt ?? default) == Unavailable &&
                    vault.Closed(slot) && vault.Closed(vault.Destination(request.Id).Slot) &&
                    !Directory.EnumerateFileSystemEntries(content).Any() && new FileInfo(Path.Combine(control, ".lock")).Length == 0,
                    "purpose end survives restart: " + phase);
            }
        }
        Console.WriteLine("Interrupted receipts, recovery before and after pointer publication, retry and final closure passed.");

        async Task<Guid> PublishedAsync(DocumentCase request, DocumentProof old, bool submit)
        {
            // Keep an unrelated erasure pending so the real, authenticated retirement
            // stays in the journal even after .next has been published.
            var other = request with { Id = Guid.NewGuid() };
            await IssueAsync(db, other);
            var blocked = Path.Combine(control, $"{other.Id:N}.slot");
            var journal = Path.Combine(control, ".lock");
            Guid next;
            long pending;
            using (var vault = Storage())
            using (var service = Service(vault))
            {
                Check(await service.SubmitAsync(session, other, [4]) == Queued, "independent receipt");
                File.SetUnixFileMode(blocked, UnixFileMode.UserRead);
                var retirement = new FileInfo(journal).Length;
                try
                {
                    await service.EraseAsync(other);
                    throw new InvalidOperationException("Read-only slot must prevent erasure.");
                }
                catch (UnauthorizedAccessException) { }
                pending = new FileInfo(journal).Length;
                vault.FinishRetirements(request.Id);
                next = vault.Destination(request.Id).Attempt;
                Check(vault.Closed(other.Id) && new FileInfo(blocked).Length > 0 &&
                    retirement > 0 && pending > retirement && new FileInfo(journal).Length == pending &&
                    next != Guid.Empty && next != old.Attempt, "published with outstanding erasures");
                if (submit)
                    Check(await service.SubmitAsync(session, request, [3], attempt: next,
                        proof: await ProofAsync(service, session, request, request.DeleteAt)) == Queued, "new source before restart");
            }

            for (var restart = 0; restart < 2; restart++)
            {
                if (restart == 1) File.SetUnixFileMode(blocked, DocumentVault.PrivateFile);
                using var vault = Storage();
                using var service = Service(vault);
                var failed = false;
                try { await service.SweepAsync(); }
                catch (IOException) { failed = true; }
                Check(failed == (restart == 0) && new FileInfo(journal).Length == (failed ? pending : 0) &&
                    vault.Closed(other.Id) && vault.Closed(request.Id), "independent cleanup gates startup");
                using var item = vault.Find(request.Id);
                Check(vault.Destination(request.Id).Attempt == next &&
                    (submit ? item is { Status: Queued } && item.Attempt == next && vault.ReadOriginal(item) is [3] : item is null),
                    "replayed retirement must preserve the published attempt and source");
                if (failed) continue;
                var current = await service.DescribeAsync(session, request, (_, _, _) => "", default);
                Check(current?.Attempt == next && current.Status == (submit ? "queued" : "open") &&
                    current.RetentionUntil == request.DeleteAt &&
                    await service.SubmitAsync(session, request, [2], attempt: old.Attempt, proof: old) == Unavailable &&
                    await service.EraseAsync(request), "only the published attempt survives replay");
            }
            return next;
        }
    }

    private static async Task ReplacementRecoveryAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, DocumentCase target)
    {
        if (!OperatingSystem.IsLinux()) return;
        var control = Directory.CreateDirectory(Path.Combine(directory, "control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "content")).FullName;
        File.WriteAllBytes(Path.Combine(control, ".lock"), []);
        var key = RandomNumberGenerator.GetBytes(32);
        var clock = new Clock();
        PersonalDocuments Service(DocumentStorage vault) => new(runtime, process, Origin, vault,
            new Converter { Convert = _ => Task.FromResult(Unclear()) }, clock, NullLogger<PersonalDocuments>.Instance);
        foreach (var phase in new[] { "unlink", "interrupted", "expired", "final" })
        {
            var request = target with { Id = Guid.NewGuid(), DeleteAt = clock.Now.AddHours(1) };
            await IssueAsync(db, request);
            var folder = Path.Combine(content, request.Id.ToString("N"));
            Guid view;
            DocumentProof proof;
            using (var vault = new DocumentStorage(control, content, key))
            using (var service = Service(vault))
            {
                Check(await service.SubmitAsync(session, request, [1]) == Queued &&
                    await service.ResumeAsync(session, request) == LegibilityUnclear, "before failed replacement");
                using var item = vault.Find(request.Id)!;
                view = item.ViewId;
                proof = await ProofAsync(service, session, request, clock.Now.AddMinutes(10));
                var mode = File.GetUnixFileMode(folder);
                File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                try
                {
                    var failed = false;
                    try { await service.DecideAsync(session, request, view, false, proof, 0); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { failed = true; }
                    Check(failed && Directory.Exists(folder) &&
                        await service.StatusAsync(session, request) == Unavailable &&
                        await service.SubmitAsync(session, request, [2]) == Unavailable,
                        "failed removal is neither a live review nor an upload slot");
                }
                finally { File.SetUnixFileMode(folder, mode); }
                if (phase == "interrupted") Directory.Delete(folder, recursive: true);
                if (phase == "final") Check(await service.EraseAsync(request), "final erasure supersedes replacement");
                if (phase == "expired") clock.Now = request.DeleteAt;
            }
            using var restored = new DocumentStorage(control, content, key);
            using var resumed = Service(restored);
            await resumed.SweepAsync();
            Check(!Directory.Exists(folder) && await resumed.DecideAsync(session, request, view, true, proof, 2) == Unavailable,
                "cleanup without decision replay");
            if (phase is "expired" or "final")
            {
                Check(restored.Closed(request.Id) && await resumed.SubmitAsync(session, request, [2]) == Unavailable,
                    "no reopening after deadline or final erasure");
                continue;
            }
            await using var membership = db.Command("""
                UPDATE secpal.tenant_membership m SET state = $1 FROM secpal.personal_document_request r
                WHERE r.id = $2 AND (m.tenant_id, m.id) = (r.tenant_id, r.membership_id)
                """, "suspended", request.Id);
            Check(await membership.ExecuteNonQueryAsync() == 1, "suspend before replacement");
            using (var blocked = restored.Find(request.Id)!)
                Check(await resumed.DescribeAsync(session, request, (_, _, _) => "", default) is null &&
                    await resumed.SubmitAsync(session, request, [2], attempt: blocked.Attempt) == Unavailable,
                    "cleanup alone does not grant another upload");
            membership.Parameters[0].Value = "active";
            Check(await membership.ExecuteNonQueryAsync() == 1, "restore membership");
            Check(await resumed.StatusAsync(session, request) == AwaitingReplacement, "recover replacement: " + phase);
            using var open = restored.Find(request.Id)!;
            await resumed.SweepAsync();
            using var again = restored.Find(request.Id)!;
            Check(open.Attempt != Guid.Empty && open.Attempt == again.Attempt && open.Expires == request.DeleteAt &&
                open.Key.Length == 0 && open.Pages is null && open.Digest.Length == 0 &&
                await resumed.SubmitAsync(session, request, [1]) == Unavailable &&
                await resumed.SubmitAsync(session, request, [2], attempt: open.Attempt) == Queued &&
                await resumed.SubmitAsync(session, request, [3], attempt: open.Attempt) == Unavailable &&
                await resumed.EraseAsync(request), "one fresh replacement within original deadline");
        }
    }

    private static async Task RestartErasureAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, DocumentCase target)
    {
        if (!OperatingSystem.IsLinux()) return;
        target = target with { DeleteAt = DateTimeOffset.FromUnixTimeSeconds(target.DeleteAt.ToUnixTimeSeconds()) };
        var control = Directory.CreateDirectory(Path.Combine(directory, "control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "content")).FullName;
        var key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(Path.Combine(directory, "wrapping-key"), key);
        File.WriteAllBytes(Path.Combine(control, ".lock"), []);
        PersonalDocuments Service(DocumentStorage vault) => new(runtime, process, Origin, vault,
            new Converter { Convert = _ => Task.FromResult(Complete()) }, TimeProvider.System,
            NullLogger<PersonalDocuments>.Instance);
        await IssueAsync(db, target);
        DocumentSelection selection;
        using (var vault = new DocumentStorage(control, content, key))
        using (var service = Service(vault))
        {
            Check(await service.SubmitAsync(session, target, [1]) == Queued &&
                await service.ResumeAsync(session, target) == Accepted, "accepted before early erasure");
            using var item = vault.Find(target.Id)!;
            vault.SaveText(item, 2, [new("Former", new(0, 0, 1, 1))]);
            await AllowAsync(db, new(target.Id, item.ViewId, ""), pdf: true);
            selection = new(target, item.ViewId);
            Check(await service.WritePageAsync(session, target, 2, new DefaultHttpContext()), "live USER before erasure");
            using var output = new MemoryStream();
            var http = new DefaultHttpContext();
            http.Response.Body = output;
            await service.SearchAsync(session, [selection], "Former", http);
            using var result = JsonDocument.Parse(output.ToArray());
            Check(result.RootElement.GetProperty("hits").GetArrayLength() == 1, "live search before erasure");
        }

        var slot = Path.Combine(control, $"{target.Id:N}.slot");
        var folder = Path.Combine(content, target.Id.ToString("N"));
        var length = new FileInfo(slot).Length;
        var mode = File.GetUnixFileMode(slot);
        var directoryMode = File.GetUnixFileMode(control);
        async Task Run(string phase)
        {
            using var child = Process.Start(new ProcessStartInfo("dotnet")
            {
                ArgumentList = { typeof(PersonalDocumentFixture).Assembly.Location, "document-recovery", phase },
                Environment = { ["SECPAL_TEST_FIXTURE"] = directory }
            })!;
            try { await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15)); }
            catch (TimeoutException)
            {
                child.Kill();
                await child.WaitForExitAsync();
                throw;
            }
            Check(child.ExitCode == 0, $"erasure process: {phase}");
        }

        File.SetUnixFileMode(slot, UnixFileMode.UserRead);
        File.SetUnixFileMode(control, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            await Run("interrupt");
            Check(length > 0 && new FileInfo(slot).Length == length &&
                Directory.GetFiles(folder, "*", SearchOption.AllDirectories).Length == 4, "failed before marker, no restore");

            await Run("restart");
            using var vault = new DocumentStorage(control, content, key);
            using var service = Service(vault);
            Check(await service.StatusAsync(session, target) == Unavailable &&
                !await service.WritePageAsync(session, target, 2, new DefaultHttpContext()) &&
                await service.ResumeAsync(session, target) == Unavailable &&
                await service.SubmitAsync(session, target, [1]) == Unavailable, "no use or replay on restart");
            await NoUseAsync(service, session, selection);

            // A second completed erasure must not retire the first intent.
            File.SetUnixFileMode(control, directoryMode);
            var other = target with { Id = Guid.NewGuid() };
            await IssueAsync(db, other);
            Check(await service.SubmitAsync(session, other, [2]) == Queued && await service.EraseAsync(other),
                "independent cleanup during slot failure");
        }
        finally
        {
            File.SetUnixFileMode(control, directoryMode);
            File.SetUnixFileMode(slot, mode);
        }

        using var reopened = new DocumentStorage(control, content, key);
        using var retry = Service(reopened);
        Check(reopened.Closed(target.Id), "intent survives independent cleanup");
        await retry.SweepAsync();
        Check(new FileInfo(slot).Length == 0 && !Directory.Exists(folder) &&
            await retry.SubmitAsync(session, target, [2]) == Unavailable, "retry erased source, both pages and OCR");
        await DenyAsync(db, new(target.Id, selection.ViewId!.Value, ""));
        var torn = Directory.CreateDirectory(Path.Combine(directory, "incomplete-control")).FullName;
        var empty = Directory.CreateDirectory(Path.Combine(directory, "empty-content")).FullName;
        File.WriteAllBytes(Path.Combine(torn, ".lock"), [1]);
        try
        {
            using var invalid = new DocumentStorage(torn, empty, key);
            throw new InvalidOperationException("Incomplete intent must block startup.");
        }
        catch (EndOfStreamException) { }
        Console.WriteLine("Failed slot truncate and process exit: USER denied, independent cleanup and joint retry passed.");
    }

    // Synthetic expectations outside both snapshots. No session, document key or payload.
    private sealed record RecoveryPair(uint Database, DocumentSelection Erased, DocumentSelection Kept);

    internal static async Task RecoveryAsync(string directory, string phase)
    {
        var control = Path.Combine(directory, "control");
        var content = Path.Combine(directory, phase is "prepare" or "erase" ? "live" : "restored");
        var key = Path.Combine(directory, "wrapping-key");
        var expectations = Path.Combine(directory, "cases.json");
        if (phase == "prepare")
        {
            Check(!Directory.EnumerateFileSystemEntries(directory).Any(), "empty private fixture required");
            Directory.CreateDirectory(control);
            Directory.CreateDirectory(content);
            File.WriteAllBytes(Path.Combine(control, ".lock"), []);
            File.WriteAllBytes(key, RandomNumberGenerator.GetBytes(32));
        }
        await using var db = new NpgsqlConnection(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!));
        await db.OpenAsync();
        await using var runtime = NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_RUNTIME_CONNECTION_FILE")!));
        await using var oid = db.Command("SELECT oid FROM pg_database WHERE datname = current_database()");
        var database = (uint)(await oid.ExecuteScalarAsync())!;
        await using var app = await runtime.OpenConnectionAsync();
        await using var same = app.Command(oid.CommandText);
        Check(await same.ExecuteScalarAsync() is uint id && id == database, "runtime database");
        var process = new IdentityProcess();
        using var store = new DocumentStorage(control, content, File.ReadAllBytes(key));
        var converter = new Converter { Convert = _ => Task.FromResult(Complete()) };
        using var service = new PersonalDocuments(runtime, process, Origin, store, converter, TimeProvider.System,
            NullLogger<PersonalDocuments>.Instance);
        if (phase == "prepare")
        {
            var pair = await PrepareAsync(db, database, process, service, store);
            File.WriteAllText(expectations, JsonSerializer.Serialize(pair));
            Console.WriteLine("Two accepted synthetic qualifications with distinct originals, views, OCR and use decisions.");
            return;
        }

        var expected = JsonSerializer.Deserialize<RecoveryPair>(File.ReadAllText(expectations))!;
        Check((phase == "restore") == (database != expected.Database), "separate restore database");
        var erased = expected.Erased.Target;
        var kept = expected.Kept.Target;
        var stale = Path.Combine(content, erased.Id.ToString("N"));
        if (phase != "restore")
        {
            await using var live = db.Command("""
                SELECT EXISTS (SELECT FROM secpal.live_installation_identity WHERE origin = $1)
                   AND (SELECT count(*) FROM secpal.identity_account) = 1
                   AND EXISTS (SELECT FROM secpal.identity_account WHERE id = $2)
                """, Origin, kept.Account);
            Check(await live.ExecuteScalarAsync() is true, "current synthetic installation only");
        }
        if (phase == "erase")
        {
            foreach (var selection in new[] { expected.Erased, expected.Kept })
                await DenyAsync(db, new(selection.Target.Id, selection.ViewId!.Value, ""));
            await using var logout = db.Command("DELETE FROM secpal.identity_session WHERE account_id = $1", kept.Account);
            Check(await logout.ExecuteNonQueryAsync() == 1, "end source session");
            Check(await service.EraseAsync(erased) && store.Closed(erased.Id) && !Directory.Exists(stale), "purpose ended");
            Console.WriteLine("Both use decisions revoked, session ended, first slot closed and live tree removed.");
            return;
        }

        Check(store.Closed(erased.Id) && store.Find(erased.Id) is null, "independent closure before sweep");
        var fresh = new ManagedSession(kept.Account, RandomNumberGenerator.GetBytes(32));
        if (phase == "restore")
        {
            await CheckRestoreAsync(db, service, store, expected, content, stale, fresh);
            return;
        }

        // Only on the independent current database. Never insert authority into a restore.
        Check(phase == "current" && !Directory.Exists(stale), "reopen after reconciliation");
        await service.SweepAsync();
        await using var login = db.Command("""
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
            SELECT $1, account_id, $2, now() + interval '5 minutes', id, generation
            FROM secpal.identity_credential JOIN secpal.user_identity USING (account_id) WHERE account_id = $3
            """, fresh.Hash, process.Id, fresh.AccountId);
        Check(await login.ExecuteNonQueryAsync() == 1, "new synthetic session on current database");
        Check((await service.RequestsAsync(fresh, erased.Id, default)).Single() == erased, "assignment still authorized");
        Check(await service.DescribeAsync(fresh, erased, (_, _, _) => "", default) is null &&
            await service.StatusAsync(fresh, erased) == Unavailable &&
            !await service.WritePageAsync(fresh, erased, 2, new DefaultHttpContext()) &&
            await service.ResumeAsync(fresh, erased) == Unavailable &&
            await service.SubmitAsync(fresh, erased, [1]) == Unavailable &&
            await service.SubmitAsync(fresh, erased, [3]) == Unavailable && !Directory.Exists(stale), "no reading or replay");
        await NoUseAsync(service, fresh, expected.Erased);
        await NoUseAsync(service, fresh, expected.Kept);
        using var retained = store.Find(kept.Id)!;
        Check(retained.ViewId == expected.Kept.ViewId && store.ReadOriginal(retained) is [2] &&
            store.ReadPage(retained, 1).SequenceEqual(Page(1).Bytes) && store.ReadPage(retained, 2).SequenceEqual(Page(2).Bytes) &&
            store.ReadText(retained, 2) is [{ Text: "Current" }], "retained original, both pages and OCR");
        var http = new DefaultHttpContext();
        using var output = new MemoryStream();
        http.Response.Body = output;
        Check(await service.WritePageAsync(fresh, kept, 2, http) && output.Length > 0, "current raster access");
        Console.WriteLine("Fresh USER: no replay under live assignment; retained original, pages, OCR verified separately; raster only.");
    }

    private static async Task<RecoveryPair> PrepareAsync(NpgsqlConnection db, uint database, IdentityProcess process,
        PersonalDocuments service, DocumentStorage store)
    {
        var session = new ManagedSession(Guid.NewGuid(), RandomNumberGenerator.GetBytes(32));
        var first = new DocumentCase(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            session.AccountId, DocumentPurpose.Qualification, DateTimeOffset.FromUnixTimeSeconds(
                DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600), "Synthetic", "First aid");
        await SeedAsync(db, process, session, first.Tenant, first.Link, first.Period);
        async Task<DocumentSelection> Accept(DocumentCase target, byte source, string word)
        {
            await IssueAsync(db, target);
            Check(await service.SubmitAsync(session, target, [source]) == Queued &&
                await service.ResumeAsync(session, target) == Accepted, "accepted qualification only");
            using var item = store.Find(target.Id)!;
            store.SaveText(item, 2, [new(word, new(0, 0, 1, 1))]);
            await AllowAsync(db, new(target.Id, item.ViewId, ""), pdf: true);
            var selection = new DocumentSelection(target, item.ViewId);
            var http = new DefaultHttpContext();
            using var output = new MemoryStream();
            http.Response.Body = output;
            await service.SearchAsync(session, [selection], word, http);
            using var result = JsonDocument.Parse(output.ToArray());
            Check(result.RootElement.GetProperty("hits")[0].GetProperty("page").GetInt32() == 2, "search before backup");
            return selection;
        }
        return new RecoveryPair(database, await Accept(first, 1, "Former"),
            await Accept(first with { Id = Guid.NewGuid() }, 2, "Current"));
    }

    private static async Task CheckRestoreAsync(NpgsqlConnection db, PersonalDocuments service, DocumentStorage store,
        RecoveryPair expected, string content, string stale, ManagedSession fresh)
    {
        var erased = expected.Erased.Target;
        var kept = expected.Kept.Target;
        await using var isolated = db.Command("""
            SELECT NOT EXISTS (SELECT FROM secpal.identity_session)
               AND NOT EXISTS (SELECT FROM secpal.installation_identity_continuity)
               AND NOT EXISTS (SELECT FROM secpal.tenant_continuity)
               AND (SELECT count(*) FROM secpal.personal_document_release
                    WHERE allow_pdf AND (request_id, view_id) IN (($1,$2), ($3,$4))) = 2
            """, erased.Id, expected.Erased.ViewId!, kept.Id, expected.Kept.ViewId!);
        Check(await isolated.ExecuteScalarAsync() is true, "stale decisions without live authority");
        Check(new[] { "source", "view/1", "view/2", "view/ocr-2" }.All(file => File.Exists(Path.Combine(stale, file))),
            "old encrypted source, pages and OCR really restored");
        Check((await service.RequestsAsync(fresh, null, default)).Length == 0 &&
            await service.StatusAsync(fresh, kept) == Unavailable &&
            await service.SubmitAsync(fresh, erased, [1]) == Unavailable &&
            !await service.WritePageAsync(fresh, erased, 2, new DefaultHttpContext()), "no restored USER access");
        await NoUseAsync(service, fresh, expected.Kept);
        await NoUseAsync(service, fresh, expected.Erased);
        Console.WriteLine("Old DB and ciphertext present; no sessions, continuity or use from restored decisions.");

        // Check every retry, including when a previous sweep already purged the closed tree.
        var folder = Path.Combine(content, kept.Id.ToString("N"));
        foreach (var file in new[] { "view/2", "source", "view/ocr-2" })
        {
            var path = Path.Combine(folder, file);
            File.Move(path, path + ".held");
            var failed = false;
            try
            {
                if (file != "view/2") File.Copy(Path.Combine(folder, "view/1"), path);
                try { await service.SweepAsync(); }
                catch (IOException) { failed = true; }
            }
            finally { File.Move(path + ".held", path, overwrite: true); }
            Check(failed, $"incomplete or mismatched {file} must block restart");
            Check(!Directory.Exists(stale), "finish unrelated erasure even on failed restart");
        }
        await service.SweepAsync();
        Check(!Directory.Exists(stale) && store.Closed(erased.Id), "sweep purged only stale ciphertext");
        Console.WriteLine("Missing page and mismatched source/OCR blocked restart; repaired set reconciled under current control.");
    }

    private static async Task NoUseAsync(PersonalDocuments service, ManagedSession session, DocumentSelection selection)
    {
        var http = new DefaultHttpContext();
        Check(await service.TextAsync(session, selection, 2, false, http) is IStatusCodeHttpResult { StatusCode: 404 } &&
            await service.SearchAsync(session, [selection], "Former", http) is IStatusCodeHttpResult { StatusCode: 404 } &&
            await service.PdfAsync(session, selection, http) is IStatusCodeHttpResult { StatusCode: 404 }, "no text, search or PDF");
    }
}
