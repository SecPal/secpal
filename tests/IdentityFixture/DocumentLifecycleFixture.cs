// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using static SecPal.Documents.DocumentStatus;

internal static partial class PersonalDocumentFixture
{
    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UtcNow;
        internal TimeSpan Step;
        private string? staged;
        private DateTimeOffset deadline;

        internal void AdvanceWhenStaged(string control, Guid id, DateTimeOffset expires)
        {
            staged = Path.Combine(control, $"{id:N}.slot.tmp");
            deadline = expires;
        }

        public override DateTimeOffset GetUtcNow()
        {
            // Observe the actual closed, sealed file, not a particular count of clock reads.
            if (staged is not null && File.Exists(staged))
            {
                using var file = File.Open(staged, FileMode.Open, FileAccess.Read, FileShare.None);
                Check(file.Length > 28, "sealed decision prepared before publication");
                staged = null;
                Now = deadline;
            }
            var current = Now;
            Now += Step;
            return current;
        }
    }

    private sealed class Converter : IDocumentConverter
    {
        internal required Func<byte[], Task<DocumentConversion>> Convert { get; set; }
        public Task<DocumentConversion> ConvertAsync(byte[] original, CancellationToken token) => Convert(original);
    }

    // Synthetic outcome at the trusted boundary, not a register connector.
    private sealed class SyntheticReceipt(DocumentCase expected, byte[] digest) : IRegisterUploadVerifier
    {
        public Task<bool> VerifySuccessAsync(DocumentCase target, ReadOnlyMemory<byte> source,
            ReadOnlyMemory<byte> receipt, CancellationToken token) =>
            Task.FromResult(target == expected && source.Span.SequenceEqual(digest) && receipt.Span is [1]);
    }

    private static DocumentPage Page(int index)
    {
        using var buffer = new MemoryStream();
        using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, true))
            zlib.Write(Enumerable.Range(0, 18).Select(i => (byte)(i + index)).ToArray());
        return new(index, 2, 3, 2, buffer.ToArray());
    }

    private static byte[] Pixel()
    {
        using var buffer = new MemoryStream();
        using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, true))
            zlib.Write([1, 2, 3]);
        return buffer.ToArray();
    }

    private static DocumentConversion Unclear() =>
        new(DocumentConversionStatus.LegibilityUnclear, "application/pdf", [Page(1), Page(2)]);

    private static DocumentConversion Complete() =>
        new(DocumentConversionStatus.Success, "application/pdf", [Page(1), Page(2)], RecognitionUncertain: false, SourceUseVerified: true);

    private static async Task<DocumentProof> ProofAsync(PersonalDocuments service, ManagedSession session,
        DocumentCase request, DateTimeOffset expires)
    {
        var info = await service.DescribeAsync(session, request, (_, _, _) => "", default);
        return new(info!.Attempt, info.Epoch, expires);
    }

    private static async Task IssueAsync(NpgsqlConnection db, DocumentCase target)
    {
        await using var issue = db.Command("""
            WITH qualification AS (
                INSERT INTO secpal.employee_qualification (tenant_id, employee_id, title)
                SELECT tenant_id, employee_id, $7 FROM secpal.employee_membership WHERE tenant_id = $4 AND id = $5
                RETURNING id, evidence_version
            )
            INSERT INTO secpal.personal_document_request
                (id, tenant_id, employee_id, membership_id, link_id, period_id, tenant_epoch, identity_epoch, delete_at,
                 qualification_id, evidence_version, requested_by)
            SELECT $1, t.id, l.employee_id, m.id, l.id, $2, t.authority_epoch, u.authority_epoch, $3,
                q.id, q.evidence_version, l.linked_by
            FROM secpal.employee_membership l JOIN secpal.tenant t ON t.id = l.tenant_id
            JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (t.id, l.membership_id)
            JOIN secpal.user_identity u ON u.account_id = m.account_id
            CROSS JOIN qualification q
            WHERE t.id = $4 AND l.id = $5 AND m.account_id = $6
            """, target.Id, target.Period, target.DeleteAt, target.Tenant, target.Link, target.Account, target.Qualification);
        Check(await issue.ExecuteNonQueryAsync() == 1, "server issued request");
    }

    private static async Task LifecycleAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, Guid tenant, Guid link, Guid period)
    {
        var clock = new Clock();
        var key = RandomNumberGenerator.GetBytes(32);
        var original = RandomNumberGenerator.GetBytes(1024);
        var request = new DocumentCase(Guid.NewGuid(), tenant, link, period, session.AccountId,
            DocumentPurpose.Qualification, clock.Now.AddHours(1), "Synthetic", "First aid");
        await IssueAsync(db, request);
        await ReceiptRecoveryAsync(Path.Combine(directory, "receipt"), runtime, db, process, session, request);
        await ReplacementRecoveryAsync(Path.Combine(directory, "replacement"), runtime, db, process, session, request);
        await RestartErasureAsync(Path.Combine(directory, "early"), runtime, db, process, session,
            request with { Id = Guid.NewGuid() });
        var control = Directory.CreateDirectory(Path.Combine(directory, "control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "content")).FullName;
        File.WriteAllBytes(Path.Combine(control, ".lock"), []);
        var converter = new Converter
        {
            Convert = bytes =>
            {
                Check(bytes.SequenceEqual(original), "unchanged source after restart");
                return Task.FromResult(new DocumentConversion(DocumentConversionStatus.Pending, null, []));
            }
        };
        DocumentStorage Storage() => new(control, content, key);
        PersonalDocuments Service(DocumentStorage store, IRegisterUploadVerifier? register = null) =>
            new(runtime, process, Origin, store, converter, clock,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<PersonalDocuments>.Instance, register);

        var repeated = request with { Id = Guid.NewGuid() };
        await IssueAsync(db, repeated);
        DocumentProof old;
        using (var storage = Storage())
        using (var first = Service(storage))
        {
            var convert = converter.Convert;
            converter.Convert = _ => Task.FromResult(new DocumentConversion(DocumentConversionStatus.Rejected, null, []));
            old = await ProofAsync(first, session, repeated, repeated.DeleteAt);
            Check(await first.SubmitAsync(session, repeated, [1]) == Queued &&
                await first.ResumeAsync(session, repeated, proof: old) == Rejected && storage.Closed(repeated.Id),
                "refusal permanently closes the first receipt");
            converter.Convert = convert;
        }
        DocumentProof second;
        Guid oldView;
        using (var storage = Storage())
        using (var restarted = Service(storage))
        {
            await restarted.SweepAsync();
            var convert = converter.Convert;
            converter.Convert = _ => Task.FromResult(Unclear());
            second = await ProofAsync(restarted, session, repeated, repeated.DeleteAt);
            Check(second.Attempt != old.Attempt && await restarted.SubmitAsync(session, repeated, [2], proof: old) == Unavailable &&
                await restarted.SubmitAsync(session, repeated, [2], attempt: second.Attempt, proof: second) == Queued &&
                await restarted.ResumeAsync(session, repeated, proof: old) == Unavailable &&
                await restarted.ResumeAsync(session, repeated, proof: second) == LegibilityUnclear, "new receipt after refusal");
            using var entry = storage.Find(repeated.Id)!;
            oldView = entry.ViewId;
            clock.Now = entry.Expires;
            await restarted.SweepAsync();
            Check(storage.Closed(repeated.Id) && storage.Closed(entry.SlotId) &&
                !Directory.EnumerateFileSystemEntries(content).Any(), "expired review and source erased");
            converter.Convert = convert;
        }
        using (var storage = Storage())
        using (var again = Service(storage))
        {
            await again.SweepAsync();
            var convert = converter.Convert;
            converter.Convert = _ => Task.FromResult(Complete());
            var fresh = await ProofAsync(again, session, repeated, repeated.DeleteAt);
            Check(fresh.Attempt != old.Attempt && fresh.Attempt != second.Attempt &&
                await again.SubmitAsync(session, repeated, [3], attempt: second.Attempt, proof: second) == Unavailable &&
                await again.SubmitAsync(session, repeated, [3], attempt: fresh.Attempt, proof: fresh) == Queued &&
                await again.DecideAsync(session, repeated, oldView, true, second, 2) == Unavailable &&
                await again.ResumeAsync(session, repeated, proof: fresh) == Accepted, "fresh attempt after receipt expiry");
            using var acceptedAgain = storage.Find(repeated.Id)!;
            Check(acceptedAgain.Expires == repeated.DeleteAt && acceptedAgain.ViewId != oldView &&
                storage.ReadOriginal(acceptedAgain).SequenceEqual(new byte[] { 3 }) &&
                await again.EraseAsync(repeated) && storage.Closed(acceptedAgain.SlotId) &&
                await again.DescribeAsync(session, repeated, (_, _, _) => "", default) is null,
                "same retention, final erasure never rolls forward");
            converter.Convert = convert;
        }
        Console.WriteLine("Refusal and receipt expiry across restarts: fresh slots and confirmations, unchanged deadline.");

        var unclear = request with { Id = Guid.NewGuid(), DeleteAt = clock.Now.AddMinutes(3) };
        await IssueAsync(db, unclear);
        using (var storage = Storage())
        using (var first = Service(storage))
        {
            Check(await first.SubmitAsync(session, request with { Tenant = Guid.NewGuid() }, original) == Unavailable, "wrong employer");
            Check(await first.SubmitAsync(session, request, []) == Rejected, "empty upload");
            Check(await first.SubmitAsync(session, request, original) == Queued, "protected intake");
            async Task CheckDeadline(string state)
            {
                var info = await first.DescribeAsync(session, request, (_, _, _) => "", default);
                Check(info?.Status == state && info.DeleteAt == clock.Now.AddMinutes(15) &&
                    info.RetentionUntil == request.DeleteAt, "intake deadline: " + state);
            }
            await CheckDeadline("queued");
            Check(await first.SubmitAsync(session, request, original) == Queued, "duplicate");
            Check(await first.SubmitAsync(session, request, [1]) == Unavailable, "different source");
            Check(await first.ResumeAsync(session, request) == Retry, "technical interruption is not rejection");
            await CheckDeadline("retry");
            converter.Convert = _ => Task.FromResult(Unclear());
            Check(await first.SubmitAsync(session, unclear, original) == Queued &&
                await first.ResumeAsync(session, unclear) == LegibilityUnclear, "uncertain receipt");
            foreach (var file in Directory.GetFiles(control, "*.slot").Concat(Directory.GetFiles(content, "*", SearchOption.AllDirectories)))
                Check(File.ReadAllBytes(file).AsSpan().IndexOf(original) < 0, "plaintext source");
        }
        using var vault = Storage();
        var copy = request with { Id = Guid.NewGuid(), Purpose = DocumentPurpose.RegisterCopy };
        using var service = Service(vault, new SyntheticReceipt(copy, SHA256.HashData(original)));
        converter.Convert = _ => throw new InvalidOperationException("Reprocessed an inconclusive raster.");
        await service.SweepAsync();
        Check(await service.StatusAsync(session, request) == Retry, "pending across restart");
        Check(await service.ResumeAsync(session, unclear) == LegibilityUnclear &&
            await service.SubmitAsync(session, unclear, original) == LegibilityUnclear &&
            await service.SubmitAsync(session, unclear, [1]) == Unavailable, "no replay or replacement after restart");
        Guid review;
        using (var item = vault.Find(unclear.Id)!)
        {
            review = item.ViewId;
            Check(item.Expires == unclear.DeleteAt && review != Guid.Empty && item.Pages is { Length: 2 },
                "restart must retain the complete review, not extend its deadline");
        }
        var proof = await ProofAsync(service, session, unclear, clock.Now.AddMinutes(10));
        Task<DocumentStatus> Decide(DocumentCase candidate, bool readable) =>
            service.DecideAsync(session, candidate, review, readable, proof, 2);
        foreach (var changed in new[]
        {
            unclear with { Tenant = Guid.NewGuid() }, unclear with { Employer = "Changed" },
            unclear with { Purpose = DocumentPurpose.RegisterCopy }, unclear with { DeleteAt = request.DeleteAt },
            unclear with { Link = Guid.NewGuid() }, unclear with { Account = Guid.NewGuid() }
        })
            Check(await Decide(changed, true) == Unavailable && await Decide(changed, false) == Unavailable,
                "no review after a change of binding");
        await SetAccess(false);
        Check(await service.StatusAsync(session, unclear) == Unavailable &&
            await service.ResumeAsync(session, unclear) == Unavailable &&
            await Decide(unclear, true) == Unavailable && await Decide(unclear, false) == Unavailable,
            "revocation also blocks review");
        await SetAccess(true);
        Check(await Decide(unclear, true) == Unavailable && await Decide(unclear, false) == Unavailable,
            "a later grant cannot revive a decision");
        proof = await ProofAsync(service, session, unclear, clock.Now.AddMinutes(10));
        var secondPage = Path.Combine(content, unclear.Id.ToString("N"), "view", "2");
        var savedPage = File.ReadAllBytes(secondPage);
        File.Delete(secondPage);
        try
        {
            await Decide(unclear, true);
            throw new InvalidOperationException("Accepted despite missing second page.");
        }
        catch (FileNotFoundException) { }
        Check(await service.StatusAsync(session, unclear) == LegibilityUnclear, "no incomplete acceptance");
        File.WriteAllBytes(secondPage, savedPage);
        var outcomes = await Task.WhenAll(Decide(unclear, true), Decide(unclear, false));
        Check(outcomes.Count(status => status is Accepted or AwaitingReplacement) == 1 &&
            outcomes.Count(status => status == Unavailable) == 1, "exactly one concurrent decision");
        Check(await service.EraseAsync(unclear), "unclear receipt erased");
        Check(await service.StatusAsync(session, request with { Purpose = DocumentPurpose.RegisterCopy }) == Unavailable, "purpose");
        Check(await service.StatusAsync(session with { Hash = new byte[32] }, request) == Unavailable, "bad session");
        converter.Convert = async bytes =>
        {
            Check(bytes.SequenceEqual(original), "resume identical bytes");
            await SetAccess(false);
            return Complete();
        };
        Check(await service.ResumeAsync(session, request) == Unavailable, "permission lost during conversion");
        await SetAccess(true);
        converter.Convert = _ => Task.FromResult(Complete());
        Check(await service.ResumeAsync(session, request) == Accepted, "complete conversion");
        using (var item = vault.Find(request.Id)!)
        {
            Check(item.Status == Accepted && item.ViewId != Guid.Empty, "distinct derivative identity");
            Check(vault.ReadOriginal(item).SequenceEqual(original), "original fidelity");
            Check(vault.ReadPage(item, 2).SequenceEqual(Page(2).Bytes), "second derivative");
        }
        var source = Path.Combine(content, request.Id.ToString("N"), "source");
        var ciphertext = File.ReadAllBytes(source);
        ciphertext[^1] ^= 1;
        File.WriteAllBytes(source, ciphertext);
        using (var item = vault.Find(request.Id)!)
        {
            var authenticated = true;
            try { vault.ReadOriginal(item); }
            catch (AuthenticationTagMismatchException) { authenticated = false; }
            Check(!authenticated, "source tampering detected");
        }
        await SetAccess(false);
        Check(await service.StatusAsync(session, request) == Unavailable, "revocation");
        await SetAccess(true);
        Check(await service.EraseAsync(request), "authorized erasure");
        Empty(request);

        foreach (var failure in new DocumentConversion[]
        {
            new(DocumentConversionStatus.Rejected, null, []),
            new(DocumentConversionStatus.LegibilityUnclear, null, []),
            Complete() with { Pages = [Page(1), Page(2) with { Width = 1, Height = 1, Bytes = Pixel() }] },
            Unclear() with { Pages = [Unclear().Pages[0]] },
            Complete() with { Pages = [Page(1)] },
            Complete() with { Pages = [Page(2), Page(1)] },
            Complete() with { Pages = [Page(1), Page(2) with { Width = 1601 }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = [0] }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = Page(2).Bytes[..^1] }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = [.. Page(2).Bytes, 1] }] },
            Complete() with { ContentType = "image/png" },
            Complete() with { ContentType = "image/jpeg" },
            Complete() with { ContentType = "text/html" }
        })
        {
            var bad = request with { Id = Guid.NewGuid() };
            await IssueAsync(db, bad);
            converter.Convert = _ => Task.FromResult(failure);
            Check(await service.SubmitAsync(session, bad, original) == Queued, "intake before decision");
            Check(await service.ResumeAsync(session, bad) == Rejected, "reject incomplete or invalid output");
            Empty(bad);
            Check(await service.SubmitAsync(session, bad, original) == Unavailable, "no replay");
            Check(await service.EraseAsync(bad) &&
                await service.DescribeAsync(session, bad, (_, _, _) => "", default) is null,
                "trusted purpose end closes the unused successor");
        }

        var inFlight = request with { Id = Guid.NewGuid() };
        await IssueAsync(db, inFlight);
        var started = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource<DocumentConversion>(TaskCreationOptions.RunContinuationsAsynchronously);
        converter.Convert = bytes =>
        {
            started.SetResult(bytes);
            return finish.Task;
        };
        Check(await service.SubmitAsync(session, inFlight, original) == Queued, "before concurrent deletion");
        var processing = service.ResumeAsync(session, inFlight);
        var borrowed = await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (OperatingSystem.IsLinux())
        {
            var slot = Path.Combine(control, $"{inFlight.Id:N}.slot");
            var mode = File.GetUnixFileMode(slot);
            File.SetUnixFileMode(slot, UnixFileMode.UserRead);
            try
            {
                var failed = false;
                try { await service.EraseAsync(inFlight); }
                catch (UnauthorizedAccessException) { failed = true; }
                Check(failed && await service.StatusAsync(session, inFlight) == Unavailable, "failed erasure during conversion");
            }
            finally { File.SetUnixFileMode(slot, mode); }
        }
        var deletion = service.EraseAsync(inFlight);
        var sweep = service.SweepAsync();
        Check(await service.StatusAsync(session, inFlight) == Unavailable, "block immediately");
        Check(!deletion.IsCompleted && !sweep.IsCompleted, "no erasure acknowledgement while the worker holds bytes");
        var late = Complete();
        finish.SetResult(late);
        Check(await processing == Unavailable && await deletion, "late worker cannot revive");
        await sweep;
        Check(borrowed.All(b => b == 0) && late.Pages.All(p => p.Bytes.All(b => b == 0)), "clear working copies");
        Empty(inFlight);

        converter.Convert = _ => Task.FromResult(Complete());
        Check(await service.SubmitAsync(session, copy, original) == Queued, "register intake");
        Check(!await service.RegisterUploadedAsync(copy, new byte[] { 1 }), "selection");
        Check(await service.ResumeAsync(session, copy) == Accepted, "register conversion");
        Check(!await service.RegisterUploadedAsync(copy, new byte[] { 0 }), "no confirmed upload");
        var other = copy with { Id = Guid.NewGuid() };
        Check(await service.SubmitAsync(session, other, [1]) == Queued, "second copy");
        Check(await service.ResumeAsync(session, other) == Accepted, "second conversion");
        Check(!await service.RegisterUploadedAsync(other, new byte[] { 1 }), "confirmation for a different source");
        Check(await service.EraseAsync(other), "separate retention action");
        Check(await service.StatusAsync(session, copy) == Accepted, "failed transfer does not erase");
        var folder = Path.Combine(content, copy.Id.ToString("N"));
        var saved = Directory.GetFiles(folder, "*", SearchOption.AllDirectories)
            .ToDictionary(file => file, File.ReadAllBytes);
        Check(saved.Count == 3, "source and both pages");
        Check(await service.RegisterUploadedAsync(copy, new byte[] { 1 }), "confirmed upload erases");
        Empty(copy);
        foreach (var (file, bytes) in saved)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllBytes(file, bytes);
        }
        Check(await service.StatusAsync(session, copy) == Unavailable, "stale restored content not readable");
        await service.SweepAsync();
        Empty(copy);
        Check(await service.SubmitAsync(session, copy, original) == Unavailable, "no register replay");

        if (OperatingSystem.IsLinux())
        {
            var broken = request with { Id = Guid.NewGuid() };
            await IssueAsync(db, broken);
            Check(await service.SubmitAsync(session, broken, original) == Queued, "before failed unlink");
            var blocked = Path.Combine(content, broken.Id.ToString("N"));
            var permissions = File.GetUnixFileMode(blocked);
            File.SetUnixFileMode(blocked, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                var signaled = false;
                try { await service.EraseAsync(broken); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { signaled = true; }
                Check(signaled && Directory.Exists(blocked), "failed unlink is not success");
                Check(await service.StatusAsync(session, broken) == Unavailable, "inaccessible pending cleanup");
            }
            finally { File.SetUnixFileMode(blocked, permissions); }
            await service.SweepAsync();
            Empty(broken);
        }

        // Legacy unclear slots have no raster. Reconstruct once on explicit resume,
        // never as part of recovery, and never grant a new intake window.
        var legacy = request with { Id = Guid.NewGuid() };
        await IssueAsync(db, legacy);
        Check(await service.SubmitAsync(session, legacy, original) == Queued, "legacy receipt");
        using (var receipt = vault.Find(legacy.Id)!)
            vault.Save(receipt with { Status = LegibilityUnclear });
        var received = clock.Now;
        clock.Now = received.AddMinutes(2);
        var conversions = 0;
        converter.Convert = _ =>
        {
            conversions++;
            return Task.FromResult(new DocumentConversion(DocumentConversionStatus.Success, "application/pdf", [Page(1), Page(2)]));
        };
        await service.SweepAsync();
        await service.SweepAsync();
        Check(conversions == 0 && await service.StatusAsync(session, legacy) == Retry &&
            await service.ResumeAsync(session, legacy) == LegibilityUnclear &&
            await service.ResumeAsync(session, legacy) == LegibilityUnclear && conversions == 1, "one explicit reconstruction");
        using (var reviewItem = vault.Find(legacy.Id)!)
        {
            Check(reviewItem.Expires == received.AddMinutes(15), "legacy deadline unchanged");
            // Move across the proof deadline between the initial check and commit.
            foreach (var readable in new[] { true, false })
            {
                var expiring = await ProofAsync(service, session, legacy, clock.Now.AddSeconds(3));
                clock.Step = TimeSpan.FromSeconds(1);
                var outcome = await service.DecideAsync(session, legacy, reviewItem.ViewId, readable, expiring, 2);
                clock.Step = TimeSpan.Zero;
                Check(clock.Now >= expiring.Expires && outcome == Unavailable &&
                    await service.StatusAsync(session, legacy) == LegibilityUnclear, "expired proof cannot decide");
            }
        }
        clock.Now = received.AddMinutes(15);
        await service.SweepAsync();
        Empty(legacy);

        var delayed = request with { Id = Guid.NewGuid() };
        await IssueAsync(db, delayed);
        Check(await service.SubmitAsync(session, delayed, original) == Queued, "before processing deadline");
        var selection = await ProofAsync(service, session, delayed, clock.Now.AddMinutes(10));
        converter.Convert = _ =>
        {
            clock.Now = selection.Expires;
            return Task.FromResult(Unclear());
        };
        Check(await service.ResumeAsync(session, delayed, proof: selection) == Unavailable &&
            await service.StatusAsync(session, delayed) == Retry, "resume proof expired during processing");
        converter.Convert = _ =>
        {
            clock.Now += TimeSpan.FromMinutes(5);
            return Task.FromResult(Unclear());
        };
        Check(await service.ResumeAsync(session, delayed) == Unavailable, "intake expired during processing");
        Empty(delayed);

        converter.Convert = _ => Task.FromResult(Complete());
        var accepted = request with { Id = Guid.NewGuid(), DeleteAt = clock.Now.AddMinutes(5) };
        await IssueAsync(db, accepted);
        Check(await service.SubmitAsync(session, accepted, original) == Queued, "limited retention");
        Check(await service.ResumeAsync(session, accepted) == Accepted, "accepted before deadline");
        DocumentCase[] queue = [.. Enumerable.Range(0, 33).Select(_ => request with { Id = Guid.NewGuid() })];
        foreach (var item in queue)
            await IssueAsync(db, item);
        foreach (var waiting in queue[..32])
            Check(await service.SubmitAsync(session, waiting, original) == Queued, "queue");
        converter.Convert = _ => Task.FromResult(Unclear());
        Check(await service.ResumeAsync(session, queue[1]) == LegibilityUnclear, "unclear still occupies a slot");
        Check(await service.SubmitAsync(session, queue[^1], original) == Busy, "capacity is not rejection");
        Check(!vault.Closed(queue[^1].Id) && vault.Find(queue[^1].Id) is null, "overflow not persisted");
        clock.Now += TimeSpan.FromMinutes(5);
        await service.SweepAsync();
        Check(vault.Closed(accepted.Id) && await service.StatusAsync(session, queue[0]) == Queued, "independent deadlines");
        clock.Now += TimeSpan.FromMinutes(10);
        await service.SweepAsync();
        foreach (var expired in queue[..32])
            Empty(expired);
        foreach (var readable in new[] { true, false })
        {
            var candidate = request with { Id = Guid.NewGuid(), DeleteAt = clock.Now.AddHours(1) };
            await IssueAsync(db, candidate);
            Check(await service.SubmitAsync(session, candidate, original) == Queued &&
                await service.ResumeAsync(session, candidate) == LegibilityUnclear, "review before slow write");
            using var pending = vault.Find(candidate.Id)!;
            var slot = Path.Combine(control, $"{candidate.Id:N}.slot");
            var before = File.ReadAllBytes(slot);
            var shortProof = await ProofAsync(service, session, candidate, clock.Now.AddMinutes(10));
            clock.AdvanceWhenStaged(control, candidate.Id, shortProof.Expires);
            Check(await service.DecideAsync(session, candidate, pending.ViewId, readable, shortProof, 2) == Unavailable &&
                clock.Now == shortProof.Expires && !File.Exists(slot + ".tmp") && File.ReadAllBytes(slot).SequenceEqual(before) &&
                await service.StatusAsync(session, candidate) == LegibilityUnclear, $"proof expired during slot write: readable={readable}");

            var renewed = await ProofAsync(service, session, candidate, clock.Now.AddMinutes(10));
            Check(pending.Expires < renewed.Expires && renewed.Expires < candidate.DeleteAt, "intake expires first");
            clock.AdvanceWhenStaged(control, candidate.Id, pending.Expires);
            Check(await service.DecideAsync(session, candidate, pending.ViewId, readable, renewed, 2) == Unavailable &&
                clock.Now == pending.Expires && !File.Exists(slot + ".tmp"), $"intake expired during slot write: readable={readable}");
            Empty(candidate);
        }
        Console.WriteLine("Both decisions blocked after staging at proof and intake expiry; expired intake erased.");
        Console.WriteLine("Receipt binding, content restore, late worker, failed unlink, tampering and queue bounds passed.");
        Console.WriteLine("Protected intake, restart, permission changes, fidelity, rejection, expiry and erasure passed.");

        async Task SetAccess(bool enabled)
        {
            await using var update = db.Command("""
                UPDATE secpal.employment_period p SET personal_access = $1,
                    personal_access_months = CASE WHEN $1 THEN 0 END,
                    personal_access_epoch = CASE WHEN $1 THEN t.authority_epoch END
                FROM secpal.tenant t WHERE t.id = p.tenant_id AND p.id = $2
                """, enabled, period);
            Check(await update.ExecuteNonQueryAsync() == 1, "change personal access");
        }

        void Empty(DocumentCase deleted)
        {
            Check(vault.Find(deleted.Id) is null && vault.Closed(deleted.Id), "key erased and case closed");
            Check(!Directory.EnumerateFileSystemEntries(content).Any(), "all content erased");
        }
    }
}
