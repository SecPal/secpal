// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;
using static SecPal.Documents.DocumentStatus;

namespace SecPal.Documents;

// Supplied only by a qualified register adapter. It must authenticate successful
// upload of this exact copy, not selection, dispatch or subsequent approval.
internal interface IRegisterUploadVerifier
{
    Task<bool> VerifySuccessAsync(DocumentCase target, ReadOnlyMemory<byte> digest,
        ReadOnlyMemory<byte> receipt, CancellationToken token);
}

// One singleton, including the hosted expiry sweep. No live endpoint or
// production registration until the owning workflow and custody are qualified.
internal sealed partial class PersonalDocuments(NpgsqlDataSource database, IdentityProcess process, string origin,
    DocumentStorage store, IDocumentConverter converter, TimeProvider clock, ILogger<PersonalDocuments> logger,
    IRegisterUploadVerifier? register = null, IHostApplicationLifetime? lifetime = null) : BackgroundService
{
    private readonly SemaphoreSlim gate = new(1);
    private readonly SemaphoreSlim worker = new(1);
    private sealed record Processing(Guid Id, CancellationTokenSource Stop, TaskCompletionSource Cleared);
    private Processing? active;
    private bool recoveryVerified;

    internal Task<DocumentStatus> SubmitAsync(ManagedSession session, DocumentCase target, byte[] original,
        CancellationToken token = default, Guid attempt = default, DocumentProof? proof = null) => AuthorizedAsync(session, target, epoch =>
    {
        if (original.Length is 0 or > DocumentLimits.OriginalBytes)
            return Rejected;
        var destination = store.Destination(target.Id);
        using var prior = store.FindSlot(destination.Slot);
        if (attempt != (prior?.Attempt ?? destination.Attempt) || prior is not null && prior.Case != target ||
            proof is not null && !Valid(proof, epoch, attempt))
            return Unavailable;
        if (prior is not null)
        {
            var state = Current(prior);
            if (state != AwaitingReplacement)
                return CryptographicOperations.FixedTimeEquals(prior.Digest, SHA256.HashData(original))
                    ? state : Unavailable;
        }
        if (store.Closed(destination.Slot))
            return Unavailable;

        var waiting = 0;
        foreach (var id in store.Slots())
        {
            using var item = store.FindSlot(id);
            if (item?.Status is Queued or Retry or LegibilityUnclear && ++waiting >= 32)
                return Busy;
        }
        using var entry = new DocumentEntry(target, clock.GetUtcNow(), Queued, SHA256.HashData(original),
            RandomNumberGenerator.GetBytes(32), Attempt: attempt)
        { SlotId = destination.Slot };
        if (proof is not null && !Valid(proof, epoch, attempt)) return Unavailable;
        store.Enqueue(entry, original, create: prior is null);
        return Queued;
    }, token);

    internal Task<DocumentStatus> StatusAsync(ManagedSession session, DocumentCase target,
        CancellationToken token = default, Guid? attempt = null) => AuthorizedAsync(session, target, _ =>
    {
        using var entry = store.Find(target.Id);
        return entry?.Case == target && (attempt is null || entry.Attempt == attempt) ? Current(entry) : Unavailable;
    }, token);

    // Reopen only under a current USER session. Never persist a bearer/session
    // or hold a database transaction while the isolated converter is running.
    internal async Task<DocumentStatus> ResumeAsync(ManagedSession session, DocumentCase target,
        CancellationToken token = default, DocumentProof? proof = null)
    {
        var attempt = proof?.Attempt ?? Guid.Empty;
        if (!await worker.WaitAsync(0, token))
            return await StatusAsync(session, target, token, attempt);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        byte[]? original = null;
        DocumentConversion? result = null;
        try
        {
            var status = await AuthorizedAsync(session, target, epoch =>
            {
                using var item = store.Find(target.Id);
                if (item?.Case != target || item.Attempt != attempt || proof is not null && !Valid(proof, epoch, attempt))
                    return Unavailable;
                var state = Current(item);
                if (state is Queued or Retry)
                {
                    original = store.ReadOriginal(item);
                    store.Save(item with { Status = Retry });
                    active = new(target.Id, timeout, new(TaskCreationOptions.RunContinuationsAsynchronously));
                }
                return state;
            }, token);
            if (original is null)
                return status;

            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                result = await converter.ConvertAsync(original, timeout.Token);
                if (result.Status != DocumentConversionStatus.Rejected)
                    timeout.Token.ThrowIfCancellationRequested();
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                token.ThrowIfCancellationRequested();
                return await StatusAsync(session, target, token, attempt);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(original);
            }

            if (result.Status == DocumentConversionStatus.Pending)
                return await StatusAsync(session, target, token, attempt);
            var review = result.Status == DocumentConversionStatus.LegibilityUnclear ||
                result.Status == DocumentConversionStatus.Success && result.RecognitionUncertain &&
                target.Purpose == DocumentPurpose.Qualification;
            if (review && target.Purpose != DocumentPurpose.Qualification)
                return await StatusAsync(session, target, token, attempt);
            if (!ConvertedPages.Complete(result))
            {
                // A definitive rejection cannot be kept by logging out or
                // aborting the caller just before cleanup.
                await gate.WaitAsync();
                try
                {
                    using var item = store.Find(target.Id);
                    if (item?.Case != target || item.Attempt != attempt || item.Status != Retry)
                        return Unavailable;
                    Retire(item, clock.GetUtcNow());
                    return Rejected;
                }
                finally { gate.Release(); }
            }

            return await AuthorizedAsync(session, target, async (epoch, stillAuthorized) =>
            {
                using var item = store.Find(target.Id);
                if (item?.Case != target || item.Attempt != attempt || Current(item) != Retry ||
                    proof is not null && !Valid(proof, epoch, attempt))
                    return Unavailable;
                var converted = item with
                {
                    Status = review ? LegibilityUnclear : Accepted,
                    ViewId = Guid.NewGuid(),
                    ContentType = result.ContentType,
                    SourceUseVerified = result.SourceUseVerified,
                    Pages = result.Pages.Select(p => new PageSize(p.Width, p.Height)).ToArray()
                };
                store.RemoveView(item.SlotId);
                try
                {
                    store.SaveView(converted, result.Pages);
                    // Session or deadline can expire while flushing the pages.
                    if (await stillAuthorized() && Current(item) == Retry &&
                        (proof is null || Valid(proof, epoch, attempt)))
                    {
                        store.Save(converted);
                        return converted.Status;
                    }
                    store.RemoveView(item.SlotId);
                    return Unavailable;
                }
                catch
                {
                    store.RemoveView(item.SlotId);
                    throw;
                }
            }, token);
        }
        finally
        {
            if (original is not null)
                CryptographicOperations.ZeroMemory(original);
            if (result is not null)
                foreach (var page in result.Pages)
                    CryptographicOperations.ZeroMemory(page.Bytes);
            await FinishWorkerAsync();
        }
    }

    private async Task FinishWorkerAsync()
    {
        await gate.WaitAsync();
        try
        {
            active?.Cleared.SetResult();
            active = null;
        }
        finally
        {
            gate.Release();
            worker.Release();
        }
    }

    // Internal only. The owning workflow must independently authorize the whole
    // unredacted revision for both source and business uses. Not a USER grant.
    internal async Task<PdfExport?> ExportAsync(ManagedSession session, DocumentCase target, Guid viewId,
        Func<ManagedSession, DocumentCase, Guid, DocumentUse, bool> allowed, CancellationToken token = default)
    {
        PdfExport? output = null;
        try
        {
            // Keep the storage gate through cleanup: no erasure acknowledgement
            // while a decrypted snapshot is still being assembled or checked.
            var status = await AuthorizedAsync(session, target, async (_, stillAuthorized) =>
            {
                using var item = store.Find(target.Id);
                if (item?.Case != target || Current(item) != Accepted || viewId == Guid.Empty ||
                    item.ViewId != viewId || item.Pages is not { Length: > 0 and <= DocumentLimits.Pages })
                    return Unavailable;

                bool Permitted(DocumentUse use) => allowed(session, target, viewId, use);
                bool Released() => Permitted(DocumentUse.Export) && Permitted(DocumentUse.CopyText);
                if (!Released()) return Unavailable;
                try { output = ExportView(item, Permitted, includeOcr: false, token); }
                catch (UnauthorizedAccessException) { return Unavailable; }
                return output is not null && await stillAuthorized() && Current(item) == Accepted && Released()
                    ? Accepted : Unavailable;
            }, token);
            token.ThrowIfCancellationRequested();
            if (status != Accepted) return null;
            var result = output;
            output = null; // Delivery and clearing are now the caller's responsibility.
            return result;
        }
        finally
        {
            if (output is not null) CryptographicOperations.ZeroMemory(output.Bytes);
        }
    }

    // Privileged lifecycle operations only. Never map these to USER routes.
    internal async Task<bool> EraseAsync(DocumentCase target)
    {
        Task drained = Task.CompletedTask;
        await gate.WaitAsync();
        try
        {
            // Never acknowledge purpose end on a predecessor awaiting roll-forward.
            store.FinishRetirements(target.Id);
            var destination = store.Destination(target.Id);
            using var entry = store.FindSlot(destination.Slot);
            // A trusted purpose end also closes a fresh, as yet unused attempt.
            if (entry is not null && entry.Case != target ||
                entry is null && destination.Attempt == Guid.Empty && !store.Closed(destination.Slot))
                return false;
            if (active?.Id == target.Id)
                drained = Task.WhenAll(active.Stop.CancelAsync(), active.Cleared.Task);
            store.Erase(destination.Slot);
        }
        finally { gate.Release(); }
        // Never hold the gate while waiting for the worker's finally block.
        await drained;
        return true;
    }

    internal async Task<bool> RegisterUploadedAsync(DocumentCase target, ReadOnlyMemory<byte> receipt,
        CancellationToken token = default)
    {
        if (register is null || target.Purpose != DocumentPurpose.RegisterCopy || receipt.IsEmpty)
            return false;
        byte[] digest;
        await gate.WaitAsync(token);
        try
        {
            using var item = store.Find(target.Id);
            if (item?.Case != target || Current(item) != Accepted)
                return false;
            digest = item.Digest.ToArray();
        }
        finally { gate.Release(); }
        try
        {
            return await register.VerifySuccessAsync(target, digest, receipt, token) && await EraseAsync(target);
        }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    internal async Task SweepAsync(CancellationToken token = default)
    {
        Task drained = Task.CompletedTask;
        await gate.WaitAsync(token);
        try
        {
            var failed = false;
            if (!recoveryVerified) store.RecoverReceipts();
            foreach (var id in store.RecoverySet())
            {
                try
                {
                    store.Reconcile(id);
                    using var item = store.FindSlot(id);
                    if (item is null) continue;
                    var status = Current(item);
                    if (item.Status == Replacing && !store.Closed(id))
                    {
                        store.FinishReplacement(item);
                        continue;
                    }
                    // Old unclear receipts predate stored review pages. Only
                    // explicit resume may reconstruct them, under live access.
                    if (status == LegibilityUnclear && item.ViewId == Guid.Empty && item.Pages is null)
                    {
                        store.Save(item with { Status = Retry });
                        store.RemoveView(id);
                        CryptographicOperations.ZeroMemory(store.ReadOriginal(item));
                        continue;
                    }
                    if (status is Queued or Retry) store.RemoveView(id);
                    // The initial sweep gates startup. Do not reread the entire
                    // store every 15 seconds, or skip verification after a failure.
                    if (!recoveryVerified && !store.Closed(id)) store.VerifyContent(item, token);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
                {
                    failed = true;
                }
            }
            if (failed)
                throw new IOException("Incomplete document recovery or cleanup.");
            recoveryVerified = true;
            if (active is not null && active.Stop.IsCancellationRequested)
                drained = active.Cleared.Task;
        }
        finally { gate.Release(); }
        await drained;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (lifetime is null) throw new InvalidOperationException("Document host required.");
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var start = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, lifetime.ApplicationStopping);
        await started.Task.WaitAsync(stop.Token);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15), clock);
        await using var listener = new DocumentListener(database, origin);
        do
        {
            try
            {
                await SweepAsync(stop.Token);
                await listener.AnnounceAsync(stop.Token);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NpgsqlException)
            {
                await listener.DisconnectAsync();
                logger.LogError("Document service not ready; check cleanup, storage and database.");
            }
        } while (await timer.WaitForNextTickAsync(stop.Token));
    }

    private DocumentStatus Current(DocumentEntry entry) => Current(entry, clock.GetUtcNow());

    private DocumentStatus Current(DocumentEntry entry, DateTimeOffset now)
    {
        if (entry.Status == Receiving)
        {
            Retire(entry, now);
            return Unavailable;
        }
        if (now < entry.Received)
            return Unavailable;
        if (now < entry.Expires)
            return entry.Status == Replacing ? Unavailable : entry.Status;
        if (active?.Id == entry.Case.Id)
            _ = active.Stop.CancelAsync();
        Retire(entry, now);
        return Unavailable;
    }

    private void Retire(DocumentEntry entry, DateTimeOffset now)
    {
        if (entry.Case.Purpose == DocumentPurpose.Qualification && now < entry.Case.DeleteAt &&
            entry.Status is Receiving or Queued or Retry or LegibilityUnclear)
            store.RetireReceipt(entry);
        else
            store.Erase(entry.SlotId);
    }

    private Task<DocumentStatus> AuthorizedAsync(ManagedSession session, DocumentCase target,
        Func<Guid, DocumentStatus> action, CancellationToken token) =>
        AuthorizedAsync(session, target, (epoch, _) => Task.FromResult(action(epoch)), token);

    private async Task<DocumentStatus> AuthorizedAsync(ManagedSession session, DocumentCase target,
        Func<Guid, Func<Task<bool>>, Task<DocumentStatus>> action, CancellationToken token)
    {
        if (target.Account != session.AccountId || target.Id == Guid.Empty || !Enum.IsDefined(target.Purpose))
            return Unavailable;
        await gate.WaitAsync(token);
        try
        {
            await using var db = await database.OpenConnectionAsync(token);
            await using var transaction = await db.BeginTransactionAsync(token);
            await db.LockLifecycleAsync(token, shared: true);
            await TenantStore.LockAsync(db, "tenant", target.Tenant.ToByteArray(bigEndian: true), token);
            await using var access = target.Purpose == DocumentPurpose.Qualification
                ? db.Command("""
                    SELECT review_epoch FROM secpal.personal_document_requests($1,$2,$3,$4,$5)
                    WHERE (tenant_id,link_id,period_id,delete_at,employer,title) = ($6,$7,$8,$9,$10,$11)
                    """, session.Hash, process.Id, origin, session.AccountId, target.Id, target.Tenant, target.Link,
                    target.Period, target.DeleteAt, target.Employer, target.Qualification)
                : db.Command("SELECT secpal.personal_document_access($1, $2, $3, $4, $5, $6, $7)",
                    session.Hash, process.Id, origin, session.AccountId, target.Tenant, target.Link, target.Period);
            var grant = await access.ExecuteScalarAsync(token);
            if (grant is not (true or Guid) || target.DeleteAt <= clock.GetUtcNow()) return Unavailable;
            async Task<bool> StillAuthorized() =>
                grant.Equals(await access.ExecuteScalarAsync(token)) && target.DeleteAt > clock.GetUtcNow();
            return await action(grant is Guid epoch ? epoch : Guid.Empty, StillAuthorized);
        }
        finally { gate.Release(); }
    }
}
