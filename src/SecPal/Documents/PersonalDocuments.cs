// SPDX-FileCopyrightText: 2026 SecPal Contributors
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
internal sealed class PersonalDocuments(NpgsqlDataSource database, IdentityProcess process, string origin,
    DocumentStorage store, IDocumentConverter converter, TimeProvider clock) : BackgroundService
{
    private readonly SemaphoreSlim gate = new(1);
    private readonly SemaphoreSlim worker = new(1);

    internal Task<DocumentStatus> SubmitAsync(ManagedSession session, DocumentCase target, byte[] original,
        CancellationToken token = default) => AuthorizedAsync(session, target, () =>
    {
        if (original.Length is 0 or > 32 << 20)
            return Rejected;
        using var prior = store.Find(target.Id);
        if (prior is not null)
        {
            return prior.Case == target && CryptographicOperations.FixedTimeEquals(prior.Digest, SHA256.HashData(original))
                ? Current(prior) : Unavailable;
        }
        if (store.Closed(target.Id))
            return Unavailable;

        var waiting = 0;
        foreach (var id in store.Slots())
        {
            using var item = store.Find(id);
            if (item?.Status is Queued or Retry && ++waiting >= 32)
                return Busy;
        }
        using var entry = new DocumentEntry(target, clock.GetUtcNow(), Queued, SHA256.HashData(original),
            RandomNumberGenerator.GetBytes(32));
        store.Enqueue(entry, original);
        return Queued;
    }, token);

    internal Task<DocumentStatus> StatusAsync(ManagedSession session, DocumentCase target,
        CancellationToken token = default) => AuthorizedAsync(session, target, () =>
    {
        using var entry = store.Find(target.Id);
        return entry?.Case == target ? Current(entry) : Unavailable;
    }, token);

    // Reopen only under a current USER session. Never persist a bearer/session
    // or hold a database transaction while the isolated converter is running.
    internal async Task<DocumentStatus> ResumeAsync(ManagedSession session, DocumentCase target,
        CancellationToken token = default)
    {
        if (!await worker.WaitAsync(0, token))
            return await StatusAsync(session, target, token);

        byte[]? original = null;
        DocumentConversion? result = null;
        try
        {
            var status = await AuthorizedAsync(session, target, () =>
            {
                using var item = store.Find(target.Id);
                if (item?.Case != target)
                    return Unavailable;
                var state = Current(item);
                if (state is Queued or Retry)
                {
                    original = store.ReadOriginal(item);
                    store.Save(item with { Status = Retry });
                }
                return state;
            }, token);
            if (original is null)
                return status;

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                result = await converter.ConvertAsync(original, timeout.Token);
                timeout.Token.ThrowIfCancellationRequested();
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                token.ThrowIfCancellationRequested();
                return await StatusAsync(session, target, token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(original);
            }

            if (result.Status == DocumentConversionStatus.Pending)
                return await StatusAsync(session, target, token);
            if (!ConvertedPages.Complete(result))
            {
                // A definitive rejection cannot be kept by logging out or
                // aborting the caller just before cleanup.
                await EraseAsync(target);
                return Rejected;
            }

            return await AuthorizedAsync(session, target, () =>
            {
                using var item = store.Find(target.Id);
                if (item?.Case != target || Current(item) != Retry)
                    return Unavailable;
                var accepted = item with
                {
                    Status = Accepted,
                    ViewId = Guid.NewGuid(),
                    ContentType = result.ContentType,
                    Pages = result.Pages.Select(p => new PageSize(p.Width, p.Height)).ToArray()
                };
                store.RemoveView(target.Id);
                store.SaveView(accepted, result.Pages);
                if (Current(item) == Unavailable)
                    return Unavailable;
                store.Save(accepted);
                return Accepted;
            }, token);
        }
        finally
        {
            if (original is not null)
                CryptographicOperations.ZeroMemory(original);
            if (result is not null)
                foreach (var page in result.Pages)
                    CryptographicOperations.ZeroMemory(page.Bytes);
            worker.Release();
        }
    }

    // Privileged lifecycle operations only. Never map these to USER routes.
    internal async Task<bool> EraseAsync(DocumentCase target)
    {
        await gate.WaitAsync();
        try
        {
            using var entry = store.Find(target.Id);
            if (entry?.Case != target && !store.Closed(target.Id))
                return false;
            store.Erase(target.Id);
            return true;
        }
        finally { gate.Release(); }
    }

    internal async Task<bool> RegisterUploadedAsync(DocumentCase target, ReadOnlyMemory<byte> receipt,
        IRegisterUploadVerifier verifier, CancellationToken token = default)
    {
        if (target.Purpose != DocumentPurpose.RegisterCopy || receipt.IsEmpty)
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
            return await verifier.VerifySuccessAsync(target, digest, receipt, token) && await EraseAsync(target);
        }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    internal async Task SweepAsync(CancellationToken token = default)
    {
        await gate.WaitAsync(token);
        try
        {
            store.Reconcile();
            foreach (var id in store.Slots())
            {
                using var item = store.Find(id);
                if (item is not null)
                    Current(item);
            }
        }
        finally { gate.Release(); }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15), clock);
        do
        {
            await SweepAsync(stoppingToken);
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private DocumentStatus Current(DocumentEntry entry)
    {
        var now = clock.GetUtcNow();
        if (now >= entry.Received && now < entry.Expires)
            return entry.Status;
        store.Erase(entry.Case.Id);
        return Unavailable;
    }

    private async Task<DocumentStatus> AuthorizedAsync(ManagedSession session, DocumentCase target,
        Func<DocumentStatus> action, CancellationToken token)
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
            await using var access = db.Command("SELECT secpal.personal_document_access($1, $2, $3, $4, $5, $6, $7)",
                session.Hash, process.Id, origin, session.AccountId, target.Tenant, target.Link, target.Period);
            if (await access.ExecuteScalarAsync(token) is not true || target.DeleteAt <= clock.GetUtcNow())
                return Unavailable;
            return action();
        }
        finally { gate.Release(); }
    }
}
