// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Documents;

internal sealed record DocumentSelection(DocumentCase Target, Guid? ViewId, DocumentProof? Proof = null);

internal sealed partial class PersonalDocuments
{
    private sealed record Permission(DocumentCase Target, Guid ViewId, Guid ReleaseId, bool Export, Guid AuthorityEpoch)
    {
        // Constructed only from a live source + text + search + copy release.
        internal bool Allows(DocumentUse use) => use switch
        {
            DocumentUse.CopyText or DocumentUse.Recognize => true,
            DocumentUse.Export => Export,
            _ => false
        };
    }

    private sealed record ReleasedDocument(DocumentEntry Entry, Permission Grant)
    {
        internal int Count => Entry.Pages!.Length;

        // A continuity check, never a capability. Derive only from the live
        // session, sealed entry and authoritative decision, not request data.
        internal string Binding(ManagedSession session) =>
            Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { session.Hash, Entry.Attempt, Grant })));
    }

    private static string Bindings(ManagedSession session, IEnumerable<ReleasedDocument> documents) =>
        string.Join('.', documents.Select(d => d.Binding(session)));

    // One barrier for the entire result, not a sequence of independently
    // authorized hits. No DB transaction spans an external OCR worker.
    private async Task<IResult> WithUseAsync(ManagedSession session, DocumentSelection[] selection,
        HttpContext http, Func<ReleasedDocument[], Func<Task<bool>>, CancellationToken, Task<IResult>> action)
    {
        var ids = selection.Select(s => s.Target.Id).ToArray();
        if (ids.Length is < 1 or > 16 || ids.Distinct().Count() != ids.Length ||
            selection.Any(s => s.Target.Account != session.AccountId || s.Target.Purpose != DocumentPurpose.Qualification))
            return Results.NotFound();

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        var token = limit.Token;
        await gate.WaitAsync(token);
        var entries = new List<DocumentEntry>();
        try
        {
            await using var db = await database.OpenConnectionAsync(token);
            await using var transaction = await db.BeginTransactionAsync(token);
            await db.LockLifecycleAsync(token, shared: true);
            foreach (var tenant in selection.Select(s => s.Target.Tenant).Distinct().Order())
                await TenantStore.LockAsync(db, "tenant", tenant.ToByteArray(bigEndian: true), token);
            await using var query = db.Command("""
                SELECT g.*, a.review_epoch FROM secpal.personal_document_use($1,$2,$3,$4,$5) g
                CROSS JOIN LATERAL secpal.personal_document_requests($1,$2,$3,$4,g.id) a
                ORDER BY g.id
                """,
                session.Hash, process.Id, origin, session.AccountId, ids);
            Task<Permission[]> ReadAsync() => TenantStore.ReadAsync(query, row => new Permission(
                new DocumentCase(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), session.AccountId,
                    DocumentPurpose.Qualification, row.GetDateTime(4), row.GetString(5), row.GetString(9)),
                row.GetGuid(6), row.GetGuid(7), row.GetBoolean(8), row.GetGuid(10)), token);
            var permissions = await ReadAsync();
            if (permissions.Length != ids.Length)
                return Results.NotFound();
            var documents = new List<ReleasedDocument>();
            foreach (var (target, view, proof) in selection)
            {
                var grant = permissions.SingleOrDefault(p => p.Target == target);
                if (grant is null || grant.ViewId == Guid.Empty || view is not null && view != grant.ViewId)
                    return Results.NotFound();
                var entry = store.Find(target.Id);
                if (entry is null)
                    return Results.NotFound();
                entries.Add(entry);
                if (!entry.SourceUseVerified || entry.Case != target || entry.ViewId != grant.ViewId || entry.Pages is not { Length: > 0 and <= DocumentLimits.Pages } ||
                    Current(entry) != DocumentStatus.Accepted)
                    return Results.NotFound();
                if (proof is not null && !Valid(proof, grant.AuthorityEpoch, entry.Attempt))
                    return Results.Conflict();
                documents.Add(new(entry, grant));
            }

            // The browser pins one binding per selected view, including
            // documents with no hits. Reject a changed decision before work.
            if (selection.Any(s => s is { Proof: not null, ViewId: not null }) &&
                http.Request.Headers["X-Document-Use"] != Bindings(session, documents))
                return Results.Conflict();

            async Task<bool> CurrentAsync() => (await ReadAsync()).SequenceEqual(permissions) &&
                entries.All(entry => Current(entry) == DocumentStatus.Accepted) &&
                selection.All(s => s.Proof is null || clock.GetUtcNow() < s.Proof.Expires);
            return await action(documents.ToArray(), CurrentAsync, token);
        }
        finally
        {
            foreach (var entry in entries) entry.Dispose();
            gate.Release();
        }
    }

    private static async Task<IResult> WriteAsync<T>(HttpContext http, T value, Func<Task<bool>> current,
        CancellationToken token)
    {
        if (!await current()) return Results.NotFound();
        await http.Response.WriteAsJsonAsync(value, token);
        return Results.Empty;
    }

    // Revalidate all selected documents in one snapshot, not by polling
    // individual grants which could change while a later request is pending.
    internal Task<IResult> CheckSearchAsync(ManagedSession session, DocumentSelection[] selection, HttpContext http) =>
        WithUseAsync(session, selection, http, (documents, current, token) =>
            WriteAsync(http, new { Binding = Bindings(session, documents) }, current, token));

    internal Task<IResult> UseAsync(ManagedSession session, DocumentCase target, HttpContext http, DocumentProof? proof = null) =>
        WithUseAsync(session, [new(target, null, proof)], http, (documents, current, token) =>
        {
            var document = documents[0];
            var permission = document.Grant;
            return WriteAsync(http, new { permission.ViewId, permission.Export, Binding = document.Binding(session) }, current, token);
        });
}
