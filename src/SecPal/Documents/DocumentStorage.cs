// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecPal.Documents;

internal enum DocumentPurpose { Qualification, RegisterCopy }
internal enum DocumentStatus { Unavailable, Queued, Retry, Rejected, Accepted, Busy, LegibilityUnclear, AwaitingReplacement, Replacing, Receiving }

// Resolved by the owning server workflow, never bound from a client DTO.
internal sealed record DocumentCase(Guid Id, Guid Tenant, Guid Link, Guid Period, Guid Account,
    DocumentPurpose Purpose, DateTimeOffset DeleteAt, string Employer, string Qualification);

internal sealed record PageSize(int Width, int Height);
internal sealed record DocumentEntry(DocumentCase Case, DateTimeOffset Received, DocumentStatus Status,
    byte[] Digest, byte[] Key, Guid ViewId = default, string? ContentType = null, PageSize[]? Pages = null, Guid Attempt = default,
    bool SourceUseVerified = false) : IDisposable
{
    // A request outlives rejected or expired receipts. Never recycle their slots.
    public Guid SlotId { get; init; } = Case.Id;

    internal DateTimeOffset Expires => Status is not (DocumentStatus.Accepted or DocumentStatus.AwaitingReplacement or DocumentStatus.Replacing) && Received.AddMinutes(15) < Case.DeleteAt
        ? Received.AddMinutes(15) : Case.DeleteAt;

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Key);
        CryptographicOperations.ZeroMemory(Digest);
    }
}

// One writer per instance. Control is independent of content restore. An empty slot
// is a permanent deny marker, never an invitation to generate a replacement key.
internal sealed class DocumentStorage : IDisposable
{
    private readonly string control;
    private readonly string content;
    private readonly byte[] wrappingKey;
    private readonly FileStream lease;
    // The pre-provisioned exclusive lease doubles as a write-ahead list of
    // opaque erasure intents. No new directory entry or writable slot is needed.
    // Even an intent not yet flushed (false) denies access in this process.
    private readonly Dictionary<Guid, bool> pendingErasure = [];
    // Only an authenticated retry record can advance an erased slot.
    private readonly Dictionary<Guid, Guid> pendingRetry = [];
    private const int IntentLength = 32;

    internal DocumentStorage(string control, string content, byte[] wrappingKey)
    {
        if (wrappingKey.Length != 32 || !Directory.Exists(control) || !Directory.Exists(content)
            || !Path.IsPathFullyQualified(control) || !Path.IsPathFullyQualified(content) || control == content)
            throw new InvalidOperationException("Private document storage required.");
        this.control = control;
        this.content = content;
        lease = new FileStream(Path.Combine(control, ".lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        try
        {
            Span<byte> record = stackalloc byte[IntentLength];
            var retry = new byte[2 * IntentLength];
            while (lease.Position < lease.Length)
            {
                lease.ReadExactly(record);
                Guid id;
                if (record.StartsWith("next"u8))
                {
                    record.CopyTo(retry);
                    lease.ReadExactly(retry.AsSpan(IntentLength));
                    var ids = Decrypt(retry.AsSpan(4), wrappingKey, "receipt-retirement");
                    id = new Guid(ids.AsSpan(0, 16));
                    pendingRetry[id] = new Guid(ids.AsSpan(16));
                }
                else if (!Guid.TryParseExact(Encoding.ASCII.GetString(record), "N", out id) || id == Guid.Empty)
                    throw new InvalidDataException("Invalid document erasure intent.");
                pendingErasure[id] = true;
            }
            this.wrappingKey = wrappingKey.ToArray();
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    private string Slot(Guid id) => Path.Combine(control, $"{id:N}.slot");
    private string Folder(Guid id) => Path.Combine(content, id.ToString("N"));
    private string Source(Guid id) => Path.Combine(Folder(id), "source");
    private string View(Guid id) => Path.Combine(Folder(id), "view");

    internal bool Closed(Guid id) => pendingErasure.ContainsKey(id) ||
        (File.Exists(Slot(id)) && new FileInfo(Slot(id)).Length == 0);

    private string Pointer(Guid request) => Path.Combine(control, $"{request:N}.next");

    private (Guid Old, Guid Next) ReadPointer(Guid request)
    {
        var bytes = Open(Pointer(request), wrappingKey, $"next:{request:N}", 32);
        if (bytes.Length != 32) throw new InvalidDataException();
        return (new Guid(bytes.AsSpan(0, 16)), new Guid(bytes.AsSpan(16)));
    }

    internal (Guid Slot, Guid Attempt) Destination(Guid request)
    {
        if (!File.Exists(Pointer(request))) return (request, Guid.Empty);
        var (old, next) = ReadPointer(request);
        if (!Closed(old) || pendingErasure.ContainsKey(old) || Directory.Exists(Folder(old)))
            throw new IOException("Previous intake cleanup pending.");
        return (next, next);
    }

    internal void RetireReceipt(DocumentEntry entry)
    {
        pendingRetry.Add(entry.SlotId, entry.Case.Id);
        Erase(entry.SlotId);
    }

    private void AdvanceReceipt(Guid request, Guid old)
    {
        var path = Pointer(request);
        // A crash after publication, or a settled record retained alongside
        // another failed erasure, must not advance a newer destination.
        if (File.Exists(path))
        {
            if (ReadPointer(request).Next != old) return;
        }
        else if (old != request)
            throw new IOException("Missing receipt destination.");
        File.Delete(path + ".tmp");
        Seal(path + ".tmp", wrappingKey, $"next:{request:N}",
            [.. old.ToByteArray(), .. Guid.NewGuid().ToByteArray()]);
        File.Move(path + ".tmp", path, overwrite: true);
    }

    internal void FinishRetirements(Guid request)
    {
        foreach (var (id, owner) in pendingRetry.ToArray())
            if (owner == request) Erase(id);
    }

    internal DocumentEntry? Find(Guid request) => FindSlot(Destination(request).Slot);

    internal DocumentEntry? FindSlot(Guid id)
    {
        ObjectDisposedException.ThrowIf(lease.SafeFileHandle.IsClosed, this);
        if (!File.Exists(Slot(id)) || Closed(id))
            return null;
        var bytes = Open(Slot(id), wrappingKey, $"slot:{id:N}", 16384);
        try
        {
            var entry = JsonSerializer.Deserialize<DocumentEntry>(bytes);
            return entry?.SlotId == id ? entry : throw new InvalidDataException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal void Enqueue(DocumentEntry entry, byte[] original, bool create = true)
    {
        var id = entry.SlotId;
        StageOriginal(entry, original, create);
        try
        {
            WriteSlot(entry, create && entry.Case.Purpose != DocumentPurpose.Qualification);
        }
        catch
        {
            RemoveContent(id);
            throw;
        }
    }

    internal void StageOriginal(DocumentEntry entry, byte[] original, bool create = true)
    {
        var id = entry.SlotId;
        // A replacement already has a durable keyless slot. Reserve a new
        // qualification before any content, never infer intent from a folder.
        if (create && entry.Case.Purpose == DocumentPurpose.Qualification)
            WriteSlot(new(entry.Case, entry.Received, DocumentStatus.Receiving, [], [], Attempt: entry.Attempt)
            { SlotId = id }, create: true);
        CreateDirectory(Folder(id));
        try { Seal(Source(id), entry.Key, $"original:{id:N}", original); }
        catch
        {
            RemoveContent(id);
            throw;
        }
    }

    internal void Save(DocumentEntry entry) => WriteSlot(entry);

    private void WriteSlot(DocumentEntry entry, bool create = false)
    {
        using var staged = PrepareSlot(entry, create);
        staged.Publish();
    }

    private sealed class StagedSlot(string slot, bool create) : IDisposable
    {
        internal string Temporary { get; } = slot + ".tmp";
        private bool published;

        internal void Publish()
        {
            File.Move(Temporary, slot, overwrite: !create);
            published = true;
        }

        public void Dispose()
        {
            if (!published) File.Delete(Temporary);
        }
    }

    private StagedSlot PrepareSlot(DocumentEntry entry, bool create = false)
    {
        var slot = Slot(entry.SlotId);
        if (!create && (!File.Exists(slot) || Closed(entry.SlotId)))
            throw new InvalidOperationException("Closed document.");
        var staged = new StagedSlot(slot, create);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(entry);
        try
        {
            Seal(staged.Temporary, wrappingKey, $"slot:{entry.SlotId:N}", bytes);
            return staged;
        }
        catch
        {
            staged.Dispose();
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal byte[] ReadOriginal(DocumentEntry entry)
    {
        var bytes = Open(Source(entry.SlotId), entry.Key, $"original:{entry.SlotId:N}", DocumentLimits.OriginalBytes);
        if (CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), entry.Digest))
            return bytes;
        CryptographicOperations.ZeroMemory(bytes);
        throw new InvalidDataException();
    }

    internal void SaveView(DocumentEntry accepted, IReadOnlyList<DocumentPage> pages)
    {
        var folder = View(accepted.SlotId);
        CreateDirectory(folder);
        foreach (var page in pages)
            Seal(Path.Combine(folder, page.Page.ToString()), accepted.Key, PageBinding(accepted, page.Page), page.Bytes);
    }

    internal byte[] ReadPage(DocumentEntry entry, int page) =>
        Open(Path.Combine(View(entry.SlotId), page.ToString()), entry.Key, PageBinding(entry, page), 8 << 20);

    private string TextPath(DocumentEntry item, int page) =>
        Path.Combine(View(item.SlotId), FormattableString.Invariant($"ocr-{page}"));

    // Authenticate one object at a time against the independent slot. No OCR
    // strings, rendered pages or replacement keys are needed during recovery.
    internal void VerifyContent(DocumentEntry item, CancellationToken token)
    {
        if (item.Status == DocumentStatus.AwaitingReplacement)
        {
            // A crash during a replacement upload, or an older content restore.
            RemoveContent(item.SlotId);
            return;
        }
        CryptographicOperations.ZeroMemory(ReadOriginal(item));
        if (item.Status is not (DocumentStatus.Accepted or DocumentStatus.LegibilityUnclear)) return;
        if (item.Pages is not { Length: > 0 and <= DocumentLimits.Pages }) throw new InvalidDataException();
        for (var page = 1; page <= item.Pages.Length; page++)
        {
            token.ThrowIfCancellationRequested();
            CryptographicOperations.ZeroMemory(ReadPage(item, page));
            if (OpenText(item, page) is { } text) CryptographicOperations.ZeroMemory(text);
        }
    }

    // Only completed OCR outcomes are cached. Missing files (including after a
    // restore) mean retry from the sealed raster, never from native PDF strings.
    private byte[]? OpenText(DocumentEntry item, int page)
    {
        try { return Open(TextPath(item, page), item.Key, "ocr:" + PageBinding(item, page), 1 << 20); }
        catch (FileNotFoundException) { return null; }
    }

    internal VisibleWord[]? ReadText(DocumentEntry item, int page)
    {
        if (OpenText(item, page) is not { } bytes) return null;
        try { return JsonSerializer.Deserialize<VisibleWord[]>(bytes) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal void SaveText(DocumentEntry item, int page, VisibleWord[] words)
    {
        var path = TextPath(item, page);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(words);
        try
        {
            if (bytes.Length > 1 << 20)
                throw new InvalidDataException();
            File.Delete(path + ".tmp");
            Seal(path + ".tmp", item.Key, "ocr:" + PageBinding(item, page), bytes);
            File.Move(path + ".tmp", path);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            File.Delete(path + ".tmp");
        }
    }

    private static string PageBinding(DocumentEntry entry, int page)
    {
        var size = entry.Pages![page - 1];
        return FormattableString.Invariant($"page:{entry.SlotId:N}:{entry.ViewId:N}:{page}:{entry.Pages.Length}:{size.Width}:{size.Height}");
    }

    private long? RecordErasure(Guid id)
    {
        if (pendingErasure.GetValueOrDefault(id)) return null;
        pendingErasure[id] = false;
        var offset = lease.Seek(0, SeekOrigin.End);
        if (offset % IntentLength != 0)
            throw new IOException("Incomplete document erasure intent.");
        if (pendingRetry.TryGetValue(id, out var request))
        {
            // Two fixed-size blocks: distinct tag and sealed old slot + request.
            var ids = Encrypt(wrappingKey, "receipt-retirement", [.. id.ToByteArray(), .. request.ToByteArray()]);
            lease.Write([.. "next"u8, .. ids]);
        }
        else
            lease.Write(Encoding.ASCII.GetBytes(id.ToString("N")));
        lease.Flush(flushToDisk: true);
        pendingErasure[id] = true;
        return offset;
    }

    internal async Task<DocumentStatus> DecideAsync(DocumentEntry item, bool readable,
        Func<Task<bool>> stillAuthorized, Func<bool> withinDeadlines)
    {
        var next = readable ? item with { Status = DocumentStatus.Accepted }
            : new DocumentEntry(item.Case, item.Received, DocumentStatus.Replacing, [], [], Attempt: Guid.NewGuid()) { SlotId = item.SlotId };
        using var staged = PrepareSlot(next);
        var authorized = await stillAuthorized();
        // Evaluate even on loss of authority: expired intake must be erased.
        if (!withinDeadlines() || !authorized) return DocumentStatus.Unavailable;
        staged.Publish();
        if (readable) return DocumentStatus.Accepted;

        // The keyless intent is committed. Cleanup no longer needs the review proof.
        FinishReplacement(next);
        return DocumentStatus.AwaitingReplacement;
    }

    internal void FinishReplacement(DocumentEntry intent)
    {
        if (intent.Status != DocumentStatus.Replacing || intent.Attempt == Guid.Empty)
            throw new InvalidDataException();
        File.Delete(Slot(intent.SlotId) + ".tmp");
        RemoveContent(intent.SlotId);
        Save(intent with { Status = DocumentStatus.AwaitingReplacement });
    }

    internal void Erase(Guid id)
    {
        long? appended;
        try { appended = RecordErasure(id); }
        finally
        {
            // Even a full intent store must not prevent dropping the key.
            // Propagate either failure; do not acknowledge partial cleanup.
            using var marker = CreateFile(Slot(id), FileMode.Create);
            marker.Flush(flushToDisk: true);
            try { File.Delete(Slot(id) + ".tmp"); }
            finally { RemoveContent(id); }

            // Even if the lease append failed, try publishing after freeing
            // space. A failed append still propagates; no partial success.
            if (pendingRetry.TryGetValue(id, out var request))
                AdvanceReceipt(request, id);
        }

        // Only trim our own append or a completely settled batch. Never
        // rewrite another outstanding intent. Replaying closed IDs is safe.
        var truncateTo = pendingErasure.Count == 1 ? 0 : appended;
        if (truncateTo is long length)
        {
            lease.SetLength(length);
            lease.Flush(flushToDisk: true);
        }
        pendingRetry.Remove(id);
        pendingErasure.Remove(id);
    }

    private void RemoveContent(Guid id)
    {
        try { Directory.Delete(Folder(id), recursive: true); }
        catch (DirectoryNotFoundException) { }
    }

    internal void RemoveView(Guid id)
    {
        try { Directory.Delete(View(id), recursive: true); }
        catch (DirectoryNotFoundException) { }
    }

    internal IEnumerable<Guid> Slots() => Directory.EnumerateFiles(control, "*.slot")
        .Select(path => Guid.ParseExact(Path.GetFileNameWithoutExtension(path), "N"));

    internal void RecoverReceipts()
    {
        foreach (var temp in Directory.EnumerateFiles(control, "*.next.tmp"))
            File.Delete(temp);
        foreach (var path in Directory.EnumerateFiles(control, "*.next"))
        {
            var request = Guid.ParseExact(Path.GetFileNameWithoutExtension(path), "N");
            var (old, _) = ReadPointer(request);
            if (!Closed(old) || pendingErasure.ContainsKey(old) || Directory.Exists(Folder(old)))
                Erase(old);
        }
    }

    internal IEnumerable<Guid> RecoverySet() => Slots()
        .Concat(Directory.EnumerateDirectories(content).Select(path => Guid.ParseExact(Path.GetFileName(path), "N")))
        .Concat(Directory.EnumerateFiles(control, "*.slot.tmp")
            .Select(path => Guid.ParseExact(Path.GetFileName(path)[..32], "N")))
        .Concat(pendingErasure.Keys).Distinct().ToArray();

    internal void Reconcile(Guid id)
    {
        if (pendingErasure.ContainsKey(id))
        {
            Erase(id);
            return;
        }
        File.Delete(Slot(id) + ".tmp");
        if (Directory.Exists(Folder(id)) && (!File.Exists(Slot(id)) || Closed(id)))
            Erase(id);
        else if (Directory.Exists(View(id)))
            foreach (var file in Directory.EnumerateFiles(View(id), "ocr-*.tmp"))
                File.Delete(file);
    }

    private static void CreateDirectory(string path)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        Directory.CreateDirectory(path, DocumentVault.PrivateDirectory);
    }

    private static FileStream CreateFile(string path, FileMode mode)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        return new FileStream(path, new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = DocumentVault.PrivateFile
        });
    }

    private static void Seal(string path, byte[] key, string binding, ReadOnlySpan<byte> bytes)
    {
        var encrypted = Encrypt(key, binding, bytes);
        using var output = CreateFile(path, FileMode.CreateNew);
        output.Write(encrypted);
        output.Flush(flushToDisk: true);
    }

    private static byte[] Encrypt(byte[] key, string binding, ReadOnlySpan<byte> bytes)
    {
        // v1: random 96-bit nonce, 128-bit tag, ciphertext. Never stage plaintext.
        var encrypted = new byte[28 + bytes.Length];
        RandomNumberGenerator.Fill(encrypted.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(encrypted.AsSpan(0, 12), bytes, encrypted.AsSpan(28), encrypted.AsSpan(12, 16),
            Encoding.UTF8.GetBytes("SecPal.Documents:v1:" + binding));
        return encrypted;
    }

    private static byte[] Open(string path, byte[] key, string binding, int limit)
    {
        using var input = File.OpenRead(path);
        if (input.Length <= 28 || input.Length > limit + 28)
            throw new InvalidDataException();
        var encrypted = new byte[input.Length];
        input.ReadExactly(encrypted);
        return Decrypt(encrypted, key, binding);
    }

    private static byte[] Decrypt(ReadOnlySpan<byte> encrypted, byte[] key, string binding)
    {
        var bytes = new byte[encrypted.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(encrypted[..12], encrypted[28..], encrypted[12..28], bytes,
            Encoding.UTF8.GetBytes("SecPal.Documents:v1:" + binding));
        return bytes;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(wrappingKey);
        lease.Dispose();
    }
}
