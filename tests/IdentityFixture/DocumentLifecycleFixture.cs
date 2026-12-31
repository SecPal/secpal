// SPDX-FileCopyrightText: 2026 SecPal Contributors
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
        public override DateTimeOffset GetUtcNow() => Now;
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
            zlib.Write([(byte)index, 2, 3]);
        return new(index, 2, 1, 1, buffer.ToArray());
    }

    private static DocumentConversion Complete() =>
        new(DocumentConversionStatus.Success, "application/pdf", [Page(1), Page(2)]);

    private static async Task LifecycleAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, Guid tenant, Guid link, Guid period)
    {
        var clock = new Clock();
        var key = RandomNumberGenerator.GetBytes(32);
        var original = RandomNumberGenerator.GetBytes(1024);
        var request = new DocumentCase(Guid.NewGuid(), tenant, link, period, session.AccountId,
            DocumentPurpose.Qualification, clock.Now.AddHours(1));
        var control = Directory.CreateDirectory(Path.Combine(directory, "control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "content")).FullName;
        var converter = new Converter
        {
            Convert = bytes =>
            {
                Check(bytes.SequenceEqual(original), "unchanged source after restart");
                return Task.FromResult(new DocumentConversion(DocumentConversionStatus.Pending, null, []));
            }
        };
        DocumentStorage Storage() => new(control, content, key);
        PersonalDocuments Service(DocumentStorage store) => new(runtime, process, Origin, store, converter, clock);

        using (var storage = Storage())
        using (var first = Service(storage))
        {
            Check(await first.SubmitAsync(session, request with { Tenant = Guid.NewGuid() }, original) == Unavailable, "wrong employer");
            Check(await first.SubmitAsync(session, request, []) == Rejected, "empty upload");
            Check(await first.SubmitAsync(session, request, original) == Queued, "protected intake");
            Check(await first.SubmitAsync(session, request, original) == Queued, "duplicate");
            Check(await first.SubmitAsync(session, request, [1]) == Unavailable, "different source");
            Check(await first.ResumeAsync(session, request) == Retry, "technical interruption is not rejection");
            foreach (var file in Directory.GetFiles(control, "*.slot").Concat(Directory.GetFiles(content, "*", SearchOption.AllDirectories)))
                Check(File.ReadAllBytes(file).AsSpan().IndexOf(original) < 0, "plaintext source");
        }
        using var vault = Storage();
        using var service = Service(vault);
        Check(await service.StatusAsync(session, request) == Retry, "pending across restart");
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
        await SetAccess(false);
        Check(await service.StatusAsync(session, request) == Unavailable, "revocation");
        await SetAccess(true);
        Check(await service.EraseAsync(request), "authorized erasure");
        Empty(request);

        foreach (var failure in new DocumentConversion[]
        {
            new(DocumentConversionStatus.Rejected, null, []),
            Complete() with { Pages = [Page(1)] },
            Complete() with { Pages = [Page(2), Page(1)] },
            Complete() with { Pages = [Page(1), Page(2) with { Width = 1601 }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = [0] }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = Page(2).Bytes[..^1] }] },
            Complete() with { Pages = [Page(1), Page(2) with { Bytes = [.. Page(2).Bytes, 1] }] },
            Complete() with { ContentType = "text/html" }
        })
        {
            var bad = request with { Id = Guid.NewGuid() };
            converter.Convert = _ => Task.FromResult(failure);
            Check(await service.SubmitAsync(session, bad, original) == Queued, "intake before decision");
            Check(await service.ResumeAsync(session, bad) == Rejected, "reject incomplete or invalid output");
            Empty(bad);
            Check(await service.SubmitAsync(session, bad, original) == Unavailable, "no replay");
        }

        var inFlight = request with { Id = Guid.NewGuid() };
        converter.Convert = async _ =>
        {
            Check(await service.EraseAsync(inFlight), "erase during processing");
            return Complete();
        };
        Check(await service.SubmitAsync(session, inFlight, original) == Queued, "before concurrent deletion");
        Check(await service.ResumeAsync(session, inFlight) == Unavailable, "late worker cannot revive");
        Empty(inFlight);

        var copy = request with { Id = Guid.NewGuid(), Purpose = DocumentPurpose.RegisterCopy };
        converter.Convert = _ => Task.FromResult(Complete());
        Check(await service.SubmitAsync(session, copy, original) == Queued, "register intake");
        var verifier = new SyntheticReceipt(copy, SHA256.HashData(original));
        Check(!await service.RegisterUploadedAsync(copy, new byte[] { 1 }, verifier), "selection");
        Check(await service.ResumeAsync(session, copy) == Accepted, "register conversion");
        Check(!await service.RegisterUploadedAsync(copy, new byte[] { 0 }, verifier), "no confirmed upload");
        Check(!await service.RegisterUploadedAsync(copy, new byte[] { 1 },
            new SyntheticReceipt(copy, new byte[32])), "confirmation for a different source");
        Check(await service.StatusAsync(session, copy) == Accepted, "failed transfer does not erase");
        var folder = Path.Combine(content, copy.Id.ToString("N"));
        var saved = Directory.GetFiles(folder, "*", SearchOption.AllDirectories)
            .ToDictionary(file => file, File.ReadAllBytes);
        Check(saved.Count == 3, "source and both pages");
        Check(await service.RegisterUploadedAsync(copy, new byte[] { 1 }, verifier), "confirmed upload erases");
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

        var expiring = request with { Id = Guid.NewGuid() };
        Check(await service.SubmitAsync(session, expiring, original) == Queued, "pending expiry");
        clock.Now += TimeSpan.FromMinutes(16);
        await service.SweepAsync();
        Empty(expiring);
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
