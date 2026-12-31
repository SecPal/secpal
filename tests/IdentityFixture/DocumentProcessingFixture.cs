// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using static SecPal.Documents.DocumentStatus;

internal static partial class PersonalDocumentFixture
{
    private static async Task ProcessingAsync(string directory, string samples, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, Guid tenant, Guid link, Guid period)
    {
        var control = Directory.CreateDirectory(Path.Combine(directory, "processing-control")).FullName;
        var content = Directory.CreateDirectory(Path.Combine(directory, "processing-content")).FullName;
        File.WriteAllBytes(Path.Combine(control, ".lock"), []);
        var key = RandomNumberGenerator.GetBytes(32);
        var clock = new Clock();
        var converter = new DocumentConverter();
        PersonalDocuments Service(DocumentStorage vault) =>
            new(runtime, process, Origin, vault, converter, clock, NullLogger<PersonalDocuments>.Instance);
        async Task<DocumentCase> RequestAsync()
        {
            var target = new DocumentCase(Guid.NewGuid(), tenant, link, period, session.AccountId,
                DocumentPurpose.Qualification, clock.Now.AddHours(1), "Synthetic", "First aid");
            await IssueAsync(db, target);
            return target;
        }

        foreach (var (name, type, count) in new[]
        {
            ("scan", "application/pdf", 3), ("allowed", "application/pdf", 2), ("text", "application/pdf", 2),
            ("photo", "image/jpeg", 1), ("still", "image/png", 1), ("many", "application/pdf", 26),
            ("separator", "application/pdf", 2), ("image-pdf", "application/pdf", 1),
            ("captures", "application/vnd.secpal.capture", 2), ("sharp-pair", "application/vnd.secpal.capture", 2)
        })
        {
            var target = await RequestAsync();
            var path = Path.Combine(samples, name);
            var source = File.ReadAllBytes(path);
            var folder = Path.Combine(content, target.Id.ToString("N"));
            using (var storage = new DocumentStorage(control, content, key))
            using (var intake = Service(storage))
            {
                Check(await intake.SubmitAsync(session, target, source) == Queued, name);
                Check(File.ReadAllBytes(Path.Combine(folder, "source")).AsSpan().IndexOf(source) < 0, "protected original");
                Array.Clear(source);
                Check(await intake.ResumeAsync(session, target) == LegibilityUnclear, name);
                using var review = storage.Find(target.Id)!;
                Check(await intake.DecideAsync(session, target, review.ViewId, true,
                    await ProofAsync(intake, session, target, clock.Now.AddMinutes(10)), count) == Accepted,
                    "recognition is not reliable even for sharp pages");
            }

            // Reopen with no converter output in memory. Compare the authenticated
            // original against the input file, not a buffer borrowed by the service.
            using var vault = new DocumentStorage(control, content, key);
            using var service = Service(vault);
            await service.SweepAsync();
            Guid revision;
            var expected = new List<byte[]>();
            using (var item = vault.Find(target.Id)!)
            {
                revision = item.ViewId;
                Check(revision != Guid.Empty && item.ContentType == type && item.Pages?.Length == count, name);
                var original = vault.ReadOriginal(item);
                Check(original.SequenceEqual(File.ReadAllBytes(path)), "original fidelity");
                if (name == "captures")
                {
                    var first = File.ReadAllBytes(Path.Combine(samples, "photo"));
                    var second = File.ReadAllBytes(Path.Combine(samples, "second-photo"));
                    Check(original[9] == 1 && original.AsSpan(14, first.Length).SequenceEqual(first) &&
                        original[14 + first.Length] == 3 && original.AsSpan(19 + first.Length).SequenceEqual(second),
                        "both unchanged capture originals in confirmed order");
                }
                for (int page = 1; page <= count; page++)
                {
                    var packed = vault.ReadPage(item, page);
                    var sealedPage = File.ReadAllBytes(Path.Combine(folder, "view", page.ToString()));
                    Check(sealedPage.Length == packed.Length + 28 && sealedPage.AsSpan().IndexOf(packed) < 0, "protected page");
                    var size = item.Pages![page - 1];
                    using var stream = new ZLibStream(new MemoryStream(packed), CompressionMode.Decompress);
                    var rgb = new byte[size.Width * size.Height * 3];
                    stream.ReadExactly(rgb);
                    Check(stream.ReadByte() == -1, "exact persisted RGB");
                    if (name == "scan")
                        Check(page switch
                        {
                            1 => rgb is [> 240, < 16, < 16, ..],
                            2 => rgb is [< 16, < 16, > 240, ..],
                            _ => rgb is [> 240, > 240, > 240, ..]
                        }, "scan order");
                    expected.Add(SHA256.HashData(rgb));
                }
            }

            // Synthetic whole-view permission only, never inferred from Accepted.
            bool Permit(ManagedSession who, DocumentCase request, Guid view, DocumentUse use) =>
                who == session && request == target && view == revision && use is DocumentUse.Export or DocumentUse.CopyText;
            Check(await service.ExportAsync(session, target, Guid.NewGuid(), (_, _, _, _) => true) is null, "wrong revision");
            Check(await service.ExportAsync(session with { Hash = new byte[32] }, target, revision, (_, _, _, _) => true) is null,
                "invalid session");
            Check(await service.ExportAsync(session, target, revision, (_, _, _, use) => use == DocumentUse.Export) is null,
                "no copy grant");
            Check(await service.ExportAsync(session, target, revision, (_, _, _, use) => use == DocumentUse.CopyText) is null,
                "no export grant");
            Check(await service.ExportAsync(session, target with { Tenant = Guid.NewGuid() }, revision,
                (_, _, _, _) => true) is null, "wrong employer");
            if (name == "scan")
            {
                int grants = 0;
                Check(await service.ExportAsync(session, target, revision,
                    (_, _, _, use) => use != DocumentUse.Export || ++grants <= 2) is null && grants == 3, "late withdrawal");
            }
            var export = await service.ExportAsync(session, target, revision, Permit) ?? throw new InvalidOperationException(name);
            Check(export.Text.Length == count && export.Text.All(s => s == Recognition.Pending), "no inferred text");
            Check(export.Bytes.AsSpan().IndexOf("SecPal-synthetic-location"u8) < 0 && export.Bytes.AsSpan().IndexOf("(SecPal)"u8) < 0,
                "no source metadata or strings");
            var rendered = await converter.ConvertAsync(export.Bytes, default);
            Check(rendered.Status == DocumentConversionStatus.Success && rendered.ContentType == "application/pdf" &&
                rendered.Pages.Count == count, "read back PDF");
            for (int i = 0; i < count; i++)
            {
                var page = rendered.Pages[i];
                using var stream = new ZLibStream(new MemoryStream(page.Bytes), CompressionMode.Decompress);
                Check(page.Page == i + 1, "PDF page sequence");
                Check(SHA256.HashData(stream).SequenceEqual(expected[i]), "ordered PDF pixels");
            }
            Array.Clear(export.Bytes);
            if (name == "scan")
            {
                var last = Path.Combine(folder, "view", count.ToString());
                File.Copy(Path.Combine(folder, "view", "1"), last, overwrite: true);
                try
                {
                    await service.ExportAsync(session, target, revision, Permit);
                    throw new InvalidOperationException("Substituted final page was not detected");
                }
                catch (AuthenticationTagMismatchException) { }
            }
            Check(await service.EraseAsync(target) && vault.Closed(target.Id) && !Directory.Exists(folder), "joint erasure");
            Check(await service.ExportAsync(session, target, revision, Permit) is null, "erased revision");
        }

        using var store = new DocumentStorage(control, content, key);
        using var processing = Service(store);
        foreach (var name in new[]
        {
            "capture-broken", "capture-blank", "capture-rgb", "bad-second", "missing-second", "password", "copy", "print", "modify", "apng", "short-jpeg",
            "two-by-two", "speck-second", "pixel", "strip", "transparent", "black-photo", "blank", "blank-second", "hidden-second", "black-second"
        })
        {
            var target = await RequestAsync();
            var original = File.ReadAllBytes(Path.Combine(samples, "reject-" + name));
            Check(await processing.SubmitAsync(session, target, original) == Queued, name);
            Check(await processing.ResumeAsync(session, target) == Rejected, name);
            Check(store.Closed(target.Id) && store.Find(target.Id) is null && !Directory.EnumerateFileSystemEntries(content).Any(),
                "no partial content");
            Check(await processing.ResumeAsync(session, target) == Unavailable, "no revival");
        }
        var uncertain = await RequestAsync();
        var blurred = File.ReadAllBytes(Path.Combine(samples, "blurred-pair"));
        Check(await processing.SubmitAsync(session, uncertain, blurred) == Queued, "blurred receipt");
        var received = clock.Now;
        foreach (var minute in new[] { 0, 14 })
        {
            clock.Now = received.AddMinutes(minute);
            Check(await processing.ResumeAsync(session, uncertain) == LegibilityUnclear, "blurred second capture: no acceptance or technical retry");
            using var item = store.Find(uncertain.Id)!;
            Check(item.ViewId != Guid.Empty && item.Pages is { Length: 2 } && item.Expires == received.AddMinutes(15) &&
                store.ReadOriginal(item).SequenceEqual(blurred), "unchanged receipt and expiry, no partial view");
        }
        using var late = store.Find(uncertain.Id)!;
        var proof = await ProofAsync(processing, session, uncertain, clock.Now.AddMinutes(10));
        clock.Now = received.AddMinutes(15);
        Check(await processing.DecideAsync(session, uncertain, late.ViewId, true, proof, 2) == Unavailable,
            "no late acceptance");
        await processing.SweepAsync();
        Check(store.Closed(uncertain.Id) && !Directory.EnumerateFileSystemEntries(content).Any(), "ordinary receipt expiry");
        Console.WriteLine("Isolated conversion, protected originals, ordered RGB/PDF, rejection and joint erasure passed.");
    }
}
