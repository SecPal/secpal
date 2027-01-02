// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using SecPal.GuardLog;
using SecPal.Tenants;
using SecPal.Work;

internal static class GuardPageFixture
{
    private static void Check(bool success)
    {
        if (!success) throw new InvalidOperationException("Guard page protocol check failed");
    }

    internal static async Task ExerciseAsync()
    {
        var token = CancellationToken.None;
        byte[] pdf = "%PDF-test"u8.ToArray();
        Task<GuardPageProcessor.Outcome> Run(int page, CancellationToken cancellation = default) =>
            GuardPageProcessor.ProcessAsync("application/pdf", pdf, page, false, cancellation);

        Check(await GuardPageProcessor.PngAvailableAsync(token));
        Check((await Run(5)).Invalid && (await Run(0)).Invalid && (await Run(101)).Invalid);
        foreach (var page in new[] { 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 15 })
            Check(await Run(page) == default);
        Check((await Run(100)).Page is { Page: 100, PageCount: 100, Width: 1600, Height: 1600 });
        Check((await GuardPageProcessor.ProcessAsync("image/jpeg", [1], 2, false, token)).Invalid);
        using (var stop = new CancellationTokenSource())
        {
            var first = Run(14, stop.Token);
            var second = Run(14, stop.Token);
            Check((await Run(1)).Busy);
            foreach (var type in new[] { "image/jpeg", "image/png" })
                Check(await GuardAttachmentValidation.CheckAsync(type, pdf, token) == GuardVerdict.Busy);
            stop.Cancel();
            try
            {
                await Task.WhenAll(first, second);
                throw new InvalidOperationException("Cancellation was ignored");
            }
            catch (OperationCanceledException) { }
        }
        Check(await Run(14) == default);
        Check((await Run(1)).Success);

        foreach (var review in new[] { false, true })
        {
            var target = new GuardAttachmentPageTarget(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 2, review);
            var original = new GuardAttachmentOriginal(target.AttachmentId, "application/pdf", "9",
                Convert.ToHexStringLower(SHA256.HashData(pdf)), "imported", null);
            foreach (var scenario in new[] { "denied", "revoked", "replaced", "ok" })
            {
                var reads = 0;
                var copies = new List<byte[]>();
                Task<IResult> Read(GuardAttachmentTarget input)
                {
                    Check(input == new GuardAttachmentTarget(target.EntryId, target.Version, target.AttachmentId, review));
                    reads++;
                    if (scenario == "denied" || scenario == "revoked" && reads == 2)
                        return Task.FromResult(Results.NotFound());
                    copies.Add(pdf.ToArray());
                    return Task.FromResult(Results.Ok(new GuardAttachmentContent(original.Type, copies[^1])
                    {
                        Original = scenario == "replaced" && reads == 2 ? original with { Sha256 = new string('0', 64) } : original
                    }));
                }
                Check(await TenantEndpoints.GuardPageAsync(target with { Page = 0 }, Read, token) is IStatusCodeHttpResult { StatusCode: 400 });
                var response = await TenantEndpoints.GuardPageAsync(target, Read, token);
                Check(reads == (scenario == "denied" ? 1 : 2) && copies.All(bytes => bytes.All(b => b == 0)));
                if (scenario != "ok")
                {
                    Check(((IStatusCodeHttpResult)response).StatusCode == (scenario == "replaced" ? 503 : 404));
                    continue;
                }
                var result = (GuardAttachmentPage)((IValueHttpResult)response).Value!;
                Check(result is { Page: 2, PageCount: 2, Width: 2, Height: 1 });
                using var stream = new ZLibStream(new MemoryStream(result.Bytes), CompressionMode.Decompress);
                var rgb = new byte[6];
                stream.ReadExactly(rgb);
                Check(rgb.AsSpan().SequenceEqual("abcdef"u8) && stream.ReadByte() == -1);
            }
        }
        await CheckPngAsync();
        await CheckAdmissionAsync();
    }

    private static async Task CheckAdmissionAsync()
    {
        const string jpeg = "image/jpeg", pdf = "application/pdf", png = "image/png";
        Check(GuardAttachmentValidation.MediaType("%PDF-1.7"u8, false) is null);
        Check(GuardAttachmentValidation.MediaType("%PDF-1.7"u8, true) is null);
        Check(await GuardAttachmentValidation.CheckAsync(pdf, "%PDF-1.7"u8.ToArray(), CancellationToken.None) == GuardVerdict.Invalid);
        Check(new GuardAttachmentValidation.Formats(true, true).Types.SequenceEqual([jpeg, png]));
        Check(new GuardAttachmentValidation.Formats(true, false).Types.SequenceEqual([jpeg]));
        Check(new GuardAttachmentValidation.Formats(false, true).Types.SequenceEqual([png]));
        Check(!new GuardAttachmentValidation.Formats(true, true).Supports(pdf));

        // These launchers are protocol peers in the private fixture copy.
        // Signals, timeout, malformed exits and partial writes never pass.
        var token = CancellationToken.None;
        Task<GuardVerdict> Probe(string mode, CancellationToken ct = default) =>
            GuardAttachmentValidation.CheckAsync(jpeg, System.Text.Encoding.ASCII.GetBytes(mode + "\n"), ct);
        Check(await Probe("valid") == GuardVerdict.Accepted);
        Check(await Probe("invalid") == GuardVerdict.Invalid);
        Check(await Probe("warning") == GuardVerdict.Invalid);
        Check(await Probe("failed") == GuardVerdict.Unavailable);
        Check(await Probe("unknown") == GuardVerdict.Unavailable);
        Check(await Probe("timeout") == GuardVerdict.Unavailable);
        using (var stop = new CancellationTokenSource())
        {
            var blocked = GuardAttachmentValidation.CheckAsync(jpeg, new byte[GuardAttachmentLimits.FileBytes], stop.Token);
            stop.Cancel();
            try
            {
                await blocked;
                throw new InvalidOperationException("Blocked validator ignored cancellation");
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
        Check(await Probe("valid") == GuardVerdict.Accepted);

        var scope = new TenantWork.GuardUploadScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), null, Guid.NewGuid());
        TenantWork.GuardOriginalUpload FileFor(string command)
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(command + "\n");
            return new(new(Guid.NewGuid(), jpeg, bytes.Length.ToString(), Convert.ToHexStringLower(SHA256.HashData(bytes)),
                "imported", null), new("imported", bytes));
        }
        var original = FileFor("valid");
        foreach (var scenario in new[] { "ok", "revoked", "tenant", "endpoint", "request", "digest", "replaced", "missing" })
        {
            var attempts = 0;
            Task<IResult> Run(TenantWork.GuardUploadCheck? check)
            {
                attempts++;
                if (check is null)
                    return Task.FromResult<IResult>(new TenantWork.GuardUploadCheck(scope, [original], token));
                if (scenario == "revoked") return Task.FromResult(Results.NotFound());
                var current = scenario switch
                {
                    "tenant" => scope with { Tenant = Guid.NewGuid() },
                    "endpoint" => scope with { Endpoint = Guid.NewGuid() },
                    "request" => scope with { Request = Guid.NewGuid() },
                    _ => scope
                };
                var fresh = original with { Original = original.Original with { Id = Guid.NewGuid() } };
                if (scenario == "digest") fresh = fresh with { Original = fresh.Original with { Sha256 = new string('0', 64) } };
                if (scenario == "replaced") fresh = FileFor("valid");
                var matched = check.Consume(current, scenario == "missing" ? [] : [fresh]);
                Check(!check.Consume(scope, [original]));
                return Task.FromResult(matched ? Results.Ok() : Results.Conflict());
            }
            var result = await TenantWork.WithGuardValidationAsync(Run);
            Check(attempts == 2 && ((IStatusCodeHttpResult)result).StatusCode == (scenario == "ok" ? 200 : scenario == "revoked" ? 404 : 409));
        }
        foreach (var (command, code) in new[] { ("warning", 422), ("failed", 503) })
        {
            var result = await TenantWork.WithGuardValidationAsync(check =>
            {
                Check(check == null);
                return Task.FromResult<IResult>(new TenantWork.GuardUploadCheck(scope, [original, FileFor(command)], token));
            });
            Check(((IStatusCodeHttpResult)result).StatusCode == code);
        }
    }

    private static async Task CheckPngAsync()
    {
        var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC");
        var digest = Convert.ToHexStringLower(SHA256.HashData(png));
        Check(GuardAttachmentValidation.MediaType(png, false) == "image/png");
        Check(GuardAttachmentValidation.MediaType(png, true) is null);
        var claim = new OfflineGuardOriginal("image/png", png.Length.ToString(), digest, "imported", null);
        var jpeg = claim with { Type = "image/jpeg" };
        var pdf = claim with { Type = "application/pdf" };
        var basis = new OfflineGrantTicket(Guid.NewGuid(), default, default, default, default, default,
            default, default, default, default, "fixture", 0, 100, 1, "revision");
        var keysForTicket = new EphemeralDataProtectionProvider().CreateProtector("ticket-fixture");
        foreach (var legacy in new[] { true, false })
            foreach (var photos in new[] { true, false })
                foreach (var allowPng in new[] { true, false })
                {
                    var encoded = JsonSerializer.Serialize(basis with
                    {
                        HistoricalAttachments = legacy,
                        PhotoAttachments = photos,
                        PngAttachments = allowPng
                    }, GuardInput.Json);
                    using var parsed = JsonDocument.Parse(encoded);
                    Check(parsed.RootElement.TryGetProperty("attachments", out _) == legacy);
                    Check(parsed.RootElement.TryGetProperty("photoAttachments", out _) == photos);
                    Check(parsed.RootElement.TryGetProperty("pngAttachments", out _) == allowPng);
                    var ticket = JsonSerializer.Deserialize<OfflineGrantTicket>(keysForTicket.Unprotect(keysForTicket.Protect(encoded)), GuardInput.Json)!;
                    Check(ticket.AllowsOriginal(jpeg) == (photos ^ legacy));
                    Check(!ticket.AllowsOriginal(pdf));
                    Check(ticket.AllowsOriginal(claim) == (allowPng && (photos ^ legacy)));
                    Check(!ticket.AllowsOriginal(claim with { Source = "captured" }));
                    Check(!ticket.AllowsOriginal(pdf with { Source = "captured" }));
                }
        var forged = JsonSerializer.Deserialize<GuardAttachmentInput>(JsonSerializer.Serialize(new
        {
            source = "imported",
            bytes = png,
            validatedPngDigest = digest,
            checkedUploads = true
        }), GuardInput.Json);
        Check(forged != null && !JsonSerializer.Serialize(forged, GuardInput.Json).Contains("validated", StringComparison.OrdinalIgnoreCase));

        var tenant = Guid.NewGuid();
        var site = Guid.NewGuid();
        var entry = Guid.NewGuid();
        var version = Guid.NewGuid();
        var file = new GuardAttachmentOriginal(Guid.NewGuid(), claim.Type, claim.Length, digest, claim.Source, null);
        var keys = new EphemeralDataProtectionProvider();
        var (wrapped, encrypted) = new GuardAttachmentProtection(keys).Encrypt(tenant, site, entry, version, file, png);
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SECPAL_GUARD_ATTACHMENT_DIRECTORY"] = root.FullName
            }).Build();
            var stored = await new GuardAttachmentStorage(config).PutAsync(tenant, file.Id, encrypted, default);
            var restored = await new GuardAttachmentStorage(config).ReadAsync(tenant, file.Id, encrypted.Length, stored, default);
            var protection = new GuardAttachmentProtection(keys);
            Check(png.SequenceEqual(protection.Decrypt(tenant, site, entry, version, file, wrapped, restored)));
            try
            {
                protection.Decrypt(tenant, site, entry, version, file with { Type = "image/jpeg" }, wrapped, restored);
                throw new InvalidOperationException("Original binding lost");
            }
            catch (CryptographicException) { }
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
