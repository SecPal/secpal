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
            Check(await Run(1) == default);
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
    }

    private static async Task CheckPngAsync()
    {
        var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC");
        var digest = Convert.ToHexStringLower(SHA256.HashData(png));
        Check(GuardAttachmentValidation.MediaType(png, false) == "image/png");
        Check(GuardAttachmentValidation.MediaType(png, true) is null);
        var claim = new OfflineGuardOriginal("image/png", png.Length.ToString(), digest, "imported", null);
        Check(!GuardAttachmentValidation.AllowsOffline(claim, false));
        Check(GuardAttachmentValidation.AllowsOffline(claim, true));
        Check(!GuardAttachmentValidation.AllowsOffline(claim with { Source = "captured" }, true));
        Check(GuardAttachmentValidation.AllowsOffline(claim with { Type = "application/pdf" }, false));
        var forged = JsonSerializer.Deserialize<GuardAttachmentInput>(JsonSerializer.Serialize(new
        {
            source = "imported", bytes = png, validatedPngDigest = digest
        }), GuardInput.Json);
        Check(forged is { ValidatedPngDigest: null });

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
