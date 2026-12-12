// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private const int GuardManifest = 24;
    private sealed record GuardOriginalUpload(GuardAttachmentOriginal Original, byte[] Bytes);

    private GuardOriginalUpload[]? DescribeGuardUploads(GuardAttachmentInput[] uploads)
    {
        if (uploads.Length is 0 or > GuardAttachmentLimits.Count || uploads.Any(file => file?.Bytes is null))
        {
            return null;
        }
        if (uploads.Sum(file => (long)file.Bytes.Length) > GuardAttachmentLimits.TotalBytes)
        {
            return null;
        }

        var originals = new List<GuardOriginalUpload>(uploads.Length);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var upload in uploads)
        {
            var captured = upload.Source == "captured";
            var hasCaptureTime = GuardInput.Timestamp(upload.CapturedAt, out var captureTime);
            if (upload.Bytes.Length is <= 0 or > GuardAttachmentLimits.FileBytes
                || upload.Source != "imported" && !(captured && WorkEndpoint.HasValue)
                || (captured ? !hasCaptureTime : upload.CapturedAt is not null)
                || GuardAttachmentValidation.MediaType(upload.Bytes, captured) is not { } type)
            {
                return null;
            }
            var digest = Hex(SHA256.HashData(upload.Bytes));
            if (!seen.Add(digest))
            {
                return null;
            }
            originals.Add(new(new(Guid.NewGuid(), type, upload.Bytes.Length.ToString(CultureInfo.InvariantCulture), digest, upload.Source,
                captured ? GuardInput.WithOffset(captureTime) : null),
                upload.Bytes));
        }
        return [.. originals];
    }

    private static JsonElement GuardRequestDocument<T>(T input, GuardOriginalUpload[] files) => files.Length == 0
        ? JsonSerializer.SerializeToElement(input, GuardInput.Json)
        : JsonSerializer.SerializeToElement(new
        {
            Input = input,
            Originals = files.Select(file => new
            {
                file.Original.Type,
                file.Original.Length,
                file.Original.Sha256,
                file.Original.Source,
                file.Original.CapturedAt
            })
        }, GuardInput.Json);

    private async Task<IResult?> CheckGuardUploadsAsync(GuardOriginalUpload[] files, GuardAttachmentStorage? storage)
    {
        if (files.Length != 0 && (!GuardAttachmentValidation.Available || storage?.Available != true))
        {
            return GuardLocked();
        }
        try
        {
            foreach (var file in files)
            {
                if (!await GuardAttachmentValidation.IsValidAsync(file.Original.Type, file.Bytes, cancellationToken))
                {
                    return Results.UnprocessableEntity(new TenantDenial("guard_attachment_invalid"));
                }
            }
        }
        catch (Exception exception) when (exception is IOException or System.ComponentModel.Win32Exception)
        {
            return GuardLocked();
        }
        return null;
    }

    private async Task SaveGuardUploadsAsync(Guid site, Guid entry, Guid version, GuardOriginalUpload[] files,
        GuardAttachmentProtection? protection, GuardAttachmentStorage? storage)
    {
        foreach (var file in files)
        {
            var (wrappedKey, ciphertext) = protection!.Encrypt(tenant, site, entry, version, file.Original, file.Bytes);
            var digest = await storage!.PutAsync(tenant, file.Original.Id, ciphertext, cancellationToken);
            await using var insert = connection.Command("""
                INSERT INTO secpal.guard_attachment (tenant_id, site_id, entry_id, event_id, id, wrapped_key, ciphertext_length, ciphertext_digest)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """, tenant, site, entry, version, file.Original.Id, wrappedKey, ciphertext.Length, digest);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    private static GuardAttachmentOriginal[] ReadGuardManifest(JsonElement document) => document[0].GetString() switch
    {
        GuardIntegrity.AttachmentFormat => document[GuardManifest].Deserialize<GuardAttachmentOriginal[]>(GuardInput.Json)!,
        GuardIntegrity.OfflineAttachmentFormat => document[GuardManifest + 1].Deserialize<GuardAttachmentOriginal[]>(GuardInput.Json)!,
        _ => [],
    };

    private static GuardAttachmentView[] GuardAttachmentViews(JsonElement document) => ReadGuardManifest(document)
        .Select(file => new GuardAttachmentView(file.Id, file.Type, file.Source, file.CapturedAt)).ToArray();

    internal async Task<IResult> ReadGuardAttachmentAsync(Guid site, GuardAttachmentTarget target, GuardAttachmentProtection protection,
        GuardAttachmentStorage storage, bool checkOnly)
    {
        if (target.OfflineReview)
        {
            if (!await BeginOfflineGuardReviewAsync(site) || await OfflineGuardReviewStateAsync(site, target.EntryId) is null)
            {
                return GuardUnavailable();
            }
        }
        else
        {
            var access = await GuardPermissionsAsync(site);
            if (!Allows(access, TenantPermission.ReadGuardHistory))
            {
                return GuardUnavailable();
            }
            if (!await GuardAdmittedAsync())
            {
                return GuardLocked();
            }
            if (await ReadGuardStreamAsync(site, target.EntryId, access) is null)
            {
                return GuardUnavailable();
            }
        }
        return await ReadGuardOriginalAsync(site, target, protection, storage, checkOnly);
    }

    private async Task<IResult> ReadGuardOriginalAsync(Guid site, GuardAttachmentTarget target, GuardAttachmentProtection protection,
        GuardAttachmentStorage storage, bool checkOnly)
    {
        await using var lookup = connection.Command("""
            SELECT e.document, a.wrapped_key, a.ciphertext_length, a.ciphertext_digest FROM secpal.guard_evidence e
            LEFT JOIN secpal.guard_attachment a
                ON (a.tenant_id, a.site_id, a.entry_id, a.event_id, a.id) = (e.tenant_id, e.site_id, e.entry_id, e.id, $5)
            WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) = ($1, $2, $3, $4)
                AND (NOT $6 OR e.position = 1 AND e.document->>0 = $7)
            """, tenant, site, target.EntryId, target.Version, target.AttachmentId, target.OfflineReview, GuardIntegrity.OfflineAttachmentFormat);
        await using var row = await lookup.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken) || ReadGuardManifest(row.GetFieldValue<JsonElement>(0))
            .SingleOrDefault(original => original.Id == target.AttachmentId) is not { } original)
        {
            return GuardUnavailable();
        }
        if (row.IsDBNull(1) || row.IsDBNull(2))
        {
            return GuardLocked();
        }
        try
        {
            var ciphertext = await storage.ReadAsync(tenant, original.Id, row.GetInt32(2), row.GetFieldValue<byte[]>(3), cancellationToken);
            var bytes = protection.Decrypt(tenant, site, target.EntryId, target.Version, original,
                row.GetFieldValue<byte[]>(1), ciphertext);
            if (checkOnly)
            {
                CryptographicOperations.ZeroMemory(bytes);
                return Results.NoContent();
            }
            return Results.Ok(new GuardAttachmentContent(original.Type, bytes));
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return GuardLocked();
        }
    }
}
