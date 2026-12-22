// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.WebUtilities;
using SecPal.GuardLog;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record OfflineSubmission(string Ticket, byte[] Payload, byte[] Signature, bool ReviewReceipt = false,
    OfflineOriginals? Attachments = null, Guid? Archive = null);

internal sealed class OfflineOriginals : Collection<GuardAttachmentInput>
{
    protected override void InsertItem(int index, GuardAttachmentInput item)
    {
        if (Count >= GuardAttachmentLimits.Count || item?.Bytes is not { Length: > 0 and <= GuardAttachmentLimits.FileBytes })
        {
            throw new JsonException();
        }
        base.InsertItem(index, item);
    }
}

internal sealed record OfflineAdmission(bool Known, Guid? Endpoint, bool Live = false);
internal sealed record OfflineUploadPermit(int OriginalBytes, Func<OfflineSubmission, Task<IResult>> Submit);

// One instance per server. No queued uploads or unbounded certificate partitions.
internal sealed class OfflineUploads
{
    internal const int Capacity = 4;
    internal const int PayloadLimit = 65_536;
    internal const int EnvelopeLimit = 256 * 1024; // Includes Android's escaped base64 slashes.
    private readonly HashSet<string> active = [];
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal async Task<IResult> ReceiveAsync(HttpContext http,
        Func<byte[], CancellationToken, Task<OfflineAdmission>> admit,
        Func<X509Certificate2, OfflineAdmission, OfflineSubmission, CancellationToken, Task<OfflineUploadPermit?>> authorize)
    {
        if (http.Connection.ClientCertificate is not { } certificate)
        {
            return Results.Unauthorized();
        }
        if (!http.Request.HasJsonContentType())
        {
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }
        if (http.Request.ContentLength > GuardAttachmentLimits.UploadBytes)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var key = Convert.ToHexString(hash);
        lock (active)
        {
            if (active.Count >= Capacity || !active.Add(key))
            {
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            }
        }
        OfflineSubmission? submission = null;
        try
        {
            var token = http.RequestAborted;
            var admission = await admit(hash, token);
            if (admission.Endpoint is null)
            {
                return admission.Known ? TenantStore.Denied("offline_endpoint")
                    : Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }

            // Keep the existing handset wire format. Inspect only the bounded
            // signed prefix before allowing the serializer to decode originals.
            using var body = new BufferedReadStream(http.Request.Body, EnvelopeLimit);
            OfflineSubmission header;
            OfflineUploadPermit? permit;
            try
            {
                await body.EnsureBufferedAsync(EnvelopeLimit, token);
                header = ReadHeader(body.BufferedData.AsSpan(0, Math.Min(body.BufferedData.Count, EnvelopeLimit)));
                permit = await authorize(certificate, admission, header, token);
                if (permit is null)
                {
                    return Results.Unauthorized();
                }
                // A text-only capture cannot authorize an attachment-sized body.
                if (permit.OriginalBytes == 0 && body.BufferedData.Count >= EnvelopeLimit
                    || http.Request.ContentLength > EnvelopeLimit + permit.OriginalBytes * 8 / 3)
                {
                    return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
                }
                submission = await JsonSerializer.DeserializeAsync<OfflineSubmission>(body, Wire, token);
            }
            catch (Exception exception) when (exception is JsonException or FormatException)
            {
                return Results.BadRequest();
            }
            finally
            {
                if (body.BufferedData.Array is { } buffer)
                {
                    CryptographicOperations.ZeroMemory(buffer);
                }
            }
            if (submission is null || header.Ticket != submission.Ticket
                || !header.Payload.AsSpan().SequenceEqual(submission.Payload)
                || !header.Signature.AsSpan().SequenceEqual(submission.Signature))
            {
                return Results.BadRequest();
            }
            return await permit.Submit(submission);
        }
        finally
        {
            foreach (var upload in submission?.Attachments ?? [])
            {
                if (upload?.Bytes is { } bytes)
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            lock (active)
            {
                active.Remove(key);
            }
        }
    }

    private static OfflineSubmission ReadHeader(ReadOnlySpan<byte> prefix)
    {
        var reader = new Utf8JsonReader(prefix, isFinalBlock: false, state: default);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException();
        }
        string? ticket = null;
        byte[]? payload = null;
        byte[]? signature = null;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var field = reader.GetString();
            if (field == "attachments")
            {
                break;
            }
            if (!reader.Read())
            {
                throw new JsonException();
            }
            switch (field)
            {
                case "ticket" when reader.TokenType == JsonTokenType.String && ticket is null:
                    ticket = reader.GetString();
                    break;
                case "payload" when reader.TokenType == JsonTokenType.String && payload is null:
                    payload = reader.GetBytesFromBase64();
                    break;
                case "signature" when reader.TokenType == JsonTokenType.String && signature is null:
                    signature = reader.GetBytesFromBase64();
                    break;
                case "reviewReceipt" when reader.TokenType is JsonTokenType.True or JsonTokenType.False:
                case "archive" when reader.TokenType is JsonTokenType.String or JsonTokenType.Null:
                    break;
                default:
                    throw new JsonException();
            }
        }
        return ticket is { Length: > 0 and <= 4096 } && payload is { Length: > 0 and <= PayloadLimit }
            && signature is { Length: >= 8 and <= 72 } ? new(ticket, payload, signature) : throw new JsonException();
    }
}
