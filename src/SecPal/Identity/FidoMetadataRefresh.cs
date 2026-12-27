// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace SecPal.Identity;

internal static class FidoMetadataRefresh
{
    internal static async Task<int> RunAsync(NpgsqlDataSource dataSource)
    {
#if SECPAL_NFC64
        return await Nfc64Fido.RefreshAsync(dataSource);
#else
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(30),
            MaxResponseContentBufferSize = SignedFidoMetadata.MaximumBlobSize
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SecPal-Identity");
        return await RunAsync(dataSource, client, SignedFidoMetadata.VerifyAsync);
#endif
    }

    internal static async Task<int> RunAsync(NpgsqlDataSource dataSource, HttpClient client,
        Func<string, CancellationToken, Task<VerifiedFidoMetadata>> verify)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var cancellationToken = deadline.Token;
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var reservation = await FidoMetadataStore.ReserveRefreshAsync(connection, cancellationToken);
        if (reservation != "reserved")
        {
            Console.WriteLine($"SecPal FIDO metadata: {reservation}");
            return 0;
        }

        var cached = await FidoMetadataStore.ReadLatestAsync(connection, cancellationToken);
        var conditional = cached is { UseConditionalRequest: true };
        var url = conditional
            ? FormattableString.Invariant($"https://{SignedFidoMetadata.IssuerHost}/?localCopySerial={cached!.Serial}")
            : $"https://{SignedFidoMetadata.IssuerHost}/";
        var failure = "fetch_failed";
        DateTimeOffset? retryAt = null;
        try
        {
            using var response = await client.GetAsync(url, cancellationToken);
            var notModified = response.StatusCode == HttpStatusCode.NotModified && conditional;
            if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable
                || (int)response.StatusCode >= 500)
            {
                retryAt = RetryAt(response.Headers.RetryAfter, DateTimeOffset.UtcNow);
            }

            var blob = notModified ? cached!.SignedBlob
                : await response.EnsureSuccessStatusCode().Content.ReadAsStringAsync(cancellationToken);

            failure = "validation_failed";
            var verified = await verify(blob, cancellationToken);
            var outcome = notModified ? "unchanged" : "accepted";
            if (notModified && (verified.Hardware.Serial != cached!.Serial
                    || !verified.PayloadDigest.AsSpan().SequenceEqual(cached.PayloadDigest))
                || !await FidoMetadataStore.SaveRefreshAsync(connection, blob, verified, outcome, cancellationToken))
            {
                throw new Fido2MetadataException("FIDO metadata is stale, rolled back or has conflicting content.");
            }

            Console.WriteLine($"SecPal FIDO metadata: {outcome}");
            return 0;
        }
        catch (Exception exception) when (IsRefreshFailure(exception))
        {
            using var recordDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await FidoMetadataStore.RecordFailureAsync(connection, failure, retryAt, recordDeadline.Token);
            Console.Error.WriteLine($"SecPal FIDO metadata: {failure}");
            return 1;
        }
    }

    internal static DateTimeOffset? RetryAt(RetryConditionHeaderValue? header, DateTimeOffset now)
    {
        if (header?.Date is { } date)
        {
            return date.ToUniversalTime();
        }

        if (header?.Delta is not { } delay)
        {
            return null;
        }

        return delay >= DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now + delay;
    }

    internal static bool IsRefreshFailure(Exception exception) => exception is IOException or InvalidOperationException
        or ArgumentException or FormatException or HttpRequestException or OperationCanceledException
        or Fido2VerificationException or Fido2MetadataException or SecurityTokenException or CryptographicException or JsonException;
}
