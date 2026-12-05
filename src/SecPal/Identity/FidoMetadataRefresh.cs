using System.Net;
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
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(30),
            MaxResponseContentBufferSize = SignedFidoMetadata.MaximumBlobSize
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SecPal-Identity");
        return await RunAsync(dataSource, client, SignedFidoMetadata.VerifyAsync);
    }

    internal static async Task<int> RunAsync(NpgsqlDataSource dataSource, HttpClient client,
        Func<string, CancellationToken, Task<VerifiedFidoMetadata>> verify)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await using var connection = await dataSource.OpenConnectionAsync(deadline.Token);
        if (!await FidoMetadataStore.ReserveRefreshAsync(connection, deadline.Token))
        {
            return 0;
        }

        try
        {
            await RefreshAsync(connection, client, verify, deadline.Token);
            return 0;
        }
        catch (Exception exception) when (IsRefreshFailure(exception))
        {
            // Retain the last verified snapshot. Record this failure even when the network deadline expired.
            using var recordDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await FidoMetadataStore.RecordFailureAsync(connection, recordDeadline.Token);
            Console.Error.WriteLine("SecPal FIDO metadata refresh failed. Check source availability, trust and freshness.");
            return 1;
        }
    }

    internal static async Task RefreshAsync(NpgsqlConnection connection, HttpClient client,
        Func<string, CancellationToken, Task<VerifiedFidoMetadata>> verify, CancellationToken cancellationToken)
    {
        var cached = await FidoMetadataStore.ReadLatestAsync(connection, cancellationToken);
        var conditional = cached is { UseConditionalRequest: true };
        var url = conditional
            ? FormattableString.Invariant($"https://{SignedFidoMetadata.IssuerHost}/?localCopySerial={cached!.Serial}")
            : $"https://{SignedFidoMetadata.IssuerHost}/";
        using var response = await client.GetAsync(url, cancellationToken);
        var notModified = response.StatusCode == HttpStatusCode.NotModified;
        var blob = notModified && conditional
            ? cached!.SignedBlob
            : await response.EnsureSuccessStatusCode().Content.ReadAsStringAsync(cancellationToken);

        var verified = await verify(blob, cancellationToken);
        if (notModified && (verified.Hardware.Serial != cached!.Serial
                || !verified.PayloadDigest.AsSpan().SequenceEqual(cached.PayloadDigest))
            || !await FidoMetadataStore.SaveRefreshAsync(connection, blob, verified, cancellationToken))
        {
            throw new Fido2MetadataException("FIDO metadata is stale, rolled back or has conflicting content.");
        }
    }

    internal static bool IsRefreshFailure(Exception exception) => exception is IOException or InvalidOperationException
        or ArgumentException or FormatException or HttpRequestException or OperationCanceledException
        or Fido2VerificationException or Fido2MetadataException or SecurityTokenException or CryptographicException or JsonException;
}
