// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Collections.Frozen;
using System.Text.Json;

namespace SecPal.Work;

internal sealed class AndroidAttestationStatus(HttpClient client)
{
    private sealed record Snapshot(FrozenSet<string> Restricted, DateTimeOffset ExpiresAt);
    private const string StatusUri = "https://android.googleapis.com/attestation/status";
    private readonly SemaphoreSlim refresh = new(1);
    private volatile Snapshot? snapshot;
    private DateTimeOffset nextAttempt;

    internal async Task<FrozenSet<string>?> ReadAsync(CancellationToken cancellationToken)
    {
        if (snapshot is { } current && current.ExpiresAt > DateTimeOffset.UtcNow)
        {
            return current.Restricted;
        }

        await refresh.WaitAsync(cancellationToken);
        try
        {
            var now = DateTimeOffset.UtcNow;
            if (snapshot is { } checkedSnapshot && checkedSnapshot.ExpiresAt > now)
            {
                return checkedSnapshot.Restricted;
            }
            if (nextAttempt > now)
            {
                return null;
            }

            nextAttempt = now.AddMinutes(1);
            using var response = await client.GetAsync(StatusUri, cancellationToken);
            response.EnsureSuccessStatusCode();
            using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellationToken));
            var serials = ReadRestrictions(document.RootElement);
            if (serials is null)
            {
                return null;
            }

            var maxAge = response.Headers.CacheControl?.MaxAge ?? TimeSpan.FromMinutes(5);
            var lifetime = maxAge - (response.Headers.Age ?? TimeSpan.Zero);
            if (lifetime <= TimeSpan.Zero)
            {
                return null;
            }
            snapshot = new Snapshot(serials, now + (lifetime < TimeSpan.FromHours(1) ? lifetime : TimeSpan.FromHours(1)));
            return serials;
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
        finally
        {
            refresh.Release();
        }
    }

    internal static FrozenSet<string>? ReadRestrictions(JsonElement document)
    {
        if (document.ValueKind != JsonValueKind.Object || !document.TryGetProperty("entries", out var entries)
            || entries.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var serials = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in entries.EnumerateObject())
        {
            if (entry.Name is not { Length: > 0 and <= 40 } || !entry.Name.All(Uri.IsHexDigit)
                || entry.Value.ValueKind != JsonValueKind.Object || !entry.Value.TryGetProperty("status", out var status)
                || status.ValueKind != JsonValueKind.String || status.GetString() is not ("REVOKED" or "SUSPENDED")
                || !serials.Add(entry.Name.TrimStart('0').ToLowerInvariant()))
            {
                return null;
            }
        }
        return serials.ToFrozenSet(StringComparer.Ordinal);
    }
}
