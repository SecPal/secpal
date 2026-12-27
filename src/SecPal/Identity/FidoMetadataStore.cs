// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Npgsql;

namespace SecPal.Identity;

internal sealed record CachedFidoMetadata(int Serial, string SignedBlob, byte[] PayloadDigest, bool UseConditionalRequest);
internal sealed record FidoMetadataHealth(bool Current, string Outcome, DateTime? LastVerified, DateTime? RetryAt, string Schedule)
{
    internal bool Healthy => Current && Outcome is "accepted" or "unchanged";
}

internal sealed class FidoMetadataStore(NpgsqlDataSource dataSource)
{
    internal async Task<FidoMetadataHealth> ReadHealthAsync(CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT current, outcome, checked_at, retry_at, schedule FROM secpal.fido_metadata_status
            """);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new(reader.GetBoolean(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetDateTime(2),
                reader.IsDBNull(3) ? null : reader.GetDateTime(3), reader.GetString(4))
            : new(false, "pending", null, null, "due");
    }

    internal static async Task<HardwareMetadata> ReadForActivationAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
#if SECPAL_NFC64
        return await Nfc64Fido.LoadAsync(connection, cancellationToken);
#else
        // Keep the selected revision and its projected policy stable through activation.
        await using var command = connection.Command("""
            SELECT serial, signed_blob, payload_digest, false
            FROM secpal.fido_metadata
            WHERE known_models IS NOT NULL AND checked_at > clock_timestamp() - interval '48 hours'
                AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
                AND database_oid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
            FOR SHARE
            """);
        var cached = await ReadAsync(command, cancellationToken)
            ?? throw new Fido2MetadataException("Current signed FIDO authenticator metadata is unavailable.");
        var verified = await SignedFidoMetadata.VerifyAsync(cached.SignedBlob, cancellationToken);
        if (!verified.Hardware.IsCurrent || verified.Hardware.Serial != cached.Serial
            || !verified.PayloadDigest.AsSpan().SequenceEqual(cached.PayloadDigest))
        {
            throw new Fido2MetadataException("The cached FIDO metadata does not match the verified revision.");
        }

        return verified.Hardware;
#endif
    }

    internal static async Task<string> ReserveRefreshAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            WITH reserved AS (
                UPDATE secpal.fido_metadata SET attempted_at = clock_timestamp()
                WHERE singleton AND (attempted_at IS NULL OR attempted_at <= clock_timestamp() - interval '1 hour')
                    AND (retry_at IS NULL OR retry_at <= clock_timestamp())
                    AND (outcome NOT IN ('accepted', 'unchanged')
                        OR checked_at <= clock_timestamp() - interval '24 hours'
                        OR NOT (SELECT current FROM secpal.fido_metadata_status))
                RETURNING singleton
            )
            SELECT CASE WHEN EXISTS (SELECT 1 FROM reserved) THEN 'reserved'
                WHEN retry_at > clock_timestamp() THEN 'retry_deferred' ELSE 'schedule_skipped' END
            FROM secpal.fido_metadata WHERE singleton
            """);
        return (string?)await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new InvalidOperationException("FIDO metadata state is unavailable.");
    }

    internal static async Task<CachedFidoMetadata?> ReadLatestAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT serial, signed_blob, payload_digest,
                outcome <> 'validation_failed'
                    AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
            FROM secpal.fido_metadata WHERE singleton AND serial IS NOT NULL
            """);
        return await ReadAsync(command, cancellationToken);
    }

    internal static async Task<bool> SaveRefreshAsync(NpgsqlConnection connection, string signedBlob,
        VerifiedFidoMetadata verified, string outcome, CancellationToken cancellationToken)
    {
        if (!verified.Hardware.IsCurrent || verified.Hardware.NextUpdate is not { } nextUpdate)
        {
            return false;
        }

        var rules = JsonSerializer.Serialize(verified.Hardware.Restrictions,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
        await using var command = connection.Command("SELECT secpal.accept_fido_metadata($1, $2, $3, $4, $5, $6::jsonb, $7)",
            verified.Hardware.Serial, signedBlob, verified.PayloadDigest, nextUpdate, verified.Hardware.KnownModels, rules, outcome);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal static async Task RecordFailureAsync(NpgsqlConnection connection, string outcome, DateTimeOffset? retryAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            UPDATE secpal.fido_metadata
            SET refresh_failed = true, outcome = $1, retry_at = $2 WHERE singleton
            """, outcome, (object?)retryAt ?? DBNull.Value);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<CachedFidoMetadata?> ReadAsync(NpgsqlCommand command, CancellationToken cancellationToken)
    {
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new(reader.GetInt32(0), reader.GetString(1), reader.GetFieldValue<byte[]>(2), reader.GetBoolean(3))
            : null;
    }
}
