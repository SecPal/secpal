using Fido2NetLib;
using Npgsql;

namespace SecPal.Identity;

internal sealed record CachedFidoMetadata(int Serial, string SignedBlob, byte[] PayloadDigest, bool UseConditionalRequest);

internal sealed class FidoMetadataStore(NpgsqlDataSource dataSource)
{
    internal async Task<bool> IsHealthyAsync(CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT COALESCE(NOT refresh_failed
                AND checked_at > clock_timestamp() - interval '48 hours'
                AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
                AND database_oid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()), false)
            FROM secpal.fido_metadata WHERE singleton
            """);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal static async Task<HardwareMetadata> ReadForActivationAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        // Keep the selected revision stable until the activation transaction commits.
        await using var command = connection.Command("""
            SELECT serial, signed_blob, payload_digest,
                NOT refresh_failed AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
            FROM secpal.fido_metadata
            WHERE singleton AND checked_at > clock_timestamp() - interval '48 hours'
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
    }

    internal static async Task<bool> ReserveRefreshAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            UPDATE secpal.fido_metadata SET attempted_at = clock_timestamp()
            WHERE singleton AND (attempted_at IS NULL OR attempted_at <= clock_timestamp() - interval '1 hour')
                AND (checked_at IS NULL OR checked_at <= clock_timestamp() - interval '24 hours'
                    OR next_update < (clock_timestamp() AT TIME ZONE 'UTC')::date
                    OR database_oid IS DISTINCT FROM
                        (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()))
            """);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal static async Task<CachedFidoMetadata?> ReadLatestAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT serial, signed_blob, payload_digest,
                NOT refresh_failed AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
            FROM secpal.fido_metadata
            WHERE singleton AND serial IS NOT NULL
            """);
        return await ReadAsync(command, cancellationToken);
    }

    internal static async Task<bool> SaveRefreshAsync(NpgsqlConnection connection, string signedBlob,
        VerifiedFidoMetadata verified, CancellationToken cancellationToken)
    {
        if (!verified.Hardware.IsCurrent || verified.Hardware.NextUpdate is not { } nextUpdate)
        {
            return false;
        }

        // Accept identical claims under the same serial for renewed signing evidence. A different
        // payload must carry a strictly higher serial, even across a process restart.
        await using var command = connection.Command("SELECT secpal.accept_fido_metadata($1, $2, $3, $4)",
            verified.Hardware.Serial, signedBlob, verified.PayloadDigest, nextUpdate);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal static async Task RecordFailureAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("UPDATE secpal.fido_metadata SET refresh_failed = true WHERE singleton");
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<CachedFidoMetadata?> ReadAsync(NpgsqlCommand command, CancellationToken cancellationToken)
    {
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new CachedFidoMetadata(reader.GetInt32(0), reader.GetString(1), reader.GetFieldValue<byte[]>(2), reader.GetBoolean(3))
            : null;
    }
}
