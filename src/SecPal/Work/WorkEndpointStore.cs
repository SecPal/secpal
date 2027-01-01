// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record WorkEndpoint(Guid Id, AndroidAttestationEvidence Evidence);
internal sealed record WorkTenant(Guid MembershipId, string LegalName, string Approval);

internal sealed class WorkEndpointStore(NpgsqlDataSource dataSource, IdentityProcess process, AndroidWorkPolicy policy,
    AndroidAttestationStatus status)
{
    internal async Task<byte[]?> StartEnrollmentAsync(CancellationToken cancellationToken)
    {
        var challenge = RandomNumberGenerator.GetBytes(32);
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.work_endpoint_challenge WHERE expires_at <= statement_timestamp())
            INSERT INTO secpal.work_endpoint_challenge (hash, installation_id, process_id, expires_at)
            SELECT $1, i.id, $2, statement_timestamp() + interval '2 minutes'
            FROM secpal.live_installation_identity i WHERE i.origin = $3
            """, SHA256.HashData(challenge), process.Id, policy.Origin);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? challenge : null;
    }

    // Consume and register atomically. A retry of the same single-use challenge
    // must wait for an in-flight commit before looking up its own certificate.
    internal async Task<EndpointReference?> EnrollAsync(byte[] challenge, byte[] certificateHash,
        Func<Task<AndroidAttestationEvidence?>> verify, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        await using var consume = connection.Command("""
            DELETE FROM secpal.work_endpoint_challenge c USING secpal.live_installation_identity i
            WHERE c.installation_id = i.id AND i.origin = $3 AND c.hash = $1
            RETURNING CASE WHEN c.process_id = $2 AND c.expires_at > statement_timestamp() THEN c.installation_id END
            """, SHA256.HashData(challenge), process.Id, policy.Origin);
        // Include expired rows in the DELETE so we also wait for a transaction
        // that began just before expiry. Wrong-process/expired attempts roll back.
        if (await consume.ExecuteScalarAsync(cancellationToken) is not Guid installation) return null;
        if (await verify() is not { KeyOrigin: { } keyOrigin } evidence || !policy.Accepts(evidence, DateTimeOffset.UtcNow)
            || !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(evidence.CertificateHash), certificateHash))
        {
            await transaction.CommitAsync(cancellationToken);
            return null;
        }

        await using var command = connection.Command("""
            SELECT secpal.register_work_endpoint($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
            """, installation, policy.Origin, Convert.FromHexString(evidence.PublicKeyHash), Convert.FromHexString(evidence.CertificateHash),
            Convert.FromHexString(evidence.ApplicationSigner), evidence.ApplicationVersion, Convert.FromHexString(evidence.BootKey),
            evidence.OsVersion, evidence.OsPatch, evidence.VendorPatch, evidence.BootPatch, evidence.AttestationSerials, evidence.ExpiresAt,
            evidence.ApplicationId, evidence.AttestationSecurityLevel, evidence.KeyMintSecurityLevel, keyOrigin,
            evidence.VerifiedBootState, evidence.DeviceLocked);
        var endpoint = await command.ExecuteScalarAsync(cancellationToken) as Guid?;
        await transaction.CommitAsync(cancellationToken);
        return endpoint is Guid id ? new(id, evidence.PublicKeyHash) : null;
    }

    internal async Task<WorkEndpoint?> FindAsync(byte[] certificateHash, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT * FROM secpal.work_endpoint_evidence($1, $2)", policy.Origin, certificateHash);
        return await ReadEligibleAsync(command, cancellationToken);
    }

    internal async Task<(bool Known, WorkEndpoint? Endpoint)> FindOfflineAsync(byte[] certificateHash,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT * FROM secpal.work_endpoint_evidence($1, $2)", policy.Origin, certificateHash);
        var endpoint = await ReadEvidenceAsync(command, cancellationToken);
        if (endpoint is null || !policy.Accepts(endpoint.Evidence, DateTimeOffset.UtcNow))
        {
            return (true, null);
        }
        var restricted = await status.ReadAsync(cancellationToken);
        if (restricted is null)
        {
            return (false, null);
        }
        return (true, endpoint.Evidence.AttestationSerials.Any(restricted.Contains) ? null : endpoint);
    }

    internal async Task<WorkEndpoint?> FindAsync(Guid endpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT * FROM secpal.work_endpoint_by_id($1, $2)", policy.Origin, endpoint);
        return await ReadEligibleAsync(command, cancellationToken);
    }

    internal async Task<bool> RefreshStatusAsync(CancellationToken token) => await status.ReadAsync(token) is not null;

    private async Task<WorkEndpoint?> ReadEligibleAsync(NpgsqlCommand command, CancellationToken cancellationToken) =>
        await RefreshStatusAsync(cancellationToken) ? await ReadCurrentAsync(command, cancellationToken) : null;

    // May run under the lifecycle lock. Never refresh remotely here, and
    // reject a snapshot that expired while waiting for the lock or evidence.
    internal async Task<WorkEndpoint?> ReadCurrentAsync(NpgsqlCommand command, CancellationToken cancellationToken)
    {
        var endpoint = await ReadEvidenceAsync(command, cancellationToken);
        return endpoint is not null && IsCurrent(endpoint) ? endpoint : null;
    }

    internal bool IsCurrent(WorkEndpoint endpoint) =>
        status.Current is { } restricted && policy.Accepts(endpoint.Evidence, DateTimeOffset.UtcNow)
            && !endpoint.Evidence.AttestationSerials.Any(restricted.Contains);

    private static async Task<WorkEndpoint?> ReadEvidenceAsync(NpgsqlCommand command, CancellationToken cancellationToken)
    {
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken) || row.IsDBNull(row.GetOrdinal("application_id")))
        {
            return null;
        }

        var evidence = new AndroidAttestationEvidence(Hex(row, "public_key_hash"), Hex(row, "certificate_hash"),
            Hex(row, "application_signer"), row.GetInt64(row.GetOrdinal("application_version")), Hex(row, "boot_key"),
            row.GetInt32(row.GetOrdinal("os_version")), row.GetInt32(row.GetOrdinal("os_patch")),
            row.GetInt32(row.GetOrdinal("vendor_patch")), row.GetInt32(row.GetOrdinal("boot_patch")),
            row.GetFieldValue<string[]>(row.GetOrdinal("attestation_serials")),
            row.GetFieldValue<DateTimeOffset>(row.GetOrdinal("evidence_expires_at")),
            row.GetString(row.GetOrdinal("application_id")), row.GetString(row.GetOrdinal("attestation_security_level")),
            row.GetString(row.GetOrdinal("keymint_security_level")), row.GetString(row.GetOrdinal("key_origin")),
            row.GetString(row.GetOrdinal("verified_boot_state")), row.GetBoolean(row.GetOrdinal("device_locked")));
        return new WorkEndpoint(row.GetGuid(row.GetOrdinal("id")), evidence);
    }

    private static string Hex(NpgsqlDataReader row, string column) => Convert.ToHexStringLower(row.GetFieldValue<byte[]>(row.GetOrdinal(column)));

    internal async Task<ManagedSession?> RedeemAsync(Guid code, ManagedSession source, Guid endpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        var session = new ManagedSession(source.AccountId, RandomNumberGenerator.GetBytes(32));
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.work_oauth_code_use WHERE expires_at <= statement_timestamp()),
            redeemed AS (
                INSERT INTO secpal.work_oauth_code_use (hash, expires_at)
                VALUES ($1, statement_timestamp() + interval '5 minutes') ON CONFLICT DO NOTHING RETURNING hash
            ), copied AS (
                INSERT INTO secpal.identity_session (hash, credential_id, account_id, process_id, expires_at, generation)
                SELECT $2, s.credential_id, s.account_id, s.process_id,
                    least(s.expires_at, statement_timestamp() + interval '15 minutes'), s.generation
                FROM secpal.live_user_session s, redeemed
                WHERE s.hash = $3 AND s.account_id = $4 AND s.process_id = $5 AND s.origin = $6
                RETURNING hash
            )
            INSERT INTO secpal.work_session (session_hash, source_hash, endpoint_id) SELECT hash, $3, $7 FROM copied
            """, SHA256.HashData(code.ToByteArray(bigEndian: true)), session.Hash, source.Hash, source.AccountId,
            process.Id, policy.Origin, endpoint);
        var redeemed = await command.ExecuteNonQueryAsync(cancellationToken) == 1;
        if (redeemed)
        {
            // Only the optional, separately verified assertion from this exact WORK
            // login can follow the one-time exchange. Never renew its five minutes.
            await using var move = connection.Command("""
                UPDATE secpal.tenant_hardware_proof SET session_hash = $1
                WHERE session_hash = $2 AND secpal.has_tenant_hardware_proof($2, $3, false)
                """, session.Hash, source.Hash, source.AccountId);
            await move.ExecuteNonQueryAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        return redeemed ? session : null;
    }

    internal async Task<bool> IsActiveAsync(ManagedSession session, Guid endpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        return await IsActiveAsync(connection, session, endpoint, process.Id, policy.Origin, cancellationToken);
    }

    internal static async Task<bool> IsActiveAsync(NpgsqlConnection connection, ManagedSession session, Guid endpoint,
        Guid process, string origin, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.work_session w
                JOIN secpal.live_user_session s ON s.hash = w.source_hash
                JOIN secpal.live_user_session n ON n.hash = w.session_hash AND n.account_id = s.account_id
                WHERE w.session_hash = $1 AND s.account_id = $2 AND w.endpoint_id = $3
                    AND s.process_id = $4 AND n.process_id = $4 AND s.origin = $5 AND n.origin = $5)
            """, session.Hash, session.AccountId, endpoint, process, origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<bool> HasPersonalProofAsync(ManagedSession session, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var proof = connection.Command("SELECT secpal.has_tenant_hardware_proof($1, $2, false)",
            session.Hash, session.AccountId);
        return await proof.ExecuteScalarAsync(token) is true;
    }

    internal async Task<WorkTenant[]> ListAsync(ManagedSession session, Guid endpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT * FROM secpal.work_endpoint_tenants($1, $2, $3, $4)",
            session.Hash, process.Id, policy.Origin, endpoint);
        return await TenantStore.ReadAsync(command, row => new WorkTenant(row.GetGuid(0), row.GetString(1), row.GetString(2)), cancellationToken);
    }
}
