// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed record TenantHardwareKey(Guid Reference, string? Label, DateTime RegisteredAt, bool Approved);
internal sealed record TenantHardwareStatus(TenantHardwareKey[] Keys, bool Assured, bool Verified);
internal sealed record TenantHardwareSetSelection(Guid First, Guid Second, bool IndependenceConfirmed);
internal sealed record TenantHardwareSetRequest(Guid RequestId, string Fingerprint, string Purpose, Guid IdentityId, Guid FirstReference, Guid SecondReference);
internal sealed record TenantAuthorityApproval(Guid RequestId, string Fingerprint, bool Confirmed,
    long FieldPermissions = 0, int DutyPermissions = 0)
{
    internal TenantAuthorityApproval? Normalize() => RequestId != Guid.Empty && Confirmed
        && Fingerprint is { Length: 64 } && Fingerprint.All(Uri.IsHexDigit)
            ? this with { Fingerprint = Fingerprint.ToLowerInvariant() } : null;
}
internal sealed record TenantAuthorityApprovalProof(TenantAuthorityApproval Request, System.Text.Json.JsonElement Assertion);
internal sealed record TenantRecoveryTarget(Guid MembershipId, bool EnablePersonnel = false, bool EnableOperations = false,
    long FieldPermissions = 0, int DutyPermissions = 0)
{
    internal bool Valid => MembershipId != Guid.Empty && !(EnablePersonnel && EnableOperations)
        && FieldPermissions >= 0 && (FieldPermissions & ~(long)(TenantPermission.GuardLog | TenantPermission.EquipmentMask)) == 0
        && DutyPermissions is >= 0 and <= 32767
        && (!(EnablePersonnel || EnableOperations) || (FieldPermissions == 0 && DutyPermissions == 0));
}
internal sealed record TenantRecoveryProof(TenantRecoveryTarget Request, System.Text.Json.JsonElement Assertion);
internal sealed record TenantRecoveryRequest(Guid RequestId, string Fingerprint, Guid TenantId, string RoleName, Guid IdentityId, long Permissions, int DutyPermissions);

internal sealed partial class TenantHardware(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings,
    SessionStore sessions, Passkeys passkeys)
{
    internal async Task<TenantHardwareStatus?> StatusAsync(ManagedSession session, bool installation, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        if (!await IsActiveAsync(connection, session, installation, cancellationToken))
        {
            return null;
        }

        var keys = installation ? [] : await ListKeysAsync(connection, session.AccountId, cancellationToken);
        await using var command = connection.Command("""
            SELECT secpal.has_tenant_hardware_proof($1, $2, $3)
            """, session.Hash, session.AccountId, installation);
        return new TenantHardwareStatus(keys, keys.Count(key => key.Approved) == 2,
            await command.ExecuteScalarAsync(cancellationToken) is true);
    }

    internal async Task<string?> BeginAsync(ManagedSession session, bool registration, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await IsActiveAsync(connection, session, false, cancellationToken))
        {
            return null;
        }

        var purpose = registration ? "enroll-proof" : "prove";
        var options = passkeys.CreateLogin();
        if (!registration)
        {
            var eligible = await ReadKeysAsync(connection, session.AccountId, approvedOnly: true, cancellationToken);
            if (eligible.Length < 2)
            {
                return null;
            }

            options = passkeys.CreateTenantHardwareAssertion(eligible);
        }

        await SaveChallengeAsync(connection, session, purpose, options, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<string?> BeginEstablishmentAsync(ManagedSession session, byte[] binding, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await sessions.CanAdministerAsync(connection, session.Hash, session.AccountId, cancellationToken))
        {
            return null;
        }

        var options = passkeys.CreateLogin();
        await SaveChallengeAsync(connection, session, "establish", options, cancellationToken, binding);
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<string?> EnrollmentOptionsAsync(ManagedSession session, AuthenticatorAssertionRawResponse? assertion,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, "enroll-proof", cancellationToken);
        if (assertion is null || challenge is null)
        {
            return null;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await IsActiveAsync(connection, session, false, cancellationToken) ||
            await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, challenge, cancellationToken,
                session.AccountId, ordinary: true) is null)
        {
            return null;
        }

        await using var name = connection.Command("""
            SELECT display_name FROM secpal.live_user_identity WHERE account_id = $1 AND state = 'active'
            """, session.AccountId);
        if (await name.ExecuteScalarAsync(cancellationToken) is not string displayName)
        {
            return null;
        }

        var excluded = await ReadKeysAsync(connection, session.AccountId, approvedOnly: false, cancellationToken);
        var options = passkeys.CreateTenantHardwareRegistration(session.AccountId, displayName, excluded);
        await SaveChallengeAsync(connection, session, "register", options, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<bool> RegisterAsync(ManagedSession session, AuthenticatorAttestationRawResponse? attestation,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, "register", cancellationToken);
        if (attestation is null || challenge is null)
        {
            return false;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        if (!await IsActiveAsync(connection, session, false, cancellationToken)
            || await ReadMetadataAsync(connection, cancellationToken) is not { } metadata
            || await passkeys.RegisterAsync(attestation, challenge, metadata, cancellationToken) is not { } credential
            || !credential.User.Id.AsSpan().SequenceEqual(Passkeys.TenantHardwareHandle(session.AccountId)))
        {
            return false;
        }

        var evidence = await Passkeys.ReadEvidenceAsync(attestation, credential.AaGuid, metadata, cancellationToken);
        await using var save = connection.Command("""
            SELECT secpal.register_tenant_hardware($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            """, session.Hash, process.Id, settings.Origin, credential.Id, credential.PublicKey, (long)credential.SignCount,
            credential.AaGuid, metadata.Serial, evidence.BatchKey, (object?)evidence.ChainKeys ?? DBNull.Value,
            (object?)evidence.Version ?? DBNull.Value);
        if (await save.ExecuteScalarAsync(cancellationToken) is not true)
        {
            return false;
        }

        await using var eligible = connection.Command("SELECT EXISTS (SELECT 1 FROM secpal.tenant_hardware_credential WHERE id = $1)",
            credential.Id);
        if (await eligible.ExecuteScalarAsync(cancellationToken) is not true)
        {
            return false;
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    internal async Task<bool> ProveAsync(ManagedSession session, AuthenticatorAssertionRawResponse? assertion,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, "prove", cancellationToken);
        if (assertion is null || challenge is null)
        {
            return false;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await IsActiveAsync(connection, session, false, cancellationToken))
        {
            return false;
        }

        if (!await VerifyTenantAssertionAsync(connection, session, assertion, challenge, cancellationToken))
        {
            return false;
        }

        await StoreProofAsync(connection, session, assertion.RawId, installation: false, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private async Task<bool> VerifyTenantAssertionAsync(NpgsqlConnection connection, ManagedSession session,
        AuthenticatorAssertionRawResponse assertion, string options, CancellationToken cancellationToken)
    {
        if (assertion.Response is null || assertion.RawId is not { Length: > 0 and <= 1023 } credential)
        {
            return false;
        }

        byte[] key;
        uint counter;
        await using (var read = connection.Command("""
            SELECT c.public_key, c.signature_counter FROM secpal.identity_credential c
            JOIN secpal.approved_tenant_hardware_key eligible ON eligible.id = c.id
            WHERE c.id = $1 AND c.account_id = $2 FOR NO KEY UPDATE OF c
            """, credential, session.AccountId))
        await using (var row = await read.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return false;
            }

            key = row.GetFieldValue<byte[]>(0);
            counter = checked((uint)row.GetInt64(1));
        }

        if (await passkeys.VerifyLoginAsync(assertion, options, session.AccountId, key, counter,
            cancellationToken, tenantHardware: true) is not { } verified)
        {
            return false;
        }

        await using var update = connection.Command("UPDATE secpal.identity_credential SET signature_counter = $2 WHERE id = $1",
            credential, (long)verified.SignCount);
        await update.ExecuteNonQueryAsync(cancellationToken);
        return true;
    }

    private static async Task<TenantHardwareKey[]> ListKeysAsync(NpgsqlConnection connection, Guid account,
        CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT c.reference, c.label, c.attested_at, a.id IS NOT NULL
            FROM secpal.tenant_hardware_credential h JOIN secpal.identity_credential c ON c.id = h.id
            LEFT JOIN secpal.approved_tenant_hardware_key a ON a.id = c.id
            WHERE h.account_id = $1 ORDER BY c.attested_at, c.reference
            """, account);
        return await TenantStore.ReadAsync(read, row => new TenantHardwareKey(row.GetGuid(0), row.IsDBNull(1) ? null : row.GetString(1),
            row.GetDateTime(2), row.GetBoolean(3)), cancellationToken);
    }

    private async Task<bool> IsActiveAsync(NpgsqlConnection connection, ManagedSession session, bool installation,
        CancellationToken cancellationToken)
    {
        if (installation)
        {
            return await sessions.CanAdministerAsync(connection, session.Hash, session.AccountId, cancellationToken);
        }

        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.live_user_session
                WHERE hash = $1 AND account_id = $2 AND process_id = $3 AND origin = $4)
            """, session.Hash, session.AccountId, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    private static async Task<byte[][]> ReadKeysAsync(NpgsqlConnection connection, Guid account, bool approvedOnly,
        CancellationToken cancellationToken)
    {
        // Keep revoked IDs in the registration exclusion list to avoid overwriting
        // a previously enrolled resident credential on the same authenticator.
        await using var read = connection.Command(approvedOnly
            ? "SELECT id FROM secpal.approved_tenant_hardware_key WHERE account_id = $1"
            : "SELECT id FROM secpal.identity_credential WHERE account_id = $1 AND aaguid IS NOT NULL", account);
        return await TenantStore.ReadAsync(read, row => row.GetFieldValue<byte[]>(0), cancellationToken);
    }

    private static async Task<HardwareMetadata?> ReadMetadataAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        int serial;
        string blob;
        byte[] digest;
        await using (var read = connection.Command("SELECT serial, signed_blob, payload_digest FROM secpal.tenant_hardware_metadata"))
        await using (var row = await read.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            serial = row.GetInt32(0);
            blob = row.GetString(1);
            digest = row.GetFieldValue<byte[]>(2);
        }

        var verified = await SignedFidoMetadata.VerifyAcceptedSnapshotAsync(blob, digest, cancellationToken);
        return verified.Hardware.IsCurrent && verified.Hardware.Serial == serial ? verified.Hardware : null;
    }

    private static async Task SaveChallengeAsync(NpgsqlConnection connection, ManagedSession session, string purpose,
        string options, CancellationToken cancellationToken, byte[]? binding = null)
    {
        await using var command = connection.Command("""
            INSERT INTO secpal.tenant_hardware_challenge (session_hash, purpose, options, binding, expires_at)
            VALUES ($1, $2, $3, $4, statement_timestamp() + interval '2 minutes')
            ON CONFLICT (session_hash) DO UPDATE SET purpose = excluded.purpose, options = excluded.options,
                binding = excluded.binding, expires_at = excluded.expires_at
            """, session.Hash, purpose, options, (object?)binding ?? DBNull.Value);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task<string?> TakeAsync(NpgsqlConnection connection, ManagedSession session, string purpose,
        CancellationToken cancellationToken, byte[]? binding = null)
    {
        await using var command = connection.Command("""
            WITH consumed AS (
                DELETE FROM secpal.tenant_hardware_challenge WHERE session_hash = $1 AND purpose = $2
                RETURNING options, expires_at, binding
            )
            SELECT options FROM consumed WHERE expires_at > statement_timestamp() AND binding IS NOT DISTINCT FROM $3
            """, session.Hash, purpose, (object?)binding ?? DBNull.Value);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }
}
