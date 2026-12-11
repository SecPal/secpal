// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;

namespace SecPal.Identity;

internal sealed record UserEnrollmentProgress(Guid RequestId, string DisplayName, string? Fingerprint, bool Complete, bool Suspended);
internal sealed record UserRegistration(Guid CeremonyId, string Options);

internal sealed class UserEnrollmentStore(NpgsqlDataSource dataSource, IdentitySettings settings,
    IdentityProcess process, Passkeys passkeys)
{
    internal async Task<bool> RedeemAsync(string purpose, byte[] code, byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("SELECT secpal.redeem_user_enrollment($1, $2, $3, $4, $5)",
            purpose, code, browser, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<UserEnrollmentProgress?> ReadAsync(string purpose, byte[] browser, byte[]? session,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT id, display_name, approval, completed_at IS NOT NULL, state = 'suspended' FROM secpal.live_user_enrollment
            WHERE browser_hash = $1 AND process_id = $2 AND origin = $3 AND purpose = $4
                AND session_hash IS NOT DISTINCT FROM $5
            """, browser, process.Id, settings.Origin, purpose, (object?)session ?? DBNull.Value);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? new(row.GetGuid(0), row.GetString(1), row.IsDBNull(2) ? null : row.GetString(2), row.GetBoolean(3), row.GetBoolean(4))
            : null;
    }

    internal async Task<string?> BeginAsync(string purpose, byte[] browser, byte[]? session,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        Guid requestId;
        string options;
        await using (var read = connection.Command("""
            SELECT r.id, r.account_id, r.display_name, ARRAY(SELECT c.id FROM secpal.identity_credential c
                WHERE r.purpose = 'add' AND c.account_id = r.account_id AND c.revoked_at IS NULL)
            FROM secpal.live_user_enrollment r
            WHERE r.browser_hash = $1 AND r.process_id = $2 AND r.origin = $3 AND r.purpose = $4
                AND r.session_hash IS NOT DISTINCT FROM $5 AND r.completed_at IS NULL AND r.approval IS NULL
            """, browser, process.Id, settings.Origin, purpose, (object?)session ?? DBNull.Value))
        await using (var row = await read.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            requestId = row.GetGuid(0);
            options = passkeys.CreateUserRegistration(row.GetGuid(1), row.GetString(2), row.GetFieldValue<byte[][]>(3));
        }

        await using var save = connection.Command("""
            UPDATE secpal.user_enrollment SET ceremony_id = gen_random_uuid(), options = $2,
                options_expires_at = LEAST(expires_at, clock_timestamp() + interval '2 minutes')
            WHERE id = $1
            """, requestId, options);
        await save.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<bool> RegisterAsync(string purpose, byte[] browser, byte[]? session,
        AuthenticatorAttestationRawResponse? response, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        UserRegistration registration;
        await using (var take = connection.Command("""
            WITH candidate AS (
                SELECT v.id, v.ceremony_id, v.options FROM secpal.live_user_enrollment v
                WHERE v.browser_hash = $1 AND v.process_id = $2 AND v.origin = $3 AND v.purpose = $4
                    AND v.session_hash IS NOT DISTINCT FROM $5 AND v.completed_at IS NULL
                    AND v.options_expires_at > clock_timestamp()
            )
            UPDATE secpal.user_enrollment r SET options = NULL, options_expires_at = NULL
            FROM candidate c WHERE r.id = c.id AND r.ceremony_id = c.ceremony_id
                AND r.options_expires_at > clock_timestamp()
            RETURNING c.ceremony_id, c.options
            """, browser, process.Id, settings.Origin, purpose, (object?)session ?? DBNull.Value))
        await using (var row = await take.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return false;
            }

            registration = new(row.GetGuid(0), row.GetString(1));
        }

        if (response is null || await passkeys.RegisterUserAsync(response, registration.Options, cancellationToken) is not { } key)
        {
            return false;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        await using var stage = connection.Command("SELECT secpal.stage_user_passkey($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            browser, process.Id, registration.CeremonyId, settings.Origin, (object?)session ?? DBNull.Value,
            key.Id, key.PublicKey, (long)key.SignCount, key.IsBackupEligible);
        if (await stage.ExecuteScalarAsync(cancellationToken) is not true)
        {
            return false;
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }
}
