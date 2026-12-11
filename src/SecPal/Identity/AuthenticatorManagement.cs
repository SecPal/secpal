// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed record AuthenticatorSummary(Guid Reference, string? Label, Guid Model, DateTime RegisteredAt,
    DateTime? RevokedAt, bool Eligible, bool CurrentSession);
internal sealed record AuthenticatorInventory(bool MetadataCurrent, bool AdministratorAssured, AuthenticatorSummary[] Authenticators);
internal sealed record AuthenticatorChange(string Action, Guid? Target, string? Label)
{
    internal bool IsValid => Action switch
    {
        "rename" => Target.HasValue && Label is { Length: > 0 and <= 80 }
            && !string.IsNullOrWhiteSpace(Label) && !Label.Any(char.IsControl),
        "revoke" => Target.HasValue && Label is null,
        "add" => Target is null && Label is null,
        _ => false
    };
}
internal sealed record ManagedSession(Guid AccountId, byte[] Hash);
internal sealed record AuthenticatorChangeResult(string Action, Guid? TransactionId);

internal sealed class AuthenticatorManagement(NpgsqlDataSource dataSource, IdentitySettings settings,
    IdentityProcess process, Passkeys passkeys)
{
    internal async Task<AuthenticatorInventory?> ListAsync(ManagedSession session, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT status.current, q.account_id IS NOT NULL, c.reference, c.label, c.aaguid, c.attested_at,
                c.revoked_at, e.id IS NOT NULL, c.id = s.credential_id
            FROM secpal.identity_session s
            JOIN secpal.installation_identity_authority a ON a.account_id = s.account_id AND a.generation = s.generation
            JOIN secpal.live_installation_identity i ON i.id = a.installation_id
            JOIN secpal.identity_credential c ON c.account_id = s.account_id
            JOIN secpal.eligible_identity_credential signed_in ON signed_in.id = s.credential_id
            CROSS JOIN secpal.fido_metadata_status status
            LEFT JOIN secpal.administrator_assurance q ON q.account_id = s.account_id
            LEFT JOIN secpal.eligible_identity_credential e ON e.id = c.id
            WHERE s.hash = $1 AND s.account_id = $2 AND s.process_id = $3 AND i.origin = $4
                AND s.expires_at > clock_timestamp()
            ORDER BY c.revoked_at NULLS FIRST, c.attested_at, c.reference
            """, session.Hash, session.AccountId, process.Id, settings.Origin);
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        var authenticators = new List<AuthenticatorSummary>();
        var metadataCurrent = false;
        var assured = false;
        while (await rows.ReadAsync(cancellationToken))
        {
            metadataCurrent = rows.GetBoolean(0);
            assured = rows.GetBoolean(1);
            authenticators.Add(new(rows.GetGuid(2), rows.IsDBNull(3) ? null : rows.GetString(3), rows.GetGuid(4),
                rows.GetDateTime(5), rows.IsDBNull(6) ? null : rows.GetDateTime(6), rows.GetBoolean(7), rows.GetBoolean(8)));
        }

        return authenticators.Count == 0 ? null : new(metadataCurrent, assured, authenticators.ToArray());
    }

    internal async Task<string?> BeginAsync(ManagedSession session, AuthenticatorChange change, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        if (!await CanChangeAsync(connection, session, cancellationToken))
        {
            return null;
        }

        var options = passkeys.CreateLogin();
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_management_challenge
                WHERE expires_at <= clock_timestamp() AND session_hash <> $1)
            INSERT INTO secpal.identity_management_challenge (session_hash, process_id, options, action, target, label, expires_at)
            SELECT $1, $2, $3, $4, $5, $6, clock_timestamp() + interval '2 minutes'
            WHERE $5::uuid IS NULL OR EXISTS (SELECT 1 FROM secpal.identity_credential
                WHERE account_id = $7 AND reference = $5 AND revoked_at IS NULL)
            ON CONFLICT (session_hash) DO UPDATE SET process_id = EXCLUDED.process_id, options = EXCLUDED.options,
                action = EXCLUDED.action, target = EXCLUDED.target, label = EXCLUDED.label, expires_at = EXCLUDED.expires_at
            """, session.Hash, process.Id, options, change.Action, (object?)change.Target ?? DBNull.Value,
            (object?)change.Label ?? DBNull.Value, session.AccountId);
        var changed = await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return changed == 1 ? options : null;
    }

    internal async Task<AuthenticatorChangeResult?> ApplyAsync(ManagedSession session, AuthenticatorAssertionRawResponse? assertion,
        byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, cancellationToken);
        if (challenge is null || assertion is null)
        {
            return null;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        if (!await CanChangeAsync(connection, session, cancellationToken)
            || await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, challenge.Value.Options, cancellationToken,
                session.AccountId) is null)
        {
            return null;
        }

        Guid? recoveryId = null;
        if (challenge.Value.Change.Action == "add")
        {
            await using var prune = connection.Command("SELECT secpal.prune_identity_recovery()");
            await prune.ExecuteNonQueryAsync(cancellationToken);
            await using var add = connection.Command("SELECT secpal.stage_authenticator_addition($1, $2, $3, $4)",
                browser, process.Id, assertion.RawId, settings.Origin);
            if (await add.ExecuteScalarAsync(cancellationToken) is not Guid id)
            {
                return null;
            }

            recoveryId = id;
        }
        else
        {
            await using var change = connection.Command("SELECT secpal.change_authenticator($1, $2, $3, $4, $5)",
                session.AccountId, assertion.RawId, challenge.Value.Change.Target!.Value,
                (object?)challenge.Value.Change.Label ?? DBNull.Value, settings.Origin);
            if (await change.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return null;
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return new AuthenticatorChangeResult(challenge.Value.Change.Action, recoveryId);
    }

    private async Task<(string Options, AuthenticatorChange Change)?> TakeAsync(NpgsqlConnection connection,
        ManagedSession session, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            DELETE FROM secpal.identity_management_challenge
            WHERE session_hash = $1 AND process_id = $2 AND expires_at > clock_timestamp()
            RETURNING options, action, target, label
            """, session.Hash, process.Id);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? (row.GetString(0), new AuthenticatorChange(row.GetString(1), row.IsDBNull(2) ? null : row.GetGuid(2),
                row.IsDBNull(3) ? null : row.GetString(3)))
            : null;
    }

    private async Task<bool> CanChangeAsync(NpgsqlConnection connection, ManagedSession session, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.identity_session s
                JOIN secpal.eligible_identity_credential e ON e.id = s.credential_id
                JOIN secpal.installation_identity_authority a ON a.account_id = s.account_id AND a.generation = s.generation
                JOIN secpal.administrator_assurance q ON q.account_id = a.account_id
                JOIN secpal.live_installation_identity i ON i.id = a.installation_id
                WHERE s.hash = $1 AND s.account_id = $2 AND s.process_id = $3 AND i.origin = $4
                    AND s.expires_at > clock_timestamp())
            """, session.Hash, session.AccountId, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }
}
