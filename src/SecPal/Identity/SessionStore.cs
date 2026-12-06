// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed class IdentityProcess
{
    internal Guid Id { get; } = Guid.NewGuid();
    internal DateTime StartedAt { get; } = DateTime.UtcNow;
}

internal sealed record LoginChallenge(string Options, Guid Generation);
internal sealed record OpenedSession(Guid AccountId, string Secret, DateTimeOffset ExpiresAt);

internal sealed class SessionStore(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings)
{
    internal async Task<bool> StartLoginAsync(byte[] challengeKey, string options, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_login_challenge WHERE expires_at <= clock_timestamp())
            INSERT INTO secpal.identity_login_challenge
            SELECT $1, $2, $3, clock_timestamp() + interval '2 minutes', a.generation
            FROM secpal.live_installation_identity i
            JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
            JOIN secpal.administrator_assurance q ON q.account_id = a.account_id
            WHERE i.origin = $4
            """, challengeKey, process.Id, options, settings.Origin);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal async Task<LoginChallenge?> TakeLoginAsync(byte[] challengeKey, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            DELETE FROM secpal.identity_login_challenge
            WHERE hash = $1 AND process_id = $2 AND expires_at > clock_timestamp()
            RETURNING options, generation
            """, challengeKey, process.Id);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new LoginChallenge(row.GetString(0), row.GetGuid(1)) : null;
    }

    internal async Task<OpenedSession?> AuthenticateAsync(AuthenticatorAssertionRawResponse response, LoginChallenge challenge,
        Passkeys passkeys, byte[]? previousSession, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (await EligibleAssertion.VerifyAsync(connection, passkeys, response, challenge.Options, cancellationToken) is not Guid accountId)
        {
            return null;
        }

        var session = new OpenedSession(accountId, IdentitySecrets.Create(), DateTimeOffset.UtcNow.AddHours(8));
        await using var save = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_session
                WHERE expires_at <= clock_timestamp() OR (hash = $6 AND process_id = $4))
            INSERT INTO secpal.identity_session (credential_id, hash, account_id, process_id, expires_at, generation)
            SELECT $1, $2, $3, $4, $5, a.generation FROM secpal.live_installation_identity i
            JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
            JOIN secpal.administrator_assurance q ON q.account_id = a.account_id
            WHERE a.account_id = $3 AND a.generation = $7 AND i.origin = $8
            """, response.RawId, IdentitySecrets.Hash(session.Secret)!, accountId, process.Id, session.ExpiresAt,
            previousSession ?? Array.Empty<byte>(), challenge.Generation, settings.Origin);
        if (await save.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return null;
        }

        await transaction.CommitAsync(cancellationToken);
        return session;
    }

    internal async Task<bool> IsActiveAsync(byte[] secret, Guid accountId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.identity_session AS s
                JOIN secpal.eligible_identity_credential e ON e.id = s.credential_id
                JOIN secpal.installation_identity_authority a ON a.account_id = s.account_id AND a.generation = s.generation
                JOIN secpal.live_installation_identity i ON i.id = a.installation_id
                WHERE s.hash = $1 AND s.account_id = $2 AND s.process_id = $3 AND s.expires_at > clock_timestamp()
                    AND i.origin = $4)
            """, secret, accountId, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<bool> CanAdministerAsync(byte[] secret, Guid accountId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.installation_identity_authority AS a
                JOIN secpal.live_installation_identity AS i ON i.id = a.installation_id
                JOIN secpal.administrator_assurance assurance ON assurance.account_id = a.account_id
                JOIN secpal.identity_session s ON s.account_id = a.account_id AND s.generation = a.generation
                JOIN secpal.eligible_identity_credential e ON e.id = s.credential_id
                WHERE a.account_id = $1 AND i.origin = $2 AND s.hash = $3
                    AND s.process_id = $4 AND s.expires_at > clock_timestamp())
            """, accountId, settings.Origin, secret, process.Id);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task RevokeAsync(byte[] secret, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("DELETE FROM secpal.identity_session WHERE hash = $1 AND process_id = $2",
            secret, process.Id);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
