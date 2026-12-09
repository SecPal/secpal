// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed class IdentityProcess
{
    internal Guid Id { get; } = Guid.NewGuid();
    internal DateTime StartedAt { get; } = DateTime.UtcNow;
}

internal sealed record LoginChallenge(string Options, Guid Generation, DateTime IssuedAt);
internal sealed record OpenedSession(Guid AccountId, string Secret, DateTimeOffset ExpiresAt);

internal sealed class SessionStore(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings)
{
    internal async Task<bool> StartLoginAsync(byte[] challengeKey, string options, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_login_challenge WHERE expires_at <= clock_timestamp())
            INSERT INTO secpal.identity_login_challenge (hash, process_id, options, expires_at, generation)
            SELECT $1, $2, $3, clock_timestamp() + interval '2 minutes', a.generation
            FROM secpal.live_installation_identity i
            JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
            WHERE i.origin = $4 AND (
                EXISTS (SELECT 1 FROM secpal.administrator_assurance q WHERE q.account_id = a.account_id)
                OR EXISTS (SELECT 1 FROM secpal.live_user_identity u WHERE u.installation_id = i.id AND u.state = 'active')
            )
            """, challengeKey, process.Id, options, settings.Origin);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal async Task<LoginChallenge?> TakeLoginAsync(byte[] challengeKey, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            DELETE FROM secpal.identity_login_challenge
            WHERE hash = $1 AND process_id = $2 AND expires_at > clock_timestamp()
            RETURNING options, generation, issued_at
            """, challengeKey, process.Id);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new LoginChallenge(row.GetString(0), row.GetGuid(1), row.GetDateTime(2)) : null;
    }

    internal async Task<OpenedSession?> AuthenticateAsync(AuthenticatorAssertionRawResponse response, LoginChallenge challenge,
        Passkeys passkeys, byte[]? previousSession, CancellationToken cancellationToken,
        bool? ordinary = null, TimeSpan? lifetime = null)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (await EligibleAssertion.VerifyAsync(connection, passkeys, response, challenge.Options, cancellationToken, ordinary: ordinary) is not Guid accountId)
        {
            return null;
        }

        var session = new OpenedSession(accountId, IdentitySecrets.Create(), DateTimeOffset.UtcNow.Add(lifetime ?? TimeSpan.FromHours(8)));
        await using var save = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_session
                WHERE expires_at <= clock_timestamp() OR (hash = $6 AND process_id = $4))
            INSERT INTO secpal.identity_session (credential_id, hash, account_id, process_id, expires_at, generation)
            SELECT $1, $2, $3, $4, $5, g.generation FROM secpal.live_identity_generation g
            JOIN secpal.active_identity_credential c ON c.account_id = g.account_id AND c.id = $1
            WHERE g.account_id = $3 AND g.origin = $8 AND ((c.ordinary AND g.sign_in_since <= $9) OR (NOT c.ordinary AND
                g.generation = $7 AND EXISTS (SELECT 1 FROM secpal.administrator_assurance q WHERE q.account_id = $3)
            ))
            """, response.RawId, IdentitySecrets.Hash(session.Secret)!, accountId, process.Id, session.ExpiresAt,
            previousSession ?? Array.Empty<byte>(), challenge.Generation, settings.Origin, challenge.IssuedAt);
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
                JOIN secpal.active_identity_credential e ON e.id = s.credential_id AND e.account_id = s.account_id
                JOIN secpal.live_identity_generation g ON g.account_id = s.account_id AND g.generation = s.generation
                WHERE s.hash = $1 AND s.account_id = $2 AND s.process_id = $3 AND s.expires_at > clock_timestamp()
                    AND g.origin = $4)
            """, secret, accountId, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<bool> CanAdministerAsync(byte[] secret, Guid accountId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        return await CanAdministerAsync(connection, secret, accountId, cancellationToken);
    }

    internal async Task<bool> CanAdministerAsync(NpgsqlConnection connection, byte[] secret, Guid accountId,
        CancellationToken cancellationToken)
    {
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
