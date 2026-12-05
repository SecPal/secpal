using System.Data;
using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed class IdentityProcess
{
    internal Guid Id { get; } = Guid.NewGuid();
    internal DateTime StartedAt { get; } = DateTime.UtcNow;
}

internal sealed record OpenedSession(Guid AccountId, string Secret, DateTimeOffset ExpiresAt);

internal sealed class SessionStore(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings)
{
    internal async Task<bool> StartLoginAsync(byte[] challengeKey, string options, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            WITH expired AS (DELETE FROM secpal.identity_login_challenge WHERE expires_at <= clock_timestamp())
            INSERT INTO secpal.identity_login_challenge
            SELECT $1, $2, $3, clock_timestamp() + interval '2 minutes' FROM secpal.live_installation_identity
            WHERE origin = $4 AND EXISTS (SELECT 1 FROM secpal.administrator_assurance a
                JOIN secpal.installation_identity_authority authority ON authority.account_id = a.account_id
                WHERE authority.installation_id = live_installation_identity.id)
            """, challengeKey, process.Id, options, settings.Origin);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal async Task<string?> TakeLoginAsync(byte[] challengeKey, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            DELETE FROM secpal.identity_login_challenge
            WHERE hash = $1 AND process_id = $2 AND expires_at > clock_timestamp()
            RETURNING options
            """, challengeKey, process.Id);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }

    internal async Task<OpenedSession?> AuthenticateAsync(AuthenticatorAssertionRawResponse response, string options,
        Passkeys passkeys, byte[]? previousSession, CancellationToken cancellationToken)
    {
        if (response.RawId is not { Length: > 0 and <= 1023 })
        {
            return null;
        }

        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        // The metadata publisher takes the matching exclusive transaction lock. Acquire
        // before selecting credentials so the subsequent statement reads the committed policy.
        await using (var policy = connection.Command("SELECT pg_advisory_xact_lock_shared(50500847412)"))
        {
            await policy.ExecuteNonQueryAsync(cancellationToken);
        }

        Guid accountId;
        byte[] publicKey;
        uint counter;
        await using (var command = connection.Command("""
            SELECT c.account_id, c.public_key, c.signature_counter FROM secpal.identity_credential AS c
            JOIN secpal.eligible_identity_credential e ON e.id = c.id
            JOIN secpal.administrator_assurance a ON a.account_id = c.account_id
            CROSS JOIN secpal.live_installation_identity AS i WHERE c.id = $1 AND i.origin = $2
            FOR NO KEY UPDATE OF c
            """, response.RawId, settings.Origin))
        await using (var row = await command.ExecuteReaderAsync(CommandBehavior.SingleRow, cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            accountId = row.GetGuid(0);
            publicKey = row.GetFieldValue<byte[]>(1);
            counter = checked((uint)row.GetInt64(2));
        }

        var assertion = await passkeys.VerifyLoginAsync(response, options, accountId, publicKey, counter, cancellationToken);
        if (assertion is null)
        {
            return null;
        }

        var session = new OpenedSession(accountId, IdentitySecrets.Create(), DateTimeOffset.UtcNow.AddHours(8));
        await using var save = connection.Command("""
            WITH updated AS (UPDATE secpal.identity_credential SET signature_counter = $2 WHERE id = $1),
                 expired AS (DELETE FROM secpal.identity_session
                     WHERE expires_at <= clock_timestamp() OR (hash = $7 AND process_id = $5))
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id)
            SELECT $3, $4, $5, $6, $1 FROM secpal.eligible_identity_credential e
            JOIN secpal.administrator_assurance a ON a.account_id = e.account_id WHERE e.id = $1
            """, response.RawId, (long)assertion.SignCount, IdentitySecrets.Hash(session.Secret)!, accountId, process.Id, session.ExpiresAt, previousSession ?? Array.Empty<byte>());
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
                CROSS JOIN secpal.live_installation_identity AS i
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
                JOIN secpal.identity_session s ON s.account_id = a.account_id
                JOIN secpal.eligible_identity_credential e ON e.id = s.credential_id
                WHERE a.account_id = $1 AND i.origin = $2 AND s.hash = $3
                    AND s.process_id = $4 AND s.expires_at > clock_timestamp())
            """, accountId, settings.Origin, secret, process.Id);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    internal async Task<bool> IsIdentityReadyAsync(CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.live_installation_identity WHERE origin = $1)
            """, settings.Origin);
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
