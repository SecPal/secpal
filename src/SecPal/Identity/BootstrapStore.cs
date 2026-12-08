// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Data;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed record BootstrapProgress(Guid TransactionId, int RegisteredAuthenticators);
internal sealed record Bootstrap(Guid Id, Guid AccountId, byte[][] Credentials)
{
    internal BootstrapProgress Progress => new(Id, Credentials.Length);
}
internal sealed record Registration(Guid TransactionId, int Step, string Options);
internal sealed record PendingCredential(byte[] Id, byte[] PublicKey, string Options, string Response);

internal sealed class BootstrapStore(NpgsqlDataSource dataSource, IdentitySettings settings, IdentityProcess process)
{
    internal async Task<bool> RedeemAsync(byte[] token, byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            UPDATE secpal.identity_bootstrap AS b
            SET token_hash = NULL, browser_hash = $2
            FROM secpal.installation AS i
            WHERE i.id = b.installation_id AND i.identity_setup_required AND b.token_hash = $1
                AND b.origin = $3 AND b.issued_at >= $4 AND b.expires_at > clock_timestamp()
            """, token, browser, settings.Origin, process.StartedAt);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal async Task<BootstrapProgress?> ReadProgressAsync(byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        return (await ReadAsync(connection, browser, cancellationToken))?.Progress;
    }

    internal async Task<string?> BeginRegistrationAsync(byte[] browser, Passkeys passkeys, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockBootstrapAsync(cancellationToken);
        var bootstrap = await ReadAsync(connection, browser, cancellationToken);
        if (bootstrap is null || bootstrap.Credentials.Length >= 2)
        {
            return null;
        }

        var options = passkeys.CreateRegistration(bootstrap.AccountId, bootstrap.Credentials);
        await using var command = connection.Command("""
            UPDATE secpal.identity_bootstrap SET registration_options = $2, registration_step = $3,
                registration_expires_at = LEAST(expires_at, clock_timestamp() + interval '2 minutes')
            WHERE id = $1 AND expires_at > clock_timestamp()
            """, bootstrap.Id, options, bootstrap.Credentials.Length + 1);
        var changed = await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return changed == 1 ? options : null;
    }

    internal async Task<Registration?> TakeRegistrationAsync(byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            UPDATE secpal.identity_bootstrap AS b
            SET registration_options = NULL, registration_step = NULL, registration_expires_at = NULL
            FROM secpal.installation AS i
            WHERE i.id = b.installation_id AND i.identity_setup_required AND b.browser_hash = $1
                AND b.origin = $2 AND b.issued_at >= $3 AND b.registration_expires_at > clock_timestamp()
            RETURNING old.id, old.registration_step, old.registration_options
            """, browser, settings.Origin, process.StartedAt);
        await using var row = await command.ExecuteReaderAsync(CommandBehavior.SingleRow, cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new Registration(row.GetGuid(0), row.GetInt32(1), row.GetString(2)) : null;
    }

    internal async Task<BootstrapProgress?> StageAsync(byte[] browser, Registration registration,
        PendingCredential credential, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockBootstrapAsync(cancellationToken);
        var bootstrap = await ReadAsync(connection, browser, cancellationToken);
        if (bootstrap?.Id != registration.TransactionId || bootstrap.Credentials.Length + 1 != registration.Step)
        {
            return null;
        }

        await using var command = connection.Command("""
            INSERT INTO secpal.identity_bootstrap_credential
                (bootstrap_id, step, id, public_key, registration_options, registration_response)
            SELECT id, $2, $3, $4, $5, $6 FROM secpal.identity_bootstrap
            WHERE id = $1 AND expires_at > clock_timestamp()
            ON CONFLICT DO NOTHING
            """, bootstrap.Id, registration.Step, credential.Id, credential.PublicKey, credential.Options, credential.Response);
        var changed = await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return changed == 1 ? new BootstrapProgress(bootstrap.Id, registration.Step) : null;
    }

    private async Task<Bootstrap?> ReadAsync(NpgsqlConnection connection, byte[] browser, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT b.id, b.account_id, ARRAY(SELECT c.id FROM secpal.identity_bootstrap_credential AS c
                WHERE c.bootstrap_id = b.id ORDER BY c.step)
            FROM secpal.identity_bootstrap AS b JOIN secpal.installation AS i ON i.id = b.installation_id
            WHERE i.identity_setup_required AND b.browser_hash = $1 AND b.origin = $2
                AND b.issued_at >= $3 AND b.expires_at > clock_timestamp()
            """, browser, settings.Origin, process.StartedAt);
        await using var row = await command.ExecuteReaderAsync(CommandBehavior.SingleRow, cancellationToken);
        return await row.ReadAsync(cancellationToken)
            ? new Bootstrap(row.GetGuid(0), row.GetGuid(1), row.GetFieldValue<byte[][]>(2))
            : null;
    }
}
