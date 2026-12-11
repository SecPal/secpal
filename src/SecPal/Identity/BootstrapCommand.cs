// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal static class BootstrapCommand
{
    internal static async Task<int> RunAsync(string[] args, NpgsqlDataSource dataSource, string origin, string rpId)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var cancellationToken = deadline.Token;
        return args switch
        {
            ["begin"] => await BeginAsync(dataSource, origin, cancellationToken),
            ["discard"] => await DiscardAsync(dataSource, origin, cancellationToken),
            ["activate", var id, "--confirm-independent-authenticators"] when Guid.TryParseExact(id, "D", out var transactionId) =>
                await ActivateAsync(dataSource, origin, rpId, transactionId, FidoMetadataStore.ReadForActivationAsync, cancellationToken),
            _ => Fail("Use --bootstrap begin, --bootstrap discard or --bootstrap activate <transaction-id> --confirm-independent-authenticators.")
        };
    }

    private static async Task<int> BeginAsync(NpgsqlDataSource dataSource, string origin, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockBootstrapAsync(cancellationToken);
        await using var expired = connection.Command("DELETE FROM secpal.identity_bootstrap WHERE expires_at <= clock_timestamp()");
        await expired.ExecuteNonQueryAsync(cancellationToken);

        var token = IdentitySecrets.Create();
        var id = Guid.NewGuid();
        await using var issue = connection.Command("""
            INSERT INTO secpal.identity_bootstrap (installation_id, id, account_id, origin, expires_at, token_hash)
            SELECT id, $1, $2, $3, clock_timestamp() + interval '15 minutes', $4 FROM secpal.installation
            WHERE identity_setup_required ON CONFLICT DO NOTHING
            """, id, Guid.NewGuid(), origin, IdentitySecrets.Hash(token)!);
        if (await issue.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Fail("Setup is closed or a transaction is already open. Discard an unfinished transaction before retrying.");
        }

        await transaction.CommitAsync(cancellationToken);
        Console.WriteLine($"Setup transaction {id:D} expires in 15 minutes.");
        Console.WriteLine(token);
        return 0;
    }

    private static async Task<int> DiscardAsync(NpgsqlDataSource dataSource, string origin, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockBootstrapAsync(cancellationToken);
        await using var command = connection.Command("DELETE FROM secpal.identity_bootstrap WHERE origin = $1", origin);
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        Console.WriteLine("Any open setup transaction for this origin was discarded.");
        return 0;
    }

    internal static async Task<int> ActivateAsync(NpgsqlDataSource dataSource, string origin, string rpId,
        Guid transactionId, Func<NpgsqlConnection, CancellationToken, Task<HardwareMetadata>> loadMetadata, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var (pending, target) = await ReadPendingAsync(connection, origin, transactionId, cancellationToken);
        if (pending.Count != 2)
        {
            return Fail("The setup transaction is unavailable or still needs two registrations.");
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        var metadata = await loadMetadata(connection, cancellationToken);
        if (!metadata.IsCurrent)
        {
            return Fail("Current signed FIDO authenticator metadata is unavailable. No identity was activated.");
        }

        var passkeys = new Passkeys(origin, rpId);
        var verified = new List<VerifiedCredential>(2);
        foreach (var credential in pending)
        {
            var result = await VerifiedCredential.CheckAsync(passkeys, rpId, target, credential, metadata, cancellationToken);
            if (result is null)
            {
                return Fail("Authenticator assurance could not be verified. No identity was activated.");
            }

            verified.Add(result);
        }

        await connection.LockBootstrapAsync(cancellationToken);
        await using var activate = connection.Command("""
            WITH claimed AS (
                DELETE FROM secpal.identity_bootstrap AS b USING secpal.installation AS i
                WHERE b.id = $1 AND b.origin = $2 AND b.expires_at > clock_timestamp()
                    AND b.installation_id = i.id AND i.identity_setup_required
                RETURNING b.account_id, b.installation_id
            ), account AS (
                INSERT INTO secpal.identity_account (id) SELECT account_id FROM claimed RETURNING id
            ), authority AS (
                INSERT INTO secpal.installation_identity_authority (installation_id, account_id)
                SELECT claimed.installation_id, account.id FROM claimed CROSS JOIN account RETURNING installation_id
            ), continuity AS (
                INSERT INTO secpal.installation_identity_continuity (installation_id, origin, database_oid)
                SELECT installation_id, $2, (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
                FROM authority
            )
            UPDATE secpal.installation AS i SET identity_setup_required = false
            FROM authority WHERE i.id = authority.installation_id
            RETURNING (SELECT id FROM account)
            """, transactionId, origin);
        if (!metadata.IsCurrent || await activate.ExecuteScalarAsync(cancellationToken) is not Guid accountId)
        {
            return Fail("The setup transaction is no longer available.");
        }

        if (target != accountId)
        {
            return Fail("Registration does not belong to this setup transaction.");
        }

        foreach (var credential in verified)
        {
            await credential.SaveAsync(connection, accountId, metadata.Serial, cancellationToken);
        }

        await using var assurance = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.administrator_assurance WHERE account_id = $1)
            """, accountId);
        if (await assurance.ExecuteScalarAsync(cancellationToken) is not true)
        {
            return Fail("The two authenticators do not meet current administrator assurance.");
        }

        await transaction.CommitAsync(cancellationToken);
        Console.WriteLine("The installation administrator is active. Setup authorization is closed.");
        return 0;
    }

    private static async Task<(List<PendingCredential> Credentials, Guid AccountId)> ReadPendingAsync(NpgsqlConnection connection, string origin,
        Guid transactionId, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT c.id, c.public_key, c.registration_options, c.registration_response, b.account_id
            FROM secpal.identity_bootstrap_credential AS c
            JOIN secpal.identity_bootstrap AS b ON b.id = c.bootstrap_id
            JOIN secpal.installation AS i ON i.id = b.installation_id
            WHERE b.id = $1 AND b.origin = $2 AND b.expires_at > clock_timestamp() AND i.identity_setup_required
            ORDER BY c.step
            """, transactionId, origin);
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        var pending = new List<PendingCredential>(2);
        var accountId = Guid.Empty;
        while (await rows.ReadAsync(cancellationToken))
        {
            accountId = rows.GetGuid(4);
            pending.Add(new PendingCredential(rows.GetFieldValue<byte[]>(0), rows.GetFieldValue<byte[]>(1),
                rows.GetString(2), rows.GetString(3)));
        }

        return (pending, accountId);
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
