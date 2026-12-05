using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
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
        var pending = await ReadPendingAsync(connection, origin, transactionId, cancellationToken);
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
        var verified = new List<(RegisteredPublicKeyCredential Credential, AuthenticatorEvidence Evidence)>(2);
        foreach (var credential in pending)
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(credential.Response);
            var result = response is null ? null : await passkeys.RegisterAsync(response, credential.Options, metadata, cancellationToken);
            if (result is null || !result.Id.AsSpan().SequenceEqual(credential.Id)
                || !result.PublicKey.AsSpan().SequenceEqual(credential.PublicKey)
                || CredentialCreateOptions.FromJson(credential.Options).Rp.Id != rpId)
            {
                return Fail("Authenticator assurance could not be verified. No identity was activated.");
            }

            verified.Add((result, await Passkeys.ReadEvidenceAsync(response!, result.AaGuid, metadata, cancellationToken)));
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

        foreach (var (credential, evidence) in verified)
        {
            if (!credential.User.Id.AsSpan().SequenceEqual(accountId.ToByteArray()))
            {
                return Fail("Registration does not belong to this setup transaction.");
            }

            await using var save = connection.Command("""
                INSERT INTO secpal.identity_credential
                    (id, account_id, public_key, signature_counter, aaguid, metadata_serial,
                     attestation_batch_key, attestation_chain_keys, authenticator_version)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                """, credential.Id, accountId, credential.PublicKey, (long)credential.SignCount, credential.AaGuid,
                metadata.Serial, evidence.BatchKey, (object?)evidence.ChainKeys ?? DBNull.Value,
                (object?)evidence.Version ?? DBNull.Value);
            await save.ExecuteNonQueryAsync(cancellationToken);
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

    private static async Task<List<PendingCredential>> ReadPendingAsync(NpgsqlConnection connection, string origin,
        Guid transactionId, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            SELECT c.id, c.public_key, c.registration_options, c.registration_response
            FROM secpal.identity_bootstrap_credential AS c
            JOIN secpal.identity_bootstrap AS b ON b.id = c.bootstrap_id
            JOIN secpal.installation AS i ON i.id = b.installation_id
            WHERE b.id = $1 AND b.origin = $2 AND b.expires_at > clock_timestamp() AND i.identity_setup_required
            ORDER BY c.step
            """, transactionId, origin);
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        var pending = new List<PendingCredential>(2);
        while (await rows.ReadAsync(cancellationToken))
        {
            pending.Add(new PendingCredential(rows.GetFieldValue<byte[]>(0), rows.GetFieldValue<byte[]>(1),
                rows.GetString(2), rows.GetString(3)));
        }

        return pending;
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
