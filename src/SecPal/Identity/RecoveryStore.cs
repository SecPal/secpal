using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed record RecoveryProgress(Guid TransactionId, string Purpose, int RegisteredAuthenticators,
    int RequiredAuthenticators, bool SurvivorVerified, string? Approval, bool Activated);
internal sealed record RecoveryRequest(Guid Id, Guid InstallationId, Guid AccountId, Guid Generation,
    string Purpose, DateTime IssuedAt, DateTime ExpiresAt, byte[]? Survivor, bool Proved)
{
    internal int Required => Purpose is "full" or "restore" ? 2 : 1;

    internal static RecoveryRequest Read(NpgsqlDataReader row) => new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
        row.GetGuid(3), row.GetString(4), row.GetDateTime(5), row.GetDateTime(6),
        row.IsDBNull(7) ? null : row.GetFieldValue<byte[]>(7), row.GetBoolean(8));
}

internal sealed class RecoveryStore(NpgsqlDataSource dataSource, IdentitySettings settings, IdentityProcess process, Passkeys passkeys)
{
    private const string ActiveBrowser = """
        r.browser_hash = $1 AND r.origin = $2 AND r.process_id = $3
        AND r.expires_at > clock_timestamp() AND r.generation = a.generation
        AND (r.purpose = 'restore') = NOT EXISTS (
            SELECT 1 FROM secpal.live_installation_identity i WHERE i.id = r.installation_id AND i.origin = r.origin)
        """;

    internal async Task<bool> RedeemAsync(byte[] code, byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        await using var redeem = connection.Command("""
            UPDATE secpal.identity_recovery r SET code_hash = NULL, browser_hash = $2, process_id = $3
            FROM secpal.installation_identity_authority a
            WHERE r.code_hash = $1 AND r.origin = $4 AND r.expires_at > clock_timestamp()
                AND r.installation_id = a.installation_id AND r.account_id = a.account_id AND r.generation = a.generation
                AND (r.purpose = 'restore') = NOT EXISTS (
                    SELECT 1 FROM secpal.live_installation_identity i WHERE i.id = r.installation_id AND i.origin = r.origin)
            """, code, browser, process.Id, settings.Origin);
        if (await redeem.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return false;
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    internal async Task<RecoveryProgress?> ProgressAsync(byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        var request = await ReadBrowserAsync(connection, browser, cancellationToken);
        if (request is null)
        {
            await using var completed = connection.Command("""
                SELECT id, purpose FROM secpal.identity_recovery_completion
                WHERE browser_hash = $1 AND origin = $2 AND process_id = $3 AND expires_at > clock_timestamp()
                """, browser, settings.Origin, process.Id);
            await using var row = await completed.ExecuteReaderAsync(cancellationToken);
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            var purpose = row.GetString(1);
            var count = purpose is "full" or "restore" ? 2 : 1;
            return new RecoveryProgress(row.GetGuid(0), purpose, count, count, true, null, true);
        }

        var pending = await RecoveryEvidence.ReadAsync(connection, request.Id, cancellationToken);
        var progress = new RecoveryProgress(request.Id, request.Purpose, pending.Count, request.Required, request.Proved,
            pending.Count == request.Required ? RecoveryEvidence.Approval(request, pending) : null, false);
        await transaction.CommitAsync(cancellationToken);
        return progress;
    }

    internal async Task<string?> BeginAsync(byte[] browser, bool proof, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var request = await ReadBrowserAsync(connection, browser, cancellationToken);
        if (request is null || !AcceptsCeremony(request, proof))
        {
            return null;
        }

        var pending = await RecoveryEvidence.ReadAsync(connection, request.Id, cancellationToken);
        if (pending.Count >= request.Required)
        {
            return null;
        }

        var options = proof ? passkeys.CreateLogin()
            : passkeys.CreateRegistration(request.AccountId, await ExcludedCredentialsAsync(connection, request, pending, cancellationToken));
        await using var save = connection.Command("""
            UPDATE secpal.identity_recovery SET options = $2,
                options_expires_at = LEAST(expires_at, clock_timestamp() + interval '2 minutes')
            WHERE id = $1 AND expires_at > clock_timestamp()
            """, request.Id, options);
        var result = await save.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return result == 1 ? options : null;
    }

    internal async Task<bool> ProveAsync(byte[] browser, AuthenticatorAssertionRawResponse? assertion,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var ceremony = await TakeAsync(connection, browser, proof: true, cancellationToken);
        if (ceremony is null || assertion is null)
        {
            return false;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var request = await ReadBrowserAsync(connection, browser, cancellationToken);
        if (request is null || request.Id != ceremony.TransactionId || !AcceptsCeremony(request, proof: true)
            || await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, ceremony.Options, cancellationToken,
                request.AccountId, request.Survivor) is null)
        {
            return false;
        }

        await using var save = connection.Command("""
            UPDATE secpal.identity_recovery SET proof_at = clock_timestamp(), options = NULL, options_expires_at = NULL
            WHERE id = $1 AND expires_at > clock_timestamp()
            """, request.Id);
        if (await save.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return false;
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    internal async Task<bool> StageAsync(byte[] browser, AuthenticatorAttestationRawResponse? response,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var ceremony = await TakeAsync(connection, browser, proof: false, cancellationToken);
        if (ceremony is null || response is null
            || await passkeys.RegisterAsync(response, ceremony.Options, null, cancellationToken) is not { } credential)
        {
            return false;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var request = await ReadBrowserAsync(connection, browser, cancellationToken);
        if (request is null || request.Id != ceremony.TransactionId || !AcceptsCeremony(request, proof: false))
        {
            return false;
        }

        var pending = await RecoveryEvidence.ReadAsync(connection, request.Id, cancellationToken);
        if (pending.Count + 1 != ceremony.Step || pending.Count >= request.Required)
        {
            return false;
        }

        await using var save = connection.Command("""
            INSERT INTO secpal.identity_recovery_credential
                (recovery_id, slot, id, public_key, registration_options, registration_response)
            SELECT r.id, $2, $3, $4, $5, $6 FROM secpal.identity_recovery r
            WHERE r.id = $1 AND r.expires_at > clock_timestamp()
                AND NOT EXISTS (SELECT 1 FROM secpal.identity_credential c WHERE c.id = $3 OR c.public_key = $4)
            ON CONFLICT DO NOTHING
            """, request.Id, ceremony.Step, credential.Id, credential.PublicKey, ceremony.Options,
            System.Text.Json.JsonSerializer.Serialize(response));
        if (await save.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return false;
        }

        await using var clear = connection.Command("""
            UPDATE secpal.identity_recovery SET options = NULL, options_expires_at = NULL WHERE id = $1
            """, request.Id);
        await clear.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private async Task<Registration?> TakeAsync(NpgsqlConnection connection, byte[] browser, bool proof,
        CancellationToken cancellationToken)
    {
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        await using var take = connection.Command($"""
            UPDATE secpal.identity_recovery r SET options = NULL, options_expires_at = NULL
            FROM secpal.installation_identity_authority a WHERE r.installation_id = a.installation_id
                AND {ActiveBrowser} AND r.options_expires_at > clock_timestamp()
                AND $4 = (r.purpose = 'quorum' AND r.proof_at IS NULL)
            RETURNING old.id, old.options, 1 + (SELECT count(*)::int
                FROM secpal.identity_recovery_credential c WHERE c.recovery_id = old.id)
            """, browser, settings.Origin, process.Id, proof);
        Registration? ceremony = null;
        await using (var row = await take.ExecuteReaderAsync(cancellationToken))
        {
            if (await row.ReadAsync(cancellationToken))
            {
                ceremony = new Registration(row.GetGuid(0), row.GetInt32(2), row.GetString(1));
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return ceremony;
    }

    private async Task<RecoveryRequest?> ReadBrowserAsync(NpgsqlConnection connection, byte[] browser, CancellationToken cancellationToken)
    {
        await using var read = connection.Command($"""
            SELECT r.id, r.installation_id, r.account_id, r.generation, r.purpose, r.issued_at, r.expires_at,
                r.survivor, r.proof_at IS NOT NULL
            FROM secpal.identity_recovery r JOIN secpal.installation_identity_authority a ON a.installation_id = r.installation_id
            WHERE {ActiveBrowser}
            """, browser, settings.Origin, process.Id);
        await using var row = await read.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? RecoveryRequest.Read(row) : null;
    }

    private static bool AcceptsCeremony(RecoveryRequest request, bool proof) =>
        proof == (request.Purpose == "quorum" && !request.Proved);

    private static async Task<byte[][]> ExcludedCredentialsAsync(NpgsqlConnection connection, RecoveryRequest request,
        List<PendingCredential> pending, CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT ARRAY(SELECT id FROM secpal.identity_credential
                WHERE account_id = $1 AND revoked_at IS NULL)
            """, request.AccountId);
        var existing = (byte[][])(await read.ExecuteScalarAsync(cancellationToken))!;
        return [.. existing, .. pending.Select(credential => credential.Id)];
    }
}
