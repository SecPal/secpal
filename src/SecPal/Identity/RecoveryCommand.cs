// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed record RecoveryTarget(Guid InstallationId, Guid AccountId, Guid Generation, bool Live,
    byte[][] Eligible, DateTime? PolicyCheckedAt);

internal static class RecoveryCommand
{
    internal static async Task<int> RunAsync(string[] args, NpgsqlDataSource database, IdentitySettings settings,
        IdentityKeyBinding binding)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var cancellationToken = deadline.Token;
        return args switch
        {
            ["target"] => await TargetAsync(database, settings.Origin, binding, cancellationToken),
            ["begin", ("quorum" or "full" or "restore") and var purpose, var installation, var account, "--confirm-identity"]
                when Guid.TryParseExact(installation, "D", out var installationId)
                    && Guid.TryParseExact(account, "D", out var accountId) =>
                await BeginAsync(database, settings.Origin, binding, purpose, installationId, accountId, cancellationToken),
            ["inspect", var id] when Guid.TryParseExact(id, "D", out var requestId) =>
                await InspectAsync(database, settings.Origin, binding, requestId, cancellationToken),
            ["discard", var id] when Guid.TryParseExact(id, "D", out var requestId) =>
                await DiscardAsync(database, settings.Origin, binding, requestId, cancellationToken),
            ["activate", var id, var approval, "--confirm-independent-authenticators"]
                when Guid.TryParseExact(id, "D", out var requestId) && approval.Length == 64 =>
                await ActivateAsync(database, settings, binding, requestId, approval, FidoMetadataStore.ReadForActivationAsync, cancellationToken),
            _ => Fail("""
                Use --recovery target, --recovery begin <quorum|full|restore> <installation-id> <account-id> --confirm-identity,
                --recovery inspect <transaction-id>, --recovery discard <transaction-id>,
                or --recovery activate <transaction-id> <approval> --confirm-independent-authenticators.
                """)
        };
    }

    private static async Task<int> TargetAsync(NpgsqlDataSource database, string origin, IdentityKeyBinding binding,
        CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        var target = await ReadTargetAsync(connection, origin, cancellationToken);
        if (target is null || !await binding.MatchesAsync(connection, target.InstallationId, cancellationToken))
        {
            return Fail("An established administrator and matching protected installation key ring are required.");
        }

        Console.WriteLine($"Installation {target.InstallationId:D}, administrator {target.AccountId:D}, origin {origin}.");
        Console.WriteLine($"Continuity: {(target.Live ? "live" : "locked")}. Eligible credentials: {target.Eligible.Length}.");
        await using var open = connection.Command("""
            SELECT id FROM secpal.identity_recovery WHERE installation_id = $1 AND generation = $2
                AND origin = $3 AND expires_at > clock_timestamp()
            """, target.InstallationId, target.Generation, origin);
        if (await open.ExecuteScalarAsync(cancellationToken) is Guid request)
        {
            Console.WriteLine($"Open recovery transaction {request:D}.");
        }

        return 0;
    }

    private static async Task<int> BeginAsync(NpgsqlDataSource database, string origin, IdentityKeyBinding binding,
        string purpose, Guid installation, Guid account, CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var target = await ReadTargetAsync(connection, origin, cancellationToken);
        if (target is null || installation != target.InstallationId || account != target.AccountId
            || !await binding.MatchesAsync(connection, installation, cancellationToken)
            || (purpose == "restore") == target.Live
            || (purpose == "quorum" && target.Eligible.Length != 1))
        {
            return Fail("The target, independently authorized recovery purpose, or installation key ring does not match.");
        }

        await using (var prune = connection.Command("SELECT secpal.prune_identity_recovery()"))
        {
            await prune.ExecuteNonQueryAsync(cancellationToken);
        }

        var token = IdentitySecrets.Create();
        var id = Guid.NewGuid();
        await using var issue = connection.Command("""
            WITH issued AS (
                INSERT INTO secpal.identity_recovery (installation_id, account_id, id, origin, generation, purpose,
                    expires_at, code_hash, survivor)
                VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp() + interval '15 minutes', $7, $8::bytea)
                ON CONFLICT DO NOTHING RETURNING *
            )
            INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation)
            SELECT installation_id, account_id, 'issued', purpose, id, generation FROM issued
            """, installation, account, id, origin, target.Generation, purpose, IdentitySecrets.Hash(token)!,
            purpose == "quorum" ? target.Eligible[0] : DBNull.Value);
        if (await issue.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Fail("A recovery operation is already open for this installation.");
        }

        if (purpose == "restore")
        {
            // Preserve the retained signed blob, serial floor, restrictions and retry deadline.
            // A restore must obtain a verification made after this authorization was issued.
            await using var refresh = connection.Command("""
                UPDATE secpal.fido_metadata SET known_models = NULL, attempted_at = NULL, outcome = 'pending'
                WHERE singleton
                """);
            await refresh.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        Console.WriteLine($"Recovery transaction {id:D} expires in 15 minutes. Deliver the code privately to the verified administrator.");
        Console.WriteLine(token);
        return 0;
    }

    private static async Task<int> InspectAsync(NpgsqlDataSource database, string origin, IdentityKeyBinding binding,
        Guid id, CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        var request = await ReadRequestAsync(connection, origin, id, cancellationToken);
        if (request is null || !await binding.MatchesAsync(connection, request.InstallationId, cancellationToken))
        {
            return Fail("This operation is unavailable on the configured installation.");
        }

        var pending = await RecoveryEvidence.ReadAsync(connection, request.Id, cancellationToken);
        Console.WriteLine($"{request.Purpose} transaction {request.Id:D} for administrator {request.AccountId:D}.");
        Console.WriteLine($"{pending.Count} of {request.Required} registrations staged. Expires {request.ExpiresAt:O}.");
        if (pending.Count == request.Required)
        {
            Console.WriteLine($"Approval {RecoveryEvidence.Approval(request, pending)}");
        }

        return 0;
    }

    private static async Task<int> DiscardAsync(NpgsqlDataSource database, string origin, IdentityKeyBinding binding,
        Guid id, CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var request = await ReadRequestAsync(connection, origin, id, cancellationToken);
        if (request is null || !await binding.MatchesAsync(connection, request.InstallationId, cancellationToken))
        {
            return Fail("This operation is unavailable on the configured installation.");
        }

        await using var discard = connection.Command("""
            WITH removed AS (DELETE FROM secpal.identity_recovery WHERE id = $1 AND origin = $2 RETURNING *)
            INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation)
            SELECT installation_id, account_id, 'discarded', purpose, id, generation FROM removed
            """, id, origin);
        await discard.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return 0;
    }

    internal static async Task<int> ActivateAsync(NpgsqlDataSource database, IdentitySettings settings, IdentityKeyBinding binding,
        Guid id, string approval, Func<NpgsqlConnection, CancellationToken, Task<HardwareMetadata>> loadMetadata,
        CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        var request = await ReadRequestAsync(connection, settings.Origin, id, cancellationToken);
        if (request is null || !await binding.MatchesAsync(connection, request.InstallationId, cancellationToken))
        {
            return Fail("This operation is unavailable on the configured installation.");
        }

        var pending = await RecoveryEvidence.ReadAsync(connection, id, cancellationToken);
        if (pending.Count != request.Required || !string.Equals(RecoveryEvidence.Approval(request, pending), approval, StringComparison.Ordinal))
        {
            return Fail("The approval does not match the staged credential set.");
        }

        var metadata = await loadMetadata(connection, cancellationToken);
        var passkeys = new Passkeys(settings.Origin, settings.RpId);
        var verified = new List<VerifiedCredential>(request.Required);
        foreach (var credential in pending)
        {
            var checkedCredential = await VerifiedCredential.CheckAsync(passkeys, settings.RpId, request.AccountId,
                credential, metadata, cancellationToken);
            if (checkedCredential is null)
            {
                return Fail("The staged hardware attestation did not meet policy. No credentials were activated.");
            }

            verified.Add(checkedCredential);
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        var current = await ReadRequestAsync(connection, settings.Origin, id, cancellationToken);
        var target = await ReadTargetAsync(connection, settings.Origin, cancellationToken);
        var currentPending = await RecoveryEvidence.ReadAsync(connection, id, cancellationToken);
        if (current is null || target is null || !CanActivate(current, target)
            || RecoveryEvidence.Approval(current, currentPending) != approval)
        {
            return Fail("The recovery authorization, installation state, or staged set changed.");
        }

        await using (var policy = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.fido_metadata m CROSS JOIN secpal.fido_metadata_status status
                WHERE m.serial = $1 AND status.current)
            """, metadata.Serial))
        {
            if (!metadata.IsCurrent || await policy.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return Fail("Current FIDO metadata is required for activation.");
            }
        }

        if (current.Purpose != "add")
        {
            await using var revoke = connection.Command("""
                UPDATE secpal.identity_credential SET revoked_at = clock_timestamp()
                WHERE account_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2::bytea
                """, current.AccountId, (object?)current.Survivor ?? DBNull.Value);
            await revoke.ExecuteNonQueryAsync(cancellationToken);
        }

        foreach (var credential in verified)
        {
            await credential.SaveAsync(connection, current.AccountId, metadata.Serial, cancellationToken);
        }

        await using var assurance = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.administrator_assurance WHERE account_id = $1)
                AND (SELECT count(*) FROM secpal.eligible_identity_credential WHERE id = ANY($2)) = $3
            """, current.AccountId, verified.Select(credential => credential.Credential.Id).ToArray(), current.Required);
        if (await assurance.ExecuteScalarAsync(cancellationToken) is not true)
        {
            return Fail("The final credential set does not satisfy administrator assurance.");
        }

        if (current.Purpose == "restore")
        {
            await using var continuity = connection.Command("""
                INSERT INTO secpal.installation_identity_continuity (installation_id, origin, database_oid)
                SELECT $1, $2, oid FROM pg_catalog.pg_database WHERE datname = current_database()
                ON CONFLICT (installation_id) DO UPDATE SET origin = EXCLUDED.origin, database_oid = EXCLUDED.database_oid
                """, current.InstallationId, settings.Origin);
            await continuity.ExecuteNonQueryAsync(cancellationToken);

            // Historical ordinary credentials cannot restore live authority. Each owner
            // must recover their account before an administrator explicitly reactivates it.
            await using var historicalUsers = connection.Command("""
                WITH suspended AS (
                    UPDATE secpal.user_identity SET state = 'suspended', generation = gen_random_uuid(),
                        sign_in_since = clock_timestamp()
                    WHERE installation_id = $1 AND state <> 'pending'
                    RETURNING account_id, installation_id, generation
                ), revoked AS (
                    UPDATE secpal.identity_credential c SET revoked_at = clock_timestamp()
                    FROM suspended u WHERE c.account_id = u.account_id AND c.revoked_at IS NULL
                ), sessions AS (
                    DELETE FROM secpal.identity_session WHERE account_id IN (SELECT account_id FROM suspended)
                )
                INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, generation)
                SELECT installation_id, account_id, 'suspended', 'restore', generation FROM suspended
                """, current.InstallationId);
            await historicalUsers.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var finish = connection.Command("""
            WITH claimed AS (
                DELETE FROM secpal.identity_recovery
                WHERE id = $1 AND expires_at > clock_timestamp() RETURNING *
            ), receipt AS (
                INSERT INTO secpal.identity_recovery_completion (browser_hash, process_id, origin, id, purpose, expires_at)
                SELECT browser_hash, process_id, origin, id, purpose, clock_timestamp() + interval '15 minutes'
                FROM claimed WHERE browser_hash IS NOT NULL
            ), updated AS (
                UPDATE secpal.installation_identity_authority a
                SET generation = gen_random_uuid(), independent_authenticators_confirmed_at = clock_timestamp()
                FROM claimed r WHERE a.installation_id = r.installation_id AND a.account_id = r.account_id
                RETURNING a.installation_id, a.account_id, a.generation
            ), sessions AS (
                DELETE FROM secpal.identity_session WHERE account_id = (SELECT account_id FROM updated)
            )
            INSERT INTO secpal.identity_security_event
                (installation_id, account_id, event, purpose, transaction_id, credential_set, generation)
            SELECT a.installation_id, a.account_id, 'activated', r.purpose, r.id, $2, a.generation
            FROM updated a JOIN claimed r USING (installation_id)
            """, id, approval);
        if (await finish.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return Fail("The operation expired before activation. No credentials were activated.");
        }

        await transaction.CommitAsync(cancellationToken);
        Console.WriteLine("Administrator credentials activated. Previous sessions are closed.");
        return 0;
    }

    private static bool CanActivate(RecoveryRequest request, RecoveryTarget target) =>
        request.InstallationId == target.InstallationId && request.AccountId == target.AccountId
        && request.Generation == target.Generation && (request.Purpose == "restore") != target.Live
        && request.Purpose switch
        {
            "add" => request.Proved && target.Eligible.Length >= 2 && HasSurvivor(request, target),
            "quorum" => request.Proved && target.Eligible.Length == 1 && HasSurvivor(request, target),
            "restore" => target.PolicyCheckedAt >= request.IssuedAt,
            "full" => true,
            _ => false
        };

    private static bool HasSurvivor(RecoveryRequest request, RecoveryTarget target) =>
        target.Eligible.Any(credential => credential.AsSpan().SequenceEqual(request.Survivor));

    private static async Task<RecoveryRequest?> ReadRequestAsync(NpgsqlConnection connection, string origin, Guid id,
        CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT r.id, r.installation_id, r.account_id, r.generation, r.purpose, r.issued_at, r.expires_at,
                r.survivor, r.proof_at IS NOT NULL
            FROM secpal.identity_recovery r JOIN secpal.installation_identity_authority a ON a.installation_id = r.installation_id
            WHERE r.id = $1 AND r.origin = $2 AND r.generation = a.generation AND r.expires_at > clock_timestamp()
            """, id, origin);
        await using var row = await read.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? RecoveryRequest.Read(row) : null;
    }

    private static async Task<RecoveryTarget?> ReadTargetAsync(NpgsqlConnection connection, string origin, CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT a.installation_id, a.account_id, a.generation,
                EXISTS (SELECT 1 FROM secpal.live_installation_identity live WHERE live.id = i.id AND live.origin = $1),
                ARRAY(SELECT e.id FROM secpal.eligible_identity_credential e WHERE e.account_id = a.account_id),
                (SELECT checked_at FROM secpal.fido_metadata_status WHERE current)
            FROM secpal.installation i JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
            JOIN secpal.identity_key_binding b ON b.installation_id = i.id
            WHERE NOT i.identity_setup_required AND b.origin = $1
            """, origin);
        await using var row = await read.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
            row.GetBoolean(3), row.GetFieldValue<byte[][]>(4), row.IsDBNull(5) ? null : row.GetDateTime(5)) : null;
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
