// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantHardware
{
    internal async Task<TenantHardwareSetRequest?> StageSetAsync(ManagedSession session, TenantHardwareSetSelection selection,
        CancellationToken cancellationToken)
    {
        if (!selection.IndependenceConfirmed || selection.First == selection.Second)
        {
            return null;
        }

        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        TenantHardwareSetRequest request;
        await using (var command = connection.Command("SELECT * FROM secpal.stage_tenant_hardware_set($1, $2, $3, $4, $5)",
            session.Hash, process.Id, settings.Origin, selection.First, selection.Second))
        await using (var row = await command.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            request = new(row.GetGuid(0), row.GetString(1), row.GetString(2), row.GetGuid(3), row.GetGuid(4), row.GetGuid(5));
        }

        await transaction.CommitAsync(cancellationToken);
        return request;
    }

    internal async Task<string?> BeginAuthorityAsync<T>(ManagedSession session, string purpose, T request,
        bool installation, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await IsActiveAsync(connection, session, installation, cancellationToken))
        {
            return null;
        }

        var options = passkeys.CreateLogin();
        if (!installation)
        {
            if (request is TenantAuthorityApproval approval && purpose is "approve-replacement" or "verify-replacement-survivor")
            {
                await using var read = connection.Command("SELECT secpal.tenant_hardware_replacement_key($1, $2, $3, $4, $5, $6)",
                    session.Hash, process.Id, settings.Origin, approval.RequestId, approval.Fingerprint,
                    purpose == "verify-replacement-survivor");
                if (await read.ExecuteScalarAsync(cancellationToken) is not byte[] key)
                {
                    return null;
                }

                options = passkeys.CreateTenantHardwareAssertion([key]);
            }
            else
            {
                var keys = await ReadKeysAsync(connection, session.AccountId, approvedOnly: true, cancellationToken);
                if (keys.Length != 2)
                {
                    return null;
                }

                options = passkeys.CreateTenantHardwareAssertion(keys);
            }
        }

        await SaveChallengeAsync(connection, session, purpose, options, cancellationToken, Binding(request));
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<bool> VerifyReplacementSurvivorAsync(ManagedSession session, TenantAuthorityApproval request,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken cancellationToken) =>
        await CompleteAuthorityAsync(session, "verify-replacement-survivor", request, installation: false, assertion, async connection =>
        {
            await using var command = connection.Command("SELECT secpal.verify_tenant_hardware_survivor($1, $2, $3, $4, $5)",
                session.Hash, process.Id, settings.Origin, request.RequestId, request.Fingerprint);
            return await command.ExecuteScalarAsync(cancellationToken) is true ? request : null;
        }, cancellationToken) is not null;

    internal async Task<bool> ApproveSetAsync(ManagedSession session, TenantAuthorityApproval request, bool installation,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken cancellationToken)
    {
        var purpose = installation ? "approve-set" : "approve-replacement";
        return await CompleteAuthorityAsync(session, purpose, request, installation, assertion, async connection =>
        {
            await using var command = connection.Command("SELECT secpal.approve_tenant_hardware_set($1, $2, $3, $4, $5, $6)",
                session.Hash, process.Id, settings.Origin, request.RequestId, request.Fingerprint, !installation);
            return await command.ExecuteScalarAsync(cancellationToken) is true ? request : null;
        }, cancellationToken) is not null;
    }

    internal Task<TenantRecoveryRequest?> RequestRecoveryAsync(ManagedSession session, TenantRecoveryTarget request,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken cancellationToken) =>
        CompleteAuthorityAsync(session, "request-tenant-recovery", request, installation: false, assertion, async connection =>
        {
            await using var command = connection.Command("SELECT * FROM secpal.request_tenant_recovery($1, $2, $3, $4, $5, $6)",
                session.Hash, process.Id, settings.Origin, request.MembershipId, request.EnablePersonnel, request.EnableOperations);
            await using var row = await command.ExecuteReaderAsync(cancellationToken);
            return await row.ReadAsync(cancellationToken)
                ? new TenantRecoveryRequest(row.GetGuid(0), row.GetString(1), row.GetGuid(2), row.GetString(3), row.GetGuid(4), row.GetInt32(5)) : null;
        }, cancellationToken);

    internal async Task<bool> ApproveRecoveryAsync(ManagedSession session, TenantAuthorityApproval request,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken cancellationToken) =>
        await CompleteAuthorityAsync(session, "approve-tenant-recovery", request, installation: true, assertion, async connection =>
        {
            await using var command = connection.Command("SELECT secpal.approve_tenant_recovery($1, $2, $3, $4, $5)",
                session.Hash, process.Id, settings.Origin, request.RequestId, request.Fingerprint);
            return await command.ExecuteScalarAsync(cancellationToken) is true ? request : null;
        }, cancellationToken) is not null;

    private async Task<TResult?> CompleteAuthorityAsync<TRequest, TResult>(ManagedSession session, string purpose,
        TRequest request, bool installation, AuthenticatorAssertionRawResponse? assertion,
        Func<NpgsqlConnection, Task<TResult?>> complete, CancellationToken cancellationToken,
        string? mandateFingerprint = null) where TResult : class
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, purpose, cancellationToken, Binding(request));
        if (assertion is null || challenge is null)
        {
            return null;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        if (!await IsActiveAsync(connection, session, installation, cancellationToken))
        {
            return null;
        }

        var verified = installation
            ? await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, challenge, cancellationToken,
                session.AccountId) is not null
            : await VerifyTenantAssertionAsync(connection, session, assertion, challenge, cancellationToken);
        if (!verified)
        {
            return null;
        }

        await StoreProofAsync(connection, session, assertion.RawId, installation, cancellationToken,
            mandateFingerprint is null ? null : purpose + ":" + mandateFingerprint);
        var result = await complete(connection);
        if (result is not null)
        {
            await transaction.CommitAsync(cancellationToken);
        }

        return result;
    }

    private static async Task StoreProofAsync(NpgsqlConnection connection, ManagedSession session, byte[] credential,
        bool installation, CancellationToken cancellationToken, string? mandateAction = null)
    {
        await using var save = connection.Command("""
            INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, set_id, expires_at, mandate_action)
            VALUES ($1, $2, (SELECT set_id FROM secpal.approved_tenant_hardware_key WHERE id = $2),
                statement_timestamp() + CASE WHEN $3 THEN interval '30 seconds' ELSE interval '5 minutes' END, $4)
            ON CONFLICT (session_hash) DO UPDATE SET credential_id = excluded.credential_id,
                set_id = excluded.set_id, expires_at = excluded.expires_at, mandate_action = excluded.mandate_action
            """, session.Hash, credential, installation || mandateAction is not null, PersonnelInput.Db(mandateAction));
        await save.ExecuteNonQueryAsync(cancellationToken);
    }

    private static byte[] Binding<T>(T request) => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(request));
}
