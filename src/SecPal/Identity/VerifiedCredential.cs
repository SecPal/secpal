// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed record VerifiedCredential(RegisteredPublicKeyCredential Credential, AuthenticatorEvidence Evidence)
{
    internal static async Task<VerifiedCredential?> CheckAsync(Passkeys passkeys, string rpId, Guid accountId,
        PendingCredential pending, HardwareMetadata metadata, CancellationToken cancellationToken)
    {
        var response = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(pending.Response);
        var result = response is null ? null : await passkeys.RegisterAsync(response, pending.Options, metadata, cancellationToken);
        if (result is null || !result.Id.AsSpan().SequenceEqual(pending.Id)
            || !result.PublicKey.AsSpan().SequenceEqual(pending.PublicKey)
            || !result.User.Id.AsSpan().SequenceEqual(accountId.ToByteArray())
            || CredentialCreateOptions.FromJson(pending.Options).Rp.Id != rpId)
        {
            return null;
        }

        return new VerifiedCredential(result, await Passkeys.ReadEvidenceAsync(response!, result.AaGuid, metadata, cancellationToken));
    }

    internal async Task SaveAsync(NpgsqlConnection connection, Guid accountId, int serial, CancellationToken cancellationToken)
    {
        await using var save = connection.Command("""
            INSERT INTO secpal.identity_credential
                (id, account_id, public_key, signature_counter, aaguid, metadata_serial,
                 attestation_batch_key, attestation_chain_keys, authenticator_version)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """, Credential.Id, accountId, Credential.PublicKey, (long)Credential.SignCount, Credential.AaGuid,
            serial, Evidence.BatchKey, (object?)Evidence.ChainKeys ?? DBNull.Value,
            (object?)Evidence.Version ?? DBNull.Value);
        await save.ExecuteNonQueryAsync(cancellationToken);
    }
}
