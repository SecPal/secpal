// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

using Fido2NetLib;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal static class EligibleAssertion
{
    internal static async Task<Guid?> VerifyAsync(NpgsqlConnection connection, Passkeys passkeys,
        AuthenticatorAssertionRawResponse response, string options, CancellationToken cancellationToken,
        Guid? expectedAccount = null, byte[]? expectedCredential = null)
    {
        if (response.Response is null || response.RawId is not { Length: > 0 and <= 1023 } credential
            || (expectedCredential is not null && !credential.AsSpan().SequenceEqual(expectedCredential)))
        {
            return null;
        }

        Guid accountId;
        byte[] publicKey;
        uint counter;
        await using (var read = connection.Command("""
            SELECT c.account_id, c.public_key, c.signature_counter FROM secpal.identity_credential c
            JOIN secpal.eligible_identity_credential e ON e.id = c.id
            WHERE c.id = $1 FOR NO KEY UPDATE OF c
            """, credential))
        await using (var row = await read.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return null;
            }

            accountId = row.GetGuid(0);
            publicKey = row.GetFieldValue<byte[]>(1);
            counter = checked((uint)row.GetInt64(2));
        }

        if (expectedAccount is not null && expectedAccount != accountId)
        {
            return null;
        }

        var assertion = await passkeys.VerifyLoginAsync(response, options, accountId, publicKey, counter, cancellationToken);
        if (assertion is null)
        {
            return null;
        }

        await using var update = connection.Command(
            "UPDATE secpal.identity_credential SET signature_counter = $2 WHERE id = $1",
            credential, (long)assertion.SignCount);
        await update.ExecuteNonQueryAsync(cancellationToken);
        return accountId;
    }
}
