// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace SecPal.Identity;

internal static class RecoveryEvidence
{
    internal static async Task<List<PendingCredential>> ReadAsync(NpgsqlConnection connection, Guid id, CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT id, public_key, registration_options, registration_response
            FROM secpal.identity_recovery_credential WHERE recovery_id = $1 ORDER BY slot
            """, id);
        await using var rows = await read.ExecuteReaderAsync(cancellationToken);
        var pending = new List<PendingCredential>(2);
        while (await rows.ReadAsync(cancellationToken))
        {
            pending.Add(new(rows.GetFieldValue<byte[]>(0), rows.GetFieldValue<byte[]>(1), rows.GetString(2), rows.GetString(3)));
        }

        return pending;
    }

    internal static string Approval(RecoveryRequest request, List<PendingCredential> credentials)
    {
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true);
        writer.Write("SecPal recovery approval v1");
        writer.Write(request.Id.ToByteArray());
        writer.Write(request.InstallationId.ToByteArray());
        writer.Write(request.AccountId.ToByteArray());
        writer.Write(request.Generation.ToByteArray());
        writer.Write(request.Purpose);
        writer.Write(request.Survivor?.Length ?? 0);
        if (request.Survivor is not null)
        {
            writer.Write(request.Survivor);
        }

        foreach (var credential in credentials)
        {
            writer.Write(credential.Id.Length);
            writer.Write(credential.Id);
            writer.Write(credential.PublicKey.Length);
            writer.Write(credential.PublicKey);
            writer.Write(credential.Options);
            writer.Write(credential.Response);
        }

        writer.Flush();
        return Convert.ToHexStringLower(SHA256.HashData(buffer.GetBuffer().AsSpan(0, checked((int)buffer.Length))));
    }
}
