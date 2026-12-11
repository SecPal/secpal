// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;

namespace SecPal.Identity;

internal static class IdentitySql
{
    internal static NpgsqlCommand Command(this NpgsqlConnection connection, string sql, params object[] values)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var value in values)
        {
            command.Parameters.Add(new NpgsqlParameter { Value = value });
        }

        return command;
    }

    internal static async Task LockBootstrapAsync(this NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("SELECT pg_advisory_xact_lock(50500847411)");
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task LockLifecycleAsync(this NpgsqlConnection connection, CancellationToken cancellationToken,
        bool shared = false)
    {
        await using (var lifecycle = connection.Command(shared
            ? "SELECT pg_advisory_xact_lock_shared(50500847413)"
            : "SELECT pg_advisory_xact_lock(50500847413)"))
        {
            await lifecycle.ExecuteNonQueryAsync(cancellationToken);
        }

        // The metadata publisher takes the matching exclusive transaction lock.
        await using var policy = connection.Command("SELECT pg_advisory_xact_lock_shared(50500847412)");
        await policy.ExecuteNonQueryAsync(cancellationToken);
    }
}
