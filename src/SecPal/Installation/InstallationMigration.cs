// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;

namespace SecPal.Installation;

internal static class InstallationMigration
{
    private const string ResourcePrefix = "SecPal.Installation.Migrations.";

    public static async Task ApplyAsync(NpgsqlDataSource database)
    {
        await using var connection = await database.OpenConnectionAsync();
        await using var transaction = await connection.BeginTransactionAsync();

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT pg_advisory_xact_lock(50500847410);
            CREATE SCHEMA IF NOT EXISTS secpal;
            GRANT USAGE ON SCHEMA secpal TO secpal_runtime, secpal_backup;
            CREATE TABLE IF NOT EXISTS secpal.schema_migrations (version text PRIMARY KEY);
            GRANT SELECT ON secpal.schema_migrations TO secpal_backup;
            """;
        await command.ExecuteNonQueryAsync();

        var assembly = typeof(InstallationMigration).Assembly;
        foreach (var resource in assembly.GetManifestResourceNames().Where(name =>
                     name.StartsWith(ResourcePrefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            var version = resource[ResourcePrefix.Length..];
            command.CommandText = "INSERT INTO secpal.schema_migrations VALUES ($1) ON CONFLICT DO NOTHING";
            command.Parameters.Clear();
            command.Parameters.Add(new NpgsqlParameter<string> { TypedValue = version });

            if (await command.ExecuteNonQueryAsync() == 0)
            {
                continue;
            }

            using var reader = new StreamReader(assembly.GetManifestResourceStream(resource)!);
            command.CommandText = await reader.ReadToEndAsync();
            command.Parameters.Clear();
            await command.ExecuteNonQueryAsync();
        }

        await transaction.CommitAsync();
    }
}
