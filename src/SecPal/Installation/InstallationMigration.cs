// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;

namespace SecPal.Installation;

internal static class InstallationMigration
{
    private const string ResourcePrefix = "SecPal.Installation.Migrations.";

#if SECPAL_NFC64
    internal static async Task RequireNfc64Async(NpgsqlDataSource database)
    {
        await using var command = database.CreateCommand(string.Empty);
        await RequireNfc64Async(command);
    }

    private static async Task RequireNfc64Async(NpgsqlCommand command)
    {
        command.Parameters.Clear();
        command.CommandText = """
            SELECT EXISTS (SELECT FROM secpal.nfc64_installation n JOIN secpal.installation i ON i.id = n.installation_id
                WHERE n.database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()))
            """;
        if (await command.ExecuteScalarAsync() is not true)
        {
            throw new InvalidOperationException("The isolated Android installation does not match.");
        }
    }
#endif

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

        // Under the migration lock, before applying even the first pending
        // migration. The isolated build can start fresh, never upgrade into it.
#if SECPAL_NFC64
        command.CommandText = """
            SELECT to_regclass('secpal.nfc64_installation') IS NOT NULL OR
                (to_regclass('secpal.installation') IS NULL AND NOT EXISTS (SELECT FROM secpal.schema_migrations))
            """;
#else
        command.CommandText = "SELECT to_regclass('secpal.nfc64_installation') IS NULL";
#endif
        if (await command.ExecuteScalarAsync() is not true)
        {
            throw new InvalidOperationException("The database belongs to another installation type.");
        }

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

#if SECPAL_NFC64
        // A copied or incomplete installation cannot commit any migration.
        await RequireNfc64Async(command);
#endif
        await transaction.CommitAsync();
    }
}
