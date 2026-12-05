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
}
