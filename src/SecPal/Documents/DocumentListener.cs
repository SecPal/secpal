// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;
using SecPal.Identity;

namespace SecPal.Documents;

// WORK may run in a different process. Announce only a started, recovered
// USER host, on its own physical DB session (even with a one-connector pool).
// A stopped or disconnected host loses the lock. A stuck sweep cannot renew it.
internal sealed class DocumentListener(NpgsqlDataSource database, string origin) : IAsyncDisposable
{
    private NpgsqlConnection? lease;

    internal async Task AnnounceAsync(CancellationToken token)
    {
        if (lease is not null)
        {
            await using var ping = lease.Command("SELECT id FROM secpal.live_installation_identity WHERE origin = $1", origin);
            if (await ping.ExecuteScalarAsync(token) is not Guid)
                await DisconnectAsync();
            return;
        }

        await using var template = database.CreateConnection();
        var settings = new NpgsqlConnectionStringBuilder(template.ConnectionString) { Pooling = false };
        lease = await template.CloneWithAsync(settings.ConnectionString, token);
        await lease.OpenAsync(token);
        await using var timeout = lease.Command("SET idle_session_timeout = '45s'");
        await timeout.ExecuteNonQueryAsync(token);
        await using var announce = lease.Command("""
            SELECT pg_try_advisory_lock(hashtext('secpal.documents:' || id::text), hashtext(origin))
            FROM secpal.live_installation_identity WHERE origin = $1
            """, origin);
        var acquired = await announce.ExecuteScalarAsync(token);
        if (acquired is false)
            throw new InvalidOperationException("Expected a single USER document listener.");
        // The regular server can start before installation bootstrap.
        if (acquired is not true) await DisconnectAsync();
    }

    internal async ValueTask DisconnectAsync()
    {
        if (lease is not null) await lease.DisposeAsync();
        lease = null;
    }

    public ValueTask DisposeAsync() => DisconnectAsync();
}
