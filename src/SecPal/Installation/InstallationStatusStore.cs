// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Npgsql;

namespace SecPal.Installation;

internal sealed record InstallationStatus(bool IdentitySetupRequired);

internal sealed class InstallationStatusStore(NpgsqlDataSource database)
{
    public async Task<InstallationStatus?> ReadAsync(CancellationToken cancellationToken)
    {
        await using var command = database.CreateCommand(
            "SELECT identity_setup_required FROM secpal.installation WHERE singleton");
        var value = await command.ExecuteScalarAsync(cancellationToken);
        return value is bool required ? new InstallationStatus(required) : null;
    }
}
