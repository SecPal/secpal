// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using static SecPal.Identity.IdentitySql;

namespace SecPal.Identity;

internal sealed class IdentityKeyBinding(NpgsqlDataSource dataSource, IdentitySettings settings, IDataProtectionProvider protection)
{
    internal static void AddKeyRing(IServiceCollection services, IdentitySettings settings) =>
        Configure(services.AddDataProtection(), settings);

    internal static IDataProtectionProvider OpenKeyRing(IdentitySettings settings) =>
        DataProtectionProvider.Create(new DirectoryInfo(settings.KeyDirectory), builder =>
        {
            Configure(builder, settings);
            builder.DisableAutomaticKeyGeneration();
        });

    private static void Configure(IDataProtectionBuilder builder, IdentitySettings settings)
    {
        if (!Directory.Exists(settings.KeyDirectory))
        {
            throw new InvalidOperationException("The persistent identity key directory is unavailable.");
        }

        var certificate = X509CertificateLoader.LoadPkcs12FromFile(settings.KeyCertificate,
            settings.KeyPasswordFile is { } path ? File.ReadAllText(path).TrimEnd('\r', '\n') : null,
            X509KeyStorageFlags.EphemeralKeySet);
        using var privateKey = certificate.GetRSAPrivateKey();
        if (privateKey is not { KeySize: >= 2048 })
        {
            certificate.Dispose();
            throw new InvalidOperationException("Identity needs an RSA key encryption certificate with a private key.");
        }

        builder.SetApplicationName($"SecPal.Identity:{settings.Origin}")
            .PersistKeysToFileSystem(new DirectoryInfo(settings.KeyDirectory))
            .ProtectKeysWithCertificate(certificate);
    }

    private IDataProtector Protector => protection.CreateProtector("SecPal.Identity.InstallationBinding.v1");

    internal async Task<bool> IsLiveAsync(CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        Guid installation;
        string? existing;
        await using (var read = connection.Command("""
            SELECT i.id, b.protected_binding FROM secpal.live_installation_identity i
            LEFT JOIN secpal.identity_key_binding b ON b.installation_id = i.id AND b.origin = i.origin
            WHERE i.origin = $1
            """, settings.Origin))
        await using (var row = await read.ExecuteReaderAsync(cancellationToken))
        {
            if (!await row.ReadAsync(cancellationToken))
            {
                return false;
            }

            installation = row.GetGuid(0);
            existing = row.IsDBNull(1) ? null : row.GetString(1);
        }

        if (existing is not null)
        {
            return Matches(installation, existing);
        }

        await using (var save = connection.Command("SELECT secpal.bind_identity_key_ring($1, $2, $3)",
            installation, settings.Origin, Protector.Protect(Payload(installation))))
        {
            if (await save.ExecuteScalarAsync(cancellationToken) is true)
            {
                return true;
            }
        }

        return await MatchesAsync(connection, installation, cancellationToken);
    }

    internal async Task<bool> MatchesAsync(NpgsqlConnection connection, Guid installation, CancellationToken cancellationToken)
    {
        await using var read = connection.Command("""
            SELECT protected_binding FROM secpal.identity_key_binding WHERE installation_id = $1 AND origin = $2
            """, installation, settings.Origin);
        return await read.ExecuteScalarAsync(cancellationToken) is string binding && Matches(installation, binding);
    }

    private bool Matches(Guid installation, string binding)
    {
        try
        {
            return Protector.Unprotect(binding) == Payload(installation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private string Payload(Guid installation) => $"{installation:D}\n{settings.Origin}\n{settings.RpId}";
}
