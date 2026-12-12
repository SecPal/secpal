// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace SecPal.Work;

internal sealed record OfflineNfcSelector(byte[] Salt, byte[] Match, string Revision);

internal sealed class WorkNfcIdentifier(IDataProtectionProvider keys)
{
    internal const string Method = "static-nfc";
    internal const int Length = 7;

    internal string ProtectLookupKey(Guid tenant, byte[] key) =>
        Convert.ToBase64String(LookupProtector(tenant).Protect(key));

    internal byte[] Lookup(Guid tenant, string protectedKey, byte[] identifier)
    {
        var key = LookupProtector(tenant).Unprotect(Convert.FromBase64String(protectedKey));
        try
        {
            return HMACSHA256.HashData(key, identifier);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal string Protect(Guid tenant, Guid credential, byte[] identifier) =>
        Convert.ToBase64String(Protector(tenant, credential).Protect(identifier));

    internal OfflineNfcSelector OfflineSelector(Guid tenant, Guid credential, string protectedIdentifier, string revision)
    {
        var identifier = Protector(tenant, credential).Unprotect(Convert.FromBase64String(protectedIdentifier));
        try
        {
            var salt = RandomNumberGenerator.GetBytes(32);
            return new(salt, HMACSHA256.HashData(salt, identifier), revision);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(identifier);
        }
    }

    internal static string Fingerprint(Guid credential) =>
        Convert.ToHexStringLower(SHA256.HashData(credential.ToByteArray(bigEndian: true)));

    private IDataProtector LookupProtector(Guid tenant) =>
        keys.CreateProtector("SecPal.Work.StaticNfc.Lookup.v1", tenant.ToString("D"));

    private IDataProtector Protector(Guid tenant, Guid credential) =>
        keys.CreateProtector("SecPal.Work.StaticNfc.Identifier.v1", tenant.ToString("D"), credential.ToString("D"));
}
#endif
