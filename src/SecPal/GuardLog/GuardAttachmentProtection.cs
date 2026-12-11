// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace SecPal.GuardLog;

internal sealed class GuardAttachmentProtection(IDataProtectionProvider keys)
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    internal const int Overhead = NonceSize + TagSize;

    private IDataProtector Wrapper(Guid tenant, Guid id) =>
        keys.CreateProtector("SecPal.GuardLog.AttachmentKey.v1", tenant.ToString("D"), id.ToString("D"));

    private static byte[] AssociatedData(Guid tenant, Guid site, Guid entry, Guid version, GuardAttachmentOriginal original) =>
        Encoding.UTF8.GetBytes($"SecPal.GuardLog.Attachment.v1\0{tenant:D}/{site:D}/{entry:D}/{version:D}/" +
            $"{original.Id:D}/{original.Type}/{original.Length}/{original.Sha256}/{original.Source}/{original.CapturedAt}");

    internal (byte[] WrappedKey, byte[] Ciphertext) Encrypt(Guid tenant, Guid site, Guid entry, Guid version,
        GuardAttachmentOriginal original, byte[] bytes)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            using var aead = new AesGcm(key, TagSize);
            var ciphertext = new byte[bytes.Length + Overhead];
            RandomNumberGenerator.Fill(ciphertext.AsSpan(0, NonceSize));
            aead.Encrypt(ciphertext.AsSpan(0, NonceSize), bytes, ciphertext.AsSpan(Overhead),
                ciphertext.AsSpan(NonceSize, TagSize), AssociatedData(tenant, site, entry, version, original));
            return (Wrapper(tenant, original.Id).Protect(key), ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal byte[] Decrypt(Guid tenant, Guid site, Guid entry, Guid version, GuardAttachmentOriginal original,
        byte[] wrappedKey, byte[] ciphertext)
    {
        var length = ciphertext.Length - Overhead;
        if (length is <= 0 or > GuardAttachmentLimits.FileBytes || original.Length != length.ToString(System.Globalization.CultureInfo.InvariantCulture))
        {
            throw new CryptographicException("Invalid attachment length");
        }

        var key = Wrapper(tenant, original.Id).Unprotect(wrappedKey);
        var bytes = new byte[length];
        try
        {
            using var aead = new AesGcm(key, TagSize);
            aead.Decrypt(ciphertext.AsSpan(0, NonceSize), ciphertext.AsSpan(Overhead), ciphertext.AsSpan(NonceSize, TagSize),
                bytes, AssociatedData(tenant, site, entry, version, original));
            if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != original.Sha256)
            {
                throw new CryptographicException("Invalid attachment digest");
            }
            return bytes;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
