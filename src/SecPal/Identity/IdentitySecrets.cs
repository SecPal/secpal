// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Text;
using System.Security.Cryptography;

namespace SecPal.Identity;

internal static class IdentitySecrets
{
    internal static string Create() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    internal static byte[]? Hash(string? secret)
    {
        if (secret is not { Length: 43 })
        {
            return null;
        }

        try
        {
            Span<byte> bytes = stackalloc byte[32];
            return Base64Url.TryDecodeFromChars(secret, bytes, out var written) && written == bytes.Length
                ? SHA256.HashData(bytes)
                : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
