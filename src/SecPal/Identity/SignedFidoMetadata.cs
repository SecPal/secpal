// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Serialization;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace SecPal.Identity;

internal static class SignedFidoMetadata
{
    internal const string IssuerHost = "mds.fidoalliance.org";
    internal const int MaximumBlobSize = 16 * 1024 * 1024;

    internal static Task<VerifiedFidoMetadata> VerifyAsync(string blob, CancellationToken cancellationToken) =>
        VerifyWithPinnedRootAsync(blob, null, cancellationToken);

    // The isolated web process can only consume a current snapshot from the
    // trusted updater. Its published digest binds the payload already checked
    // for signer revocation. Verification here requires no network access.
    internal static Task<VerifiedFidoMetadata> VerifyAcceptedSnapshotAsync(string blob, byte[] acceptedDigest,
        CancellationToken cancellationToken) => VerifyWithPinnedRootAsync(blob, acceptedDigest, cancellationToken);

    private static async Task<VerifiedFidoMetadata> VerifyWithPinnedRootAsync(string blob, byte[]? acceptedDigest,
        CancellationToken cancellationToken)
    {
        // FIDO publishes R46 as its signing trust anchor. The current blob carries an R3
        // cross-certificate, which some platforms prefer and Fido2 4.3.3 cannot validate reliably.
        using var rootResource = typeof(SignedFidoMetadata).Assembly.GetManifestResourceStream("SecPal.Identity.GlobalSignRootR46.pem")!;
        using var reader = new StreamReader(rootResource);
        using var root = X509Certificate2.CreateFromPem(await reader.ReadToEndAsync(cancellationToken));
        return await VerifyAsync(blob, root, acceptedDigest);
    }

    internal static async Task<VerifiedFidoMetadata> VerifyAsync(string blob, X509Certificate2 root, byte[]? acceptedDigest = null)
    {
        var handler = new JsonWebTokenHandler { MaximumTokenSizeInBytes = MaximumBlobSize };
        var jwt = handler.ReadJsonWebToken(blob);
        if (!jwt.TryGetHeaderValue<JsonElement>("x5c", out var x5c) || x5c.ValueKind != JsonValueKind.Array
            || x5c.GetArrayLength() is < 2 or > 5 || jwt.TryGetHeaderValue<JsonElement>("x5u", out _))
        {
            throw new Fido2MetadataException("The FIDO metadata signature has no usable certificate chain.");
        }

        var certificates = new List<X509Certificate2>();
        try
        {
            foreach (var value in x5c.EnumerateArray())
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(value.GetBytesFromBase64()));
            }

            var signer = certificates[0];
            if (!signer.MatchesHostname(IssuerHost, allowWildcards: false, allowCommonName: false))
            {
                throw new Fido2MetadataException("The FIDO metadata signer does not match the official service.");
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.ExtraStore.AddRange(certificates.Skip(1).ToArray());
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // TLS server authentication
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (!chain.Build(signer))
            {
                throw new Fido2MetadataException("The FIDO metadata signer does not chain to the published R46 root.");
            }

            var result = await handler.ValidateTokenAsync(jwt, new TokenValidationParameters
            {
                IssuerSigningKey = new X509SecurityKey(signer),
                ValidateIssuerSigningKey = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false
            });
            if (!result.IsValid)
            {
                throw new Fido2MetadataException("The FIDO metadata signature is invalid.");
            }

            var payload = Base64Url.DecodeFromChars(jwt.EncodedPayload);
            var digest = SHA256.HashData(payload);
            if (acceptedDigest is null)
            {
                // Only the already authenticated chain can cause a network revocation check.
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);
                if (!chain.Build(signer))
                {
                    throw new Fido2MetadataException("The FIDO metadata signing chain has no verified revocation status.");
                }
            }
            else if (!CryptographicOperations.FixedTimeEquals(acceptedDigest, digest))
            {
                throw new Fido2MetadataException("The FIDO metadata does not match the accepted snapshot.");
            }

            var metadata = JsonSerializer.Deserialize(payload, FidoModelSerializerContext.Default.MetadataBLOBPayload)
                ?? throw new Fido2MetadataException("The FIDO metadata payload is invalid.");
            return new VerifiedFidoMetadata(new HardwareMetadata(metadata), digest);
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }
}

internal sealed record VerifiedFidoMetadata(HardwareMetadata Hardware, byte[] PayloadDigest);
