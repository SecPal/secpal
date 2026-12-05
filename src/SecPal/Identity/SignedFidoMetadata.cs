using System.Buffers.Text;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Serialization;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace SecPal.Identity;

internal static class SignedFidoMetadata
{
    private const string IssuerHost = "mds.fidoalliance.org";
    private const int MaximumBlobSize = 16 * 1024 * 1024;

    internal static async Task<MetadataBLOBPayload> LoadAsync(CancellationToken cancellationToken)
    {
        var path = Environment.GetEnvironmentVariable("SECPAL_FIDO_MDS_BLOB_FILE");
        string blob;
        if (path is not null)
        {
            if (!Path.IsPathFullyQualified(path) || new FileInfo(path).Length is <= 0 or > MaximumBlobSize)
            {
                throw new InvalidOperationException("The signed FIDO metadata file requires an absolute path and a valid size.");
            }

            blob = await File.ReadAllTextAsync(path, cancellationToken);
        }
        else
        {
            using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                Timeout = TimeSpan.FromSeconds(30),
                MaxResponseContentBufferSize = MaximumBlobSize
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("SecPal-Identity");
            blob = await client.GetStringAsync($"https://{IssuerHost}/", cancellationToken);
        }

        // FIDO publishes R46 as its signing trust anchor. The current blob carries an R3
        // cross-certificate, which some platforms prefer and Fido2 4.3.3 cannot validate reliably.
        using var rootResource = typeof(SignedFidoMetadata).Assembly.GetManifestResourceStream("SecPal.Identity.GlobalSignRootR46.pem")!;
        using var reader = new StreamReader(rootResource);
        using var root = X509Certificate2.CreateFromPem(await reader.ReadToEndAsync(cancellationToken));
        return await VerifyAsync(blob, root, IssuerHost);
    }

    private static async Task<MetadataBLOBPayload> VerifyAsync(string blob, X509Certificate2 root, string issuerHost)
    {
        var handler = new JsonWebTokenHandler { MaximumTokenSizeInBytes = MaximumBlobSize };
        var jwt = handler.ReadJsonWebToken(blob);
        if (!jwt.TryGetHeaderValue<JsonElement>("x5c", out var x5c) || x5c.ValueKind != JsonValueKind.Array
            || x5c.GetArrayLength() is < 2 or > 5)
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
            if (!signer.MatchesHostname(issuerHost, allowWildcards: false, allowCommonName: false))
            {
                throw new Fido2MetadataException("The FIDO metadata signer does not match the official service.");
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.ExtraStore.AddRange(certificates.Skip(1).ToArray());
            chain.ChainPolicy.DisableCertificateDownloads = true;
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

            // Only the already authenticated chain can cause a network revocation check.
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);
            if (!chain.Build(signer))
            {
                throw new Fido2MetadataException("The FIDO metadata signing chain has no verified revocation status.");
            }

            return JsonSerializer.Deserialize(Base64Url.DecodeFromChars(jwt.EncodedPayload),
                FidoModelSerializerContext.Default.MetadataBLOBPayload)
                ?? throw new Fido2MetadataException("The FIDO metadata payload is invalid.");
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
