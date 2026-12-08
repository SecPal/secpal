// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fido2NetLib;
using Fido2NetLib.Cbor;

namespace SecPal.Identity;

internal sealed record AuthenticatorRestriction(Guid Model, DateTimeOffset Since, string? Batch, string? Certificate,
    long? Version, bool AttestationOnly);

internal sealed record AuthenticatorEvidence(string BatchKey, string[]? ChainKeys, long? Version)
{
    internal static AuthenticatorEvidence Read(CborArray chain, MetadataBLOBPayloadEntry entry)
    {
        using var leaf = X509CertificateLoader.LoadCertificate(((CborByteString)chain[0]).Value);
        long? version = null;
        if (leaf.Extensions["1.3.6.1.4.1.45724.1.1.5"] is { } extension)
        {
            try
            {
                var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
                if (reader.TryReadInt64(out var number) && number >= 0 && !reader.HasData)
                {
                    version = number;
                }
            }
            catch (AsnContentException)
            {
                // Unknown evidence cannot exclude the authenticator from a firmware restriction.
            }
        }

        // Capture the anchor actually selected using the same trusted roots. Only signed
        // attestation evidence can exclude a credential from a scoped finding.
        using var certificates = new CertificateCollection();
        using var path = new X509Chain();
        path.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        path.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        path.ChainPolicy.DisableCertificateDownloads = true;
        foreach (var root in entry.MetadataStatement.AttestationRootCertificates)
        {
            path.ChainPolicy.CustomTrustStore.Add(certificates.Load(Convert.FromBase64String(root)));
        }

        for (var index = 1; index < chain.Length; index++)
        {
            path.ChainPolicy.ExtraStore.Add(certificates.Load(((CborByteString)chain[index]).Value));
        }

        var pathKeys = path.Build(leaf)
            ? path.ChainElements.Select(element => Key(element.Certificate)).ToArray()
            : null;
        return new AuthenticatorEvidence(Key(leaf), pathKeys, version);
    }

    internal static string Key(X509Certificate2 certificate) =>
        Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    private sealed class CertificateCollection : List<X509Certificate2>, IDisposable
    {
        internal X509Certificate2 Load(byte[] der)
        {
            var certificate = X509CertificateLoader.LoadCertificate(der);
            Add(certificate);
            return certificate;
        }

        public void Dispose()
        {
            foreach (var certificate in this)
            {
                certificate.Dispose();
            }
        }
    }
}

internal static class AuthenticatorRestrictions
{
    internal static IEnumerable<AuthenticatorRestriction> FromEntry(MetadataBLOBPayloadEntry entry)
    {
        if (entry.AaGuid is not { } model)
        {
            yield break;
        }

        // SecPal's certified public-key profile excludes models requiring an ECDAA rogue list.
        if (!string.IsNullOrEmpty(entry.RogueListURL))
        {
            yield return new(model, DateTimeOffset.UnixEpoch, null, null, null, false);
        }

        foreach (var report in entry.StatusReports ?? [])
        {
            if (report.Status is AuthenticatorStatus.REVOKED or AuthenticatorStatus.RETIRED)
            {
                yield return new(model, EffectiveDate(report), null, null, null, false);
                continue;
            }

            if (report.Status is not (AuthenticatorStatus.USER_VERIFICATION_BYPASS or AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE
                or AuthenticatorStatus.USER_KEY_REMOTE_COMPROMISE or AuthenticatorStatus.USER_KEY_PHYSICAL_COMPROMISE))
            {
                continue;
            }

            var batch = CertificateKey(report.BatchCertificate);
            var certificate = CertificateKey(report.Certificate);
            var version = report.AuthenticatorVersion is <= long.MaxValue ? (long?)report.AuthenticatorVersion : null;
            var since = EffectiveDate(report);
            var attestationOnly = report.Status == AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE;
            // Where both certificates are supplied the batch is the narrower scope.
            yield return new(model, since, batch, batch is null ? certificate : null, version, attestationOnly);
        }
    }

    private static DateTimeOffset EffectiveDate(StatusReport report) =>
        DateTimeOffset.TryParseExact(report.EffectiveDate, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var date) ? date : DateTimeOffset.UnixEpoch;

    private static string? CertificateKey(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(value));
        return AuthenticatorEvidence.Key(certificate);
    }
}
