// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Cbor;
using Fido2NetLib.Objects;

namespace SecPal.Identity;

internal sealed class Passkeys
{
    private readonly Fido2Configuration configuration;
    private readonly Fido2 fido;

    private readonly Fido2Configuration userConfiguration;
    private readonly Fido2 userFido;

    internal Passkeys(string origin, string rpId)
    {
        configuration = CreateConfiguration(origin, rpId, Fido2Configuration.CredentialBackupPolicy.Disallowed);
        userConfiguration = CreateConfiguration(origin, rpId, Fido2Configuration.CredentialBackupPolicy.Allowed);
        fido = new Fido2(configuration);
        userFido = new Fido2(userConfiguration);
    }

    private static Fido2Configuration CreateConfiguration(string origin, string rpId,
        Fido2Configuration.CredentialBackupPolicy backup) => new()
        {
            RPName = "SecPal",
            RPID = rpId,
            Origins = new HashSet<string>(StringComparer.Ordinal) { origin },
            ChallengeSize = 32,
            Timeout = 90_000,
            BackupEligibleCredentialPolicy = backup,
            BackedUpCredentialPolicy = backup
        };

    internal string CreateRegistration(Guid accountId, byte[][] excluded) =>
        fido.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User
            {
                Id = accountId.ToByteArray(),
                Name = "installation-administrator",
                DisplayName = "SecPal installation administrator"
            },
            AuthenticatorSelection = new AuthenticatorSelection
            {
                AuthenticatorAttachment = AuthenticatorAttachment.CrossPlatform,
                ResidentKey = ResidentKeyRequirement.Required,
                UserVerification = UserVerificationRequirement.Required
            },
            AttestationPreference = AttestationConveyancePreference.Direct,
            ExcludeCredentials = excluded.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray()
        }).ToJson();

    internal static byte[] TenantHardwareHandle(Guid accountId) =>
        SHA256.HashData([.. "SecPal tenant hardware"u8, .. accountId.ToByteArray()]);

    internal string CreateTenantHardwareRegistration(Guid accountId, string name, byte[][] excluded) =>
        fido.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User
            {
                Id = TenantHardwareHandle(accountId),
                Name = $"{name} ({accountId:D})",
                DisplayName = name
            },
            AuthenticatorSelection = new AuthenticatorSelection
            {
                AuthenticatorAttachment = AuthenticatorAttachment.CrossPlatform,
                ResidentKey = ResidentKeyRequirement.Discouraged,
                UserVerification = UserVerificationRequirement.Required
            },
            AttestationPreference = AttestationConveyancePreference.Direct,
            ExcludeCredentials = excluded.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray()
        }).ToJson();

    internal string CreateUserRegistration(Guid accountId, string name, byte[][] excluded) =>
        userFido.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User
            {
                Id = accountId.ToByteArray(),
                Name = $"{name} ({accountId:D})",
                DisplayName = name
            },
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Required,
                UserVerification = UserVerificationRequirement.Required
            },
            AttestationPreference = AttestationConveyancePreference.None,
            ExcludeCredentials = excluded.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray()
        }).ToJson();

    internal async Task<RegisteredPublicKeyCredential?> RegisterUserAsync(
        AuthenticatorAttestationRawResponse response, string options, CancellationToken cancellationToken)
    {
        if (response.Response is null || response.RawId is not { Length: > 0 and <= 1023 })
        {
            return null;
        }

        try
        {
            var parsed = AuthenticatorAttestationResponse.Parse(response);
            if (!IsExpectedOrigin(parsed) || parsed.AttestationObject.Fmt != "none")
            {
                return null;
            }

            return await parsed.VerifyAsync(CredentialCreateOptions.FromJson(options), userConfiguration,
                (_, _) => Task.FromResult(true), null, null, cancellationToken);
        }
        catch (Exception exception) when (IsRejected(exception))
        {
            return null;
        }
    }

    internal string CreateLogin() => fido.GetAssertionOptions([], UserVerificationRequirement.Required).ToJson();

    internal string CreateTenantHardwareAssertion(byte[][] credentials) => fido.GetAssertionOptions(
        credentials.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray(), UserVerificationRequirement.Required).ToJson();

    internal async Task<RegisteredPublicKeyCredential?> RegisterAsync(
        AuthenticatorAttestationRawResponse response, string options, IMetadataService? metadata, CancellationToken cancellationToken)
    {
        if (response.Response is null || response.RawId is not { Length: > 0 and <= 1023 })
        {
            return null;
        }

        try
        {
            var parsed = AuthenticatorAttestationResponse.Parse(response);
            if (!IsExpectedOrigin(parsed) || parsed.AttestationObject.Fmt != "packed")
            {
                return null;
            }

            // Require a model identifier in the certificate. The library then checks that
            // this identifier agrees with the signed authenticator data.
            if (parsed.AttestationObject.AttStmt["x5c"] is not CborArray { Length: > 0 and <= 6 } chain
                || chain[0] is not CborByteString leaf)
            {
                return null;
            }

            using var certificate = X509CertificateLoader.LoadCertificate(leaf.Value);
            var aaguid = parsed.AttestationObject.AuthData.AttestedCredentialData?.AaGuid;
            if (certificate.Extensions["1.3.6.1.4.1.45724.1.1.4"] is null
                || aaguid is not { } model || model == Guid.Empty)
            {
                return null;
            }

            if (metadata is HardwareMetadata hardware
                && (await hardware.GetEntryAsync(model, cancellationToken) is not { } entry
                    || !hardware.PermitsEnrollment(model, AuthenticatorEvidence.Read(chain, entry))))
            {
                return null;
            }

            var verified = await parsed.VerifyAsync(CredentialCreateOptions.FromJson(options), configuration,
                (_, _) => Task.FromResult(true), metadata, null, cancellationToken);
            return verified.AttestationType == "attca" && verified.AaGuid != Guid.Empty ? verified : null;
        }
        catch (Exception exception) when (IsRejected(exception))
        {
            return null;
        }
    }

    internal static async Task<AuthenticatorEvidence> ReadEvidenceAsync(AuthenticatorAttestationRawResponse response,
        Guid model, HardwareMetadata hardware, CancellationToken cancellationToken)
    {
        var entry = await hardware.GetEntryAsync(model, cancellationToken)
            ?? throw new InvalidOperationException("Validated authenticator metadata is unavailable.");
        var chain = (CborArray)AuthenticatorAttestationResponse.Parse(response).AttestationObject.AttStmt["x5c"]!;
        return AuthenticatorEvidence.Read(chain, entry);
    }

    internal async Task<VerifyAssertionResult?> VerifyLoginAsync(AuthenticatorAssertionRawResponse response,
        string options, Guid accountId, byte[] publicKey, uint counter, CancellationToken cancellationToken, bool ordinary = false, bool tenantHardware = false)
    {
        try
        {
            var parsed = AuthenticatorAssertionResponse.Parse(response);
            var expectedHandle = tenantHardware ? TenantHardwareHandle(accountId) : accountId.ToByteArray();
            var handle = response.Response.UserHandle;
            var assertionOptions = AssertionOptions.FromJson(options);
            if (!IsExpectedOrigin(parsed) || (handle is null || handle.Length == 0
                    ? !tenantHardware || !assertionOptions.AllowCredentials.Any(item => item.Id.AsSpan().SequenceEqual(response.RawId))
                    : !handle.AsSpan().SequenceEqual(expectedHandle)))
            {
                return null;
            }

            return await (ordinary ? userFido : fido).MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = response,
                OriginalOptions = assertionOptions,
                StoredPublicKey = publicKey,
                StoredSignatureCounter = counter,
                IsUserHandleOwnerOfCredentialIdCallback = (candidate, _) =>
                    Task.FromResult(candidate.UserHandle.AsSpan().SequenceEqual(expectedHandle)
                                    && candidate.CredentialId.AsSpan().SequenceEqual(response.RawId))
            }, cancellationToken);
        }
        catch (Exception exception) when (IsRejected(exception))
        {
            return null;
        }
    }

    private bool IsExpectedOrigin(AuthenticatorResponse response) =>
        !response.CrossOrigin && response.TopOrigin is null && configuration.Origins.Contains(response.Origin);

    private static bool IsRejected(Exception exception) => exception is Fido2VerificationException or
        JsonException or CryptographicException or FormatException or ArgumentException or InvalidOperationException;
}
