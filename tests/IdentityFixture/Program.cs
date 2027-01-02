// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Text;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Fido2NetLib.Cbor;
using Microsoft.Extensions.Configuration;
using Npgsql;
using SecPal.Identity;

if (args is ["exercise-document-conversion", var samples])
{
    await DocumentConversionFixture.ExerciseAsync(samples);
    return 0;
}

if (args is ["exercise-document-output", .. var options])
{
    await DocumentOutputFixture.ExerciseAsync(options);
    return 0;
}

if (args is ["exercise-image-crypto"])
{
    var algorithm = NSec.Cryptography.SignatureAlgorithm.Ed25519;
    using var signingKey = NSec.Cryptography.Key.Create(algorithm);
    var raw = signingKey.PublicKey.Export(NSec.Cryptography.KeyBlobFormat.RawPublicKey);
    // COSE OKP, EdDSA, Ed25519 and the 32-byte public key.
    byte[] encoded = [0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 0x20, .. raw];
    var credential = new Fido2NetLib.Objects.CredentialPublicKey(encoded);
    var message = "synthetic image check"u8.ToArray();
    var signature = algorithm.Sign(signingKey, message);
    if (!credential.Verify(message, signature))
        throw new InvalidOperationException("Ed25519 verification failed");
    message[0] ^= 1;
    if (credential.Verify(message, signature) ||
        !File.ReadLines("/proc/self/maps").Any(line => line.EndsWith(" /app/libsodium.so", StringComparison.Ordinal)))
        throw new InvalidOperationException("Unexpected Ed25519 result or library");
    return 0;
}

var directory = Environment.GetEnvironmentVariable("SECPAL_TEST_FIXTURE") ?? throw new InvalidOperationException();
var modelFile = Path.Combine(directory, "fixture-model");
var rootFile = Path.Combine(directory, "fixture-root.pfx");
// These commands work only against the integration database passed to the fixture.
if (args is ["seed-document-browser"])
{
    await PersonalDocumentFixture.SeedBrowserAsync();
    return 0;
}

if (args is ["document-recovery", "interrupt" or "restart"])
{
    await PersonalDocumentFixture.ErasureProcessAsync(directory, args[1]);
    return 0;
}

if (args is ["document-recovery", "prepare" or "erase" or "restore" or "current"])
{
    await PersonalDocumentFixture.RecoveryAsync(directory, args[1]);
    return 0;
}

if (args is ["exercise-personal-documents"] or ["exercise-personal-documents", _])
{
    await PersonalDocumentFixture.ExerciseAsync(directory, args.ElementAtOrDefault(1));
    return 0;
}

if (args is ["exercise-keyset-reconciliation"])
{
    await KeySetReconciliationFixture.ExerciseAsync(Path.Combine(directory, "set-reconciliation.json"));
    return 0;
}

if (args is ["exercise-seal-reconciliation"])
{
    await KeySetReconciliationFixture.ExerciseAsync(Path.Combine(directory, "seal-reconciliation.json"));
    return 0;
}

if (args is ["exercise-duty-link" or "exercise-duty-arrival", var declaration])
{
    await DutyRecoveryFixture.ExerciseAsync(Guid.Parse(declaration), movementFile: Path.Combine(directory, "duty-movement.json"),
        deliver: args[0] == "exercise-duty-arrival");
    return 0;
}

if (args is ["exercise-duty-stock"])
{
    await StockFixture.ExerciseAsync(Path.Combine(directory, "duty-stock.json"), dutyOnly: true);
    return 0;
}

if (args is ["exercise-stock"])
{
    await StockFixture.ExerciseAsync(Path.Combine(directory, "stock.json"));
    return 0;
}

if (args is ["exercise-equipment"])
{
    EquipmentFixture.Exercise();
    return 0;
}

if (args is ["exercise-duty-expiry", var order, var role])
{
    await DutyRecoveryFixture.ExerciseExpiryAsync(Guid.Parse(order), Guid.Parse(role));
    return 0;
}

if (args is ["exercise-duty-recovery" or "exercise-duty-pending" or "exercise-duty-held" or "exercise-duty-aged" or "exercise-duty-notice" or "exercise-duty-photo" or "exercise-duty-change", var receipt])
{
    await DutyRecoveryFixture.ExerciseAsync(Guid.Parse(receipt), args[0] == "exercise-duty-pending", args[0] == "exercise-duty-held", args[0] == "exercise-duty-aged", args[0] == "exercise-duty-notice", args[0] == "exercise-duty-photo", amend: args[0] == "exercise-duty-change");
    return 0;
}

if (args is ["exercise-reviewed-duty" or "exercise-reviewed-photo", var original, var reviewer])
{
    await DutyRecoveryFixture.ExerciseAsync(Guid.Parse(original), held: true, aged: args[0] == "exercise-reviewed-duty",
        photo: args[0] == "exercise-reviewed-photo", historicalReviewer: Guid.Parse(reviewer));
    return 0;
}

if (args is ["exercise-guard-pages"])
{
    await GuardPageFixture.ExerciseAsync();
    return 0;
}

#if SECPAL_ANDROID_WORK_QUALIFICATION
if (args is ["exercise-offline-prepare"])
{
    await OfflinePrepareFixture.ExerciseAsync(directory);
    return 0;
}
#endif

if (args is ["exercise-offline-uploads"])
{
    await OfflineUploadFixture.ExerciseAsync();
    return 0;
}

if (args is ["exercise-android-work-authority"])
{
    await WorkEndpointFixture.ExerciseAsync();
    return 0;
}

if (args is ["tenant-key-options", var account, var kind, var displayName])
{
    var passkeys = new Passkeys(Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN")!,
        Environment.GetEnvironmentVariable("SECPAL_IDENTITY_RP_ID")!);
    Console.WriteLine(kind == "hardware"
        ? passkeys.CreateTenantHardwareRegistration(Guid.Parse(account), displayName, [])
        : passkeys.CreateUserRegistration(Guid.Parse(account), displayName, []));
    return 0;
}

if (args is ["tenant-key-material"])
{
    var json = JsonNode.Parse(await Console.In.ReadToEndAsync())!;
    var raw = json.Deserialize<AuthenticatorAttestationRawResponse>()!;
    var data = AuthenticatorAttestationResponse.Parse(raw).AttestationObject.AuthData;
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        id = Convert.ToHexString(raw.RawId),
        key = Convert.ToHexString(data.AttestedCredentialData!.CredentialPublicKey.GetBytes())
    }));
    return 0;
}

if (args is ["attest"])
{
    var json = JsonNode.Parse(await Console.In.ReadToEndAsync())!;
    var raw = json.Deserialize<AuthenticatorAttestationRawResponse>()!;
    var data = AuthenticatorAttestationResponse.Parse(raw).AttestationObject.AuthData;
    var model = data.AttestedCredentialData!.AaGuid;
    await File.WriteAllTextAsync(modelFile, model.ToString("D"));
    if (!File.Exists(rootFile))
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=SecPal Fixture CA", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var generated = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await File.WriteAllBytesAsync(rootFile, generated.Export(X509ContentType.Pkcs12));
    }

    using var root = X509CertificateLoader.LoadPkcs12FromFile(rootFile, null, X509KeyStorageFlags.EphemeralKeySet);
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=Fixture Key, OU=Authenticator Attestation, O=SecPal Fixture, C=DE", key, HashAlgorithmName.SHA256);
    var aaguid = new AsnWriter(AsnEncodingRules.DER);
    aaguid.WriteOctetString(model.ToByteArray(bigEndian: true));
    request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", aaguid.Encode(), false));
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    using var leaf = request.Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));

    await File.WriteAllBytesAsync(Path.Combine(directory, "fixture-last-batch.der"), leaf.RawData);

    var authData = data.ToByteArray();
    var signed = authData.Concat(SHA256.HashData(raw.Response.ClientDataJson)).ToArray();
    var statement = new CborMap
    {
        { "alg", -7 },
        { "sig", key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence) },
        { "x5c", new CborArray { leaf.RawData } }
    };
    var attestation = new CborMap { { "fmt", "packed" }, { "authData", authData }, { "attStmt", statement } };
    json["response"]!["attestationObject"] = Base64Url.EncodeToString(attestation.Encode());
    Console.WriteLine(json.ToJsonString());
    return 0;
}

if (args is ["activate", var id, var protection, var validity])
{
    var model = Guid.Parse(await File.ReadAllTextAsync(modelFile));
    using var root = X509CertificateLoader.LoadPkcs12FromFile(rootFile, null, X509KeyStorageFlags.EphemeralKeySet);
    var metadata = new HardwareMetadata(new MetadataBLOBPayload
    {
        Number = 400,
        NextUpdate = (validity == "expired" ? DateTime.UtcNow.AddDays(-1) : DateTime.UtcNow.AddDays(1)).ToString("yyyy-MM-dd"),
        Entries = [
            new MetadataBLOBPayloadEntry
            {
                AaGuid = model,
                StatusReports = [new StatusReport { Status = AuthenticatorStatus.FIDO_CERTIFIED_L2 }],
                MetadataStatement = new MetadataStatement
                {
                    AaGuid = model,
                    KeyProtection = [protection],
                    AttestationTypes = ["basic_full"],
                    AttestationRootCertificates = [Convert.ToBase64String(root.RawData)]
                }
            }
        ]
    });
    if (protection == "hardware" && validity == "current")
    {
        await MetadataRefreshFixture.PublishAsync(metadata);
    }

    var connectionFile = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
    var origin = Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN")!;
    var rpId = Environment.GetEnvironmentVariable("SECPAL_IDENTITY_RP_ID")!;
    await using var database = NpgsqlDataSource.Create((await File.ReadAllTextAsync(connectionFile)).Trim());
    return await BootstrapCommand.ActivateAsync(database, origin, rpId, Guid.Parse(id), (_, _) => Task.FromResult(metadata), CancellationToken.None);
}

if (args is ["recover-activate", var transaction, var approval, var policy])
{
    var model = Guid.Parse(await File.ReadAllTextAsync(modelFile));
    using var root = X509CertificateLoader.LoadPkcs12FromFile(rootFile, null, X509KeyStorageFlags.EphemeralKeySet);
    var metadata = new HardwareMetadata(new MetadataBLOBPayload
    {
        Number = 403,
        NextUpdate = DateTime.UtcNow.AddDays(1).ToString("yyyy-MM-dd"),
        Entries = [
            new MetadataBLOBPayloadEntry
            {
                AaGuid = model,
                StatusReports = [new StatusReport { Status = AuthenticatorStatus.FIDO_CERTIFIED_L2 }],
                MetadataStatement = new MetadataStatement
                {
                    AaGuid = model,
                    KeyProtection = [policy == "software" ? "software" : "hardware"],
                    AttestationTypes = ["basic_full"],
                    AttestationRootCertificates = [Convert.ToBase64String(root.RawData)]
                }
            }
        ]
    });
    if (policy == "current")
    {
        await MetadataRefreshFixture.PublishAsync(metadata);
    }

    var settings = IdentitySettings.Read(new Microsoft.Extensions.Configuration.ConfigurationBuilder()
        .AddEnvironmentVariables().Build())!;
    var connectionFile = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
    await using var database = NpgsqlDataSource.Create((await File.ReadAllTextAsync(connectionFile)).Trim());
    var binding = new IdentityKeyBinding(database, settings, IdentityKeyBinding.OpenKeyRing(settings));
    try
    {
        return await RecoveryCommand.ActivateAsync(database, settings, binding, Guid.Parse(transaction), approval,
            (_, _) => Task.FromResult(metadata), CancellationToken.None);
    }
    catch (PostgresException)
    {
        return 1;
    }
}

if (args is ["exercise-metadata"])
{
    await MetadataRefreshFixture.RunAsync();
    return 0;
}

if (args is ["verify-test-signer"])
{
    await SignedMetadataFixture.RunAsync();
    return 0;
}

if (args is ["publish-status", var testStatus])
{
    var model = Guid.Parse(await File.ReadAllTextAsync(modelFile));
    using var root = X509CertificateLoader.LoadPkcs12FromFile(rootFile, null, X509KeyStorageFlags.EphemeralKeySet);
    var report = new StatusReport
    {
        Status = testStatus == "batch" ? AuthenticatorStatus.USER_KEY_REMOTE_COMPROMISE : AuthenticatorStatus.UPDATE_AVAILABLE,
        BatchCertificate = testStatus == "batch"
            ? Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(directory, "fixture-last-batch.der")))
            : null!
    };
    var metadata = new HardwareMetadata(new MetadataBLOBPayload
    {
        Number = testStatus == "batch" ? 402 : 401,
        NextUpdate = DateTime.UtcNow.AddDays(1).ToString("yyyy-MM-dd"),
        Entries = [new MetadataBLOBPayloadEntry
        {
            AaGuid = model,
            StatusReports = [new StatusReport { Status = AuthenticatorStatus.FIDO_CERTIFIED_L2 }, report],
            MetadataStatement = new MetadataStatement
            {
                AaGuid = model,
                KeyProtection = ["hardware"],
                AttestationTypes = ["basic_full"],
                AttestationRootCertificates = [Convert.ToBase64String(root.RawData)]
            }
        }]
    });
    await MetadataRefreshFixture.PublishAsync(metadata);
    return 0;
}

if (args is ["verify-mds"])
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
    try
    {
        var path = Environment.GetEnvironmentVariable("SECPAL_FIDO_MDS_BLOB_FILE")!;
        var signedBlob = await File.ReadAllTextAsync(path, deadline.Token);
        var metadata = (await SignedFidoMetadata.VerifyAsync(signedBlob, deadline.Token)).Hardware;
        Console.WriteLine($"FIDO MDS serial: {metadata.Serial}, Current: {metadata.IsCurrent}");
        return metadata.IsCurrent ? 0 : 1;
    }
    catch (Fido2MetadataException exception)
    {
        Console.Error.WriteLine(exception.Message);
        return 1;
    }
}

return 1;
