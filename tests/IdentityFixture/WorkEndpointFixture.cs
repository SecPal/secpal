// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.WebUtilities;
using System.Text.Json;
using Npgsql;
using SecPal.Identity;
using SecPal.Work;

internal static class WorkEndpointFixture
{
    internal static async Task ExerciseAsync()
    {
        var connectionFile = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var database = NpgsqlDataSource.Create((await File.ReadAllTextAsync(connectionFile)).Trim());
        await WorkBadgeFixture.ExerciseAsync(database);
        var process = new IdentityProcess();
        const string signer = "1111111111111111111111111111111111111111111111111111111111111111";
        const string samsungBoot = "21f1b58b82167db4494530f9403191e74c6ed214454f44e6a00f7d0405274cff";
        const string grapheneBoot = "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233";
        var now = DateTimeOffset.UtcNow;
        var origin = Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN")!;
        var policy = new AndroidWorkPolicy(origin, "", signer, 2026120702,
            AndroidWorkProfile.Read("samsung-xcover7-tee")!, 170000, 202611, 20261105, 20261105);
        var graphenePolicy = policy with { Profile = AndroidWorkProfile.Read("grapheneos-pixel8-strongbox")! };
        Check(AndroidWorkProfile.Read(null) is null && AndroidWorkProfile.Read("automatic") is null,
            "An absent or unrecognized qualification profile was selected");
        var evidence = new AndroidAttestationEvidence(signer, signer, signer, 2026120702, samsungBoot, 170000, 202611,
            20261105, 20261105, ["1", "2", "3"], now.AddTicks(-(now.Ticks % 10)).AddDays(1), "io.secpal",
            "TRUSTED_ENVIRONMENT", "TRUSTED_ENVIRONMENT", "GENERATED", "VERIFIED", true);
        var graphene = evidence with
        {
            BootKey = grapheneBoot, AttestationSecurityLevel = "STRONG_BOX",
            KeyMintSecurityLevel = "STRONG_BOX", VerifiedBootState = "SELF_SIGNED",
        };
        Check(policy.Accepts(evidence, now) && graphenePolicy.Accepts(graphene, now),
            "An explicitly qualified profile rejected matching evidence");
        Check(!policy.Accepts(graphene, now) && !graphenePolicy.Accepts(evidence, now)
            && !graphenePolicy.Accepts(graphene with { BootKey = samsungBoot }, now)
            && !graphenePolicy.Accepts(graphene with { VerifiedBootState = "VERIFIED" }, now),
            "Evidence crossed a qualification profile boundary");
        foreach (var invalid in new[]
        {
            evidence with { BootKey = signer }, evidence with { BootKey = grapheneBoot },
            evidence with { ApplicationId = "io.secpal.nfc64" },
            evidence with { ApplicationSigner = samsungBoot }, evidence with { ApplicationId = "io.secpal.diagnostic" },
            evidence with { ApplicationVersion = 2026120701 }, evidence with { ApplicationVersion = 2026120703 },
            evidence with { OsVersion = 160000 }, evidence with { OsPatch = 202610 }, evidence with { BootPatch = 20261104 },
            evidence with { VendorPatch = 20261104 }, evidence with { ExpiresAt = now.AddTicks(-1) },
            evidence with { AttestationSecurityLevel = "SOFTWARE", KeyMintSecurityLevel = "SOFTWARE" },
            evidence with { AttestationSecurityLevel = "STRONG_BOX" }, evidence with { KeyMintSecurityLevel = "STRONG_BOX" },
            evidence with { KeyOrigin = null }, evidence with { KeyOrigin = "IMPORTED" },
            evidence with { KeyOrigin = "SECURELY_IMPORTED" }, evidence with { KeyOrigin = "DERIVED" },
            evidence with { KeyOrigin = "RESERVED" }, evidence with { DeviceLocked = false },
            evidence with { VerifiedBootState = "SELF_SIGNED" }, evidence with { VerifiedBootState = "UNVERIFIED" },
            evidence with { VerifiedBootState = "FAILED" },
        })
        {
            Check(!policy.Accepts(invalid, now), $"Invalid Android qualification evidence was accepted: {invalid}");
        }
        using var restrictions = JsonDocument.Parse("""
            {"entries":{"01":{"status":"REVOKED"},"02":{"status":"SUSPENDED"}}}
            """);
        var restricted = AndroidAttestationStatus.ReadRestrictions(restrictions.RootElement);
        Check(restricted is { Count: 2 } && restricted.Contains("1") && restricted.Contains("2"), "Incomplete Android certificate restrictions");
        using var malformed = JsonDocument.Parse("""{"entries":{"abc":{"status":"unknown"}}}""");
        Check(AndroidAttestationStatus.ReadRestrictions(malformed.RootElement) is null, "Unexpected status document was accepted");

        using var first = Certificate("Approved synthetic TLS key", now);
        using var second = Certificate("Different synthetic TLS key", now);
        var confirmation = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["x5t#S256"] = WebEncoders.Base64UrlEncode(first.GetCertHash(HashAlgorithmName.SHA256)),
        });
        Check(WorkEndpointWeb.MatchesConfirmation(confirmation, first), "Token certificate confirmation rejected the exact key");
        Check(!WorkEndpointWeb.MatchesConfirmation(confirmation, second) && !WorkEndpointWeb.MatchesConfirmation(confirmation, null)
            && !WorkEndpointWeb.MatchesConfirmation(null, first), "Token confirmation accepted a different or absent certificate");

        using var http = new HttpClient();
        var status = new AndroidAttestationStatus(http);
        var store = new WorkEndpointStore(database, process, policy, status);
        var challenge = await store.StartEnrollmentAsync(CancellationToken.None) ?? throw new InvalidOperationException("No test challenge issued");
        var certificateHash = Convert.FromHexString(evidence.CertificateHash);
        Task<EndpointReference?> RejectInvalid(WorkEndpointStore candidate, byte[] input) =>
            candidate.EnrollAsync(input, certificateHash, () => throw new InvalidOperationException("Unexpected verification"), CancellationToken.None);
        Check(await RejectInvalid(store, RandomNumberGenerator.GetBytes(32)) is null, "Incorrect enrollment challenge was accepted");
        var otherInstallation = new WorkEndpointStore(database, process, policy with { Origin = "https://other.invalid" }, status);
        Check(await RejectInvalid(otherInstallation, challenge) is null, "Challenge was valid at another installation");
        var otherProcess = new WorkEndpointStore(database, new IdentityProcess(), policy, status);
        Check(await RejectInvalid(otherProcess, challenge) is null, "Challenge was valid after switching server processes");
        var expired = await store.StartEnrollmentAsync(CancellationToken.None) ?? throw new InvalidOperationException("No second test challenge issued");
        await using var connection = await database.OpenConnectionAsync();
        await using (var age = connection.Command("""
            UPDATE secpal.work_endpoint_challenge SET expires_at = statement_timestamp() - interval '1 second' WHERE hash = $1
            """, SHA256.HashData(expired)))
        {
            await age.ExecuteNonQueryAsync();
        }
        Check(await RejectInvalid(store, expired) is null, "Expired enrollment challenge was accepted");

        using (var attestationHttp = new HttpClient(new RestrictionFixture("""{"entries":{}}""")))
        {
            var verifiedStore = new WorkEndpointStore(database, process, policy, new AndroidAttestationStatus(attestationHttp));
            var calls = 0;
            Task<EndpointReference?> Submit() => verifiedStore.EnrollAsync(challenge, certificateHash, () =>
            {
                Interlocked.Increment(ref calls);
                return Task.FromResult<AndroidAttestationEvidence?>(evidence);
            }, CancellationToken.None);
            var concurrent = await Task.WhenAll(Submit(), Submit());
            var registered = concurrent.Single(result => result is not null)!;
            Check(calls == 1 && await RejectInvalid(verifiedStore, challenge) is null, "Challenge replayed");
            var recovered = await verifiedStore.FindOfflineAsync(certificateHash, CancellationToken.None);
            Check(recovered.Known && recovered.Endpoint?.Id == registered.Id
                && recovered.Endpoint.Evidence.PublicKeyHash == registered.Fingerprint, "Lost enrollment response did not recover exact binding");
            var unrelated = RandomNumberGenerator.GetBytes(32);
            Check((await verifiedStore.FindOfflineAsync(unrelated, CancellationToken.None)).Endpoint is null,
                "Unrelated certificate recovered enrollment");
            var mismatch = (await verifiedStore.StartEnrollmentAsync(CancellationToken.None))!;
            Check(await verifiedStore.EnrollAsync(mismatch, unrelated, () => Task.FromResult<AndroidAttestationEvidence?>(evidence),
                CancellationToken.None) is null && await RejectInvalid(verifiedStore, mismatch) is null, "Wrong mTLS key retained challenge");
            var newer = new WorkEndpointStore(database, process, policy with { AppVersion = policy.AppVersion + 1 },
                new AndroidAttestationStatus(attestationHttp));
            Check((await newer.FindOfflineAsync(certificateHash, CancellationToken.None)).Endpoint is null,
                "Earlier attested version recovered as a current endpoint");
            var retained = await verifiedStore.FindAsync(registered.Id, CancellationToken.None);
            Check(retained is not null && retained.Evidence.AttestationSerials.SequenceEqual(evidence.AttestationSerials)
                && (retained.Evidence with { AttestationSerials = evidence.AttestationSerials }) == evidence,
                "Stored endpoint lost its verified evidence");
            var crossPolicy = new WorkEndpointStore(database, process, graphenePolicy, new AndroidAttestationStatus(attestationHttp));
            Check(await crossPolicy.FindAsync(retained!.Id, CancellationToken.None) is null,
                "Persisted evidence was eligible under a different profile");

            using var suspendedHttp = new HttpClient(new RestrictionFixture("""{"entries":{"2":{"status":"SUSPENDED"}}}"""));
            var restrictedStore = new WorkEndpointStore(database, process, policy, new AndroidAttestationStatus(suspendedHttp));
            Check(await restrictedStore.FindAsync(retained.Id, CancellationToken.None) is null,
                "An endpoint remained eligible after its attestation chain was restricted");
        }

        // The SQL fixture creates historical endpoint records for the backup test.
        await using var endpointCommand = connection.Command("SELECT id FROM secpal.work_endpoint WHERE revoked_at IS NULL ORDER BY id LIMIT 1");
        var endpoint = (Guid)(await endpointCommand.ExecuteScalarAsync())!;
        var sourceHash = RandomNumberGenerator.GetBytes(32);
        await using var sourceCommand = connection.Command("""
            INSERT INTO secpal.identity_session (hash, credential_id, account_id, process_id, expires_at, generation)
            SELECT $1, s.credential_id, s.account_id, $2, statement_timestamp() + interval '10 minutes', s.generation
            FROM secpal.live_user_session s WHERE s.origin = $3 ORDER BY s.expires_at DESC LIMIT 1
            RETURNING account_id
            """, sourceHash, process.Id, policy.Origin);
        var account = (Guid)(await sourceCommand.ExecuteScalarAsync())!;
        var source = new ManagedSession(account, sourceHash);
        var code = Guid.NewGuid();
        var exchanges = await Task.WhenAll(store.RedeemAsync(code, source, endpoint, CancellationToken.None),
            store.RedeemAsync(code, source, endpoint, CancellationToken.None));
        var session = exchanges.Single(result => result is not null)!;
        Check(await store.IsActiveAsync(session, endpoint, CancellationToken.None), "Redeemed native session was unavailable");
        Check(!await store.IsActiveAsync(session, Guid.NewGuid(), CancellationToken.None), "Native session accepted at an incorrect endpoint");
        Check(!await otherProcess.IsActiveAsync(session, endpoint, CancellationToken.None), "Native session survived process rollover");
        await using var remove = connection.Command("DELETE FROM secpal.identity_session WHERE hash = $1", sourceHash);
        await remove.ExecuteNonQueryAsync();
        Check(!await store.IsActiveAsync(session, endpoint, CancellationToken.None), "Native session outlived its originating user session");
        Console.WriteLine("Android policy, certificate restrictions, challenge expiry and replay, and atomic code/session binding passed.");
    }

    private sealed class RestrictionFixture(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(json) });
    }

    private static X509Certificate2 Certificate(string commonName, DateTimeOffset now)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(10));
    }

    private static void Check(bool allowed, string message)
    {
        if (!allowed)
        {
            throw new InvalidOperationException(message);
        }
    }
}
