// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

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
        var process = new IdentityProcess();
        const string signer = "1111111111111111111111111111111111111111111111111111111111111111";
        const string boot = "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233";
        var now = DateTimeOffset.UtcNow;
        var policy = new AndroidWorkPolicy(Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN")!, "", signer,
            100, 170000, 202612, 20261205, 20261205);
        var evidence = new AndroidAttestationEvidence(signer, signer, signer, 101, boot, 170000, 202612,
            20261205, 20261205, ["1", "2", "3"], now.AddDays(1));
        Check(policy.Accepts(evidence, now), "Expected qualification policy rejected matching evidence");
        foreach (var invalid in new[]
        {
            evidence with { BootKey = signer }, evidence with { ApplicationSigner = boot }, evidence with { ApplicationVersion = 99 },
            evidence with { OsVersion = 160000 }, evidence with { OsPatch = 202611 }, evidence with { BootPatch = 20261201 },
            evidence with { VendorPatch = 20261105 }, evidence with { ExpiresAt = now.AddTicks(-1) },
        })
        {
            Check(!policy.Accepts(invalid, now), "Invalid Android qualification evidence was accepted");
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
        Check(await store.ConsumeChallengeAsync(RandomNumberGenerator.GetBytes(32), CancellationToken.None) is null,
            "Incorrect enrollment challenge was accepted");
        var otherInstallation = new WorkEndpointStore(database, process, policy with { Origin = "https://other.invalid" }, status);
        Check(await otherInstallation.ConsumeChallengeAsync(challenge, CancellationToken.None) is null,
            "Challenge was valid at another installation");
        var otherProcess = new WorkEndpointStore(database, new IdentityProcess(), policy, status);
        Check(await otherProcess.ConsumeChallengeAsync(challenge, CancellationToken.None) is null,
            "Challenge was valid after switching server processes");
        var used = await Task.WhenAll(store.ConsumeChallengeAsync(challenge, CancellationToken.None),
            store.ConsumeChallengeAsync(challenge, CancellationToken.None));
        Check(used.Count(result => result is not null) == 1, "Concurrent enrollment challenge replay was accepted");
        var expired = await store.StartEnrollmentAsync(CancellationToken.None) ?? throw new InvalidOperationException("No second test challenge issued");
        await using var connection = await database.OpenConnectionAsync();
        await using (var age = connection.Command("""
            UPDATE secpal.work_endpoint_challenge SET expires_at = statement_timestamp() - interval '1 second' WHERE hash = $1
            """, SHA256.HashData(expired)))
        {
            await age.ExecuteNonQueryAsync();
        }
        Check(await store.ConsumeChallengeAsync(expired, CancellationToken.None) is null, "Expired enrollment challenge was accepted");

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
