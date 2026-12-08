// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;

internal static class MetadataRefreshFixture
{
    internal static async Task RunAsync()
    {
        await using var runtime = Open("SECPAL_RUNTIME_CONNECTION_FILE");
        await using var updater = Open("SECPAL_FIDO_UPDATER_CONNECTION_FILE");
        await using var migration = Open("SECPAL_MIGRATION_CONNECTION_FILE");
        var store = new FidoMetadataStore(runtime);
        var upstream = new FixtureSource();
        using var client = new HttpClient(upstream);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = deadline.Token;
        await using var operations = await migration.OpenConnectionAsync(ct);

        Task<int> Refresh(NpgsqlDataSource? database = null) =>
            FidoMetadataRefresh.RunAsync(database ?? updater, client, Verify);

        async Task Due(bool clearDeadline = true)
        {
            await using var command = operations.Command("""
                UPDATE secpal.fido_metadata SET attempted_at = clock_timestamp() - interval '2 hours',
                    checked_at = clock_timestamp() - interval '25 hours', retry_at = CASE WHEN $1 THEN NULL ELSE retry_at END
                """, clearDeadline);
            await command.ExecuteNonQueryAsync(ct);
        }

        async Task<int> Serial()
        {
            await using var connection = await updater.OpenConnectionAsync(ct);
            return (await FidoMetadataStore.ReadLatestAsync(connection, ct))!.Serial;
        }

        async Task AssertOutcome(string outcome, bool current)
        {
            var health = await store.ReadHealthAsync(ct);
            Require(health.Outcome == outcome && health.Current == current);
        }

        await AssertOutcome("pending", false);
        Require(await Refresh() == 0 && await Serial() == 305);
        await AssertOutcome("accepted", true);
        Require(upstream.LastRequest == "https://mds.fidoalliance.org/");
        var verifiedAt = (await store.ReadHealthAsync(ct)).LastVerified;
        Require(await Refresh() == 0 && upstream.Requests == 1);
        Require((await store.ReadHealthAsync(ct)).LastVerified == verifiedAt);

        await Due();
        upstream.Status = HttpStatusCode.NotModified;
        Require(await Refresh() == 0);
        await AssertOutcome("unchanged", true);
        Require(upstream.LastRequest == "https://mds.fidoalliance.org/?localCopySerial=305");

        foreach (var (status, retry) in new (HttpStatusCode, RetryConditionHeaderValue)[]
        {
            (HttpStatusCode.TooManyRequests, new(TimeSpan.FromHours(5))),
            (HttpStatusCode.ServiceUnavailable, new(DateTimeOffset.UtcNow.AddHours(6)))
        })
        {
            await Due();
            upstream.Status = status;
            upstream.Retry = retry;
            Require(await Refresh() == 1 && await Serial() == 305);
            await AssertOutcome("fetch_failed", true);
            await Due(clearDeadline: false);
            var held = await store.ReadHealthAsync(ct);
            Require(held.RetryAt > DateTime.UtcNow.AddHours(4) && held.Schedule == "retry_deferred");
            var before = upstream.Requests;
            await using var restartedUpdater = Open("SECPAL_FIDO_UPDATER_CONNECTION_FILE");
            Require(await Refresh(restartedUpdater) == 0 && upstream.Requests == before);
            Require((await store.ReadHealthAsync(ct)).LastVerified == held.LastVerified);
        }

        await Due();
        upstream.Status = HttpStatusCode.OK;
        foreach (var rejected in new[] { "304", "305 changed", "invalid", "306 expired" })
        {
            upstream.Blob = rejected;
            Require(await Refresh() == 1 && await Serial() == 305);
            await AssertOutcome("validation_failed", true);
            await Due();
        }

        upstream.Blob = "306";
        var requestsBefore = upstream.Requests;
        Require((await Task.WhenAll(Refresh(), Refresh())).All(result => result == 0));
        Require(upstream.Requests == requestsBefore + 1 && await Serial() == 306);
        await AssertOutcome("accepted", true);

        await using (var login = await runtime.OpenConnectionAsync(ct))
        await using (var loginTransaction = await login.BeginTransactionAsync(ct))
        {
            await using var shared = login.Command("SELECT pg_advisory_xact_lock_shared(50500847412)");
            await shared.ExecuteNonQueryAsync(ct);
            await Due();
            upstream.Blob = "307";
            var publishing = Refresh();
            while ((await store.ReadHealthAsync(ct)).Schedule != "schedule_skipped")
            {
                await Task.Delay(20, ct);
            }

            Require(!publishing.IsCompleted && await Serial() == 306);
            await loginTransaction.CommitAsync(ct);
            Require(await publishing == 0 && await Serial() == 307);
        }

        await using var foreign = operations.Command("UPDATE secpal.fido_metadata SET database_oid = 0");
        await foreign.ExecuteNonQueryAsync(ct);
        await AssertOutcome("accepted", false);
        await using var activation = await migration.OpenConnectionAsync(ct);
        await using var transaction = await activation.BeginTransactionAsync(ct);
        try
        {
            await FidoMetadataStore.ReadForActivationAsync(activation, ct);
            throw new InvalidOperationException("Historical metadata unexpectedly authorized activation.");
        }
        catch (Fido2MetadataException)
        {
        }

        Console.WriteLine("FIDO refresh, retry delay and date, overlap, rollback and restore boundary passed.");
    }

    internal static NpgsqlDataSource Open(string variable) =>
        NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable(variable)!).Trim());

    internal static async Task PublishAsync(HardwareMetadata metadata)
    {
        await using var updater = Open("SECPAL_FIDO_UPDATER_CONNECTION_FILE");
        await using var connection = await updater.OpenConnectionAsync();
        var blob = metadata.Serial.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var verified = new VerifiedFidoMetadata(metadata, SHA256.HashData(Encoding.UTF8.GetBytes(blob)));
        Require(await FidoMetadataStore.SaveRefreshAsync(connection, blob, verified, "accepted", CancellationToken.None));
    }

    private static Task<VerifiedFidoMetadata> Verify(string blob, CancellationToken cancellationToken)
    {
        if (!int.TryParse(blob.Split(' ')[0], out var serial))
        {
            throw new Fido2MetadataException("Invalid fixture metadata.");
        }

        var validUntil = DateTime.UtcNow.AddDays(blob.EndsWith(" expired", StringComparison.Ordinal) ? -1 : 7);
        var metadata = new HardwareMetadata(new MetadataBLOBPayload
        {
            Number = serial,
            NextUpdate = validUntil.ToString("yyyy-MM-dd"),
            Entries = []
        });
        return Task.FromResult(new VerifiedFidoMetadata(metadata, SHA256.HashData(Encoding.UTF8.GetBytes(blob))));
    }

    internal static void Require(bool expected)
    {
        if (!expected)
        {
            throw new InvalidOperationException("FIDO metadata refresh fixture invariant failed.");
        }
    }

    private sealed class FixtureSource : HttpMessageHandler
    {
        internal HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        internal RetryConditionHeaderValue? Retry { get; set; }
        internal string Blob { get; set; } = "305";
        internal string? LastRequest { get; private set; }
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request.RequestUri!.AbsoluteUri;
            Requests++;
            var response = new HttpResponseMessage(Status) { Content = new StringContent(Blob) };
            response.Headers.RetryAfter = Retry;
            return Task.FromResult(response);
        }
    }
}
