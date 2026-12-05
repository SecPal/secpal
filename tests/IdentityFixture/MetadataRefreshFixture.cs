using System.Net;
using System.Security.Cryptography;
using System.Text;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;

internal static class MetadataRefreshFixture
{
    internal static async Task RunAsync()
    {
        var runtimeCredential = Environment.GetEnvironmentVariable("SECPAL_RUNTIME_CONNECTION_FILE")!;
        var migrationCredential = Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!;
        await using var runtime = NpgsqlDataSource.Create(await File.ReadAllTextAsync(runtimeCredential));
        await using var migration = NpgsqlDataSource.Create(await File.ReadAllTextAsync(migrationCredential));
        var store = new FidoMetadataStore(runtime);
        var upstream = new FixtureSource();
        using var client = new HttpClient(upstream);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = deadline.Token;
        await using var operations = await migration.OpenConnectionAsync(ct);

        Task<int> Refresh() => FidoMetadataRefresh.RunAsync(runtime, client, Verify);
        async Task Due()
        {
            await using var command = operations.Command("""
                UPDATE secpal.fido_metadata SET attempted_at = clock_timestamp() - interval '2 hours',
                    checked_at = clock_timestamp() - interval '25 hours'
                """);
            await command.ExecuteNonQueryAsync(ct);
        }

        async Task<int> Serial()
        {
            await using var connection = await runtime.OpenConnectionAsync(ct);
            return (await FidoMetadataStore.ReadLatestAsync(connection, ct))!.Serial;
        }

        Require(!await store.IsHealthyAsync(ct));
        Require(await Refresh() == 0 && await Serial() == 305 && await store.IsHealthyAsync(ct));
        Require(upstream.LastRequest == "https://mds.fidoalliance.org/");
        Require(await Refresh() == 0 && upstream.Requests == 1);

        await Due();
        upstream.Status = HttpStatusCode.NotModified;
        Require(await Refresh() == 0 && await store.IsHealthyAsync(ct));
        Require(upstream.LastRequest == "https://mds.fidoalliance.org/?localCopySerial=305");

        await Due();
        upstream.Status = HttpStatusCode.TooManyRequests;
        Require(await Refresh() == 1 && await Serial() == 305 && !await store.IsHealthyAsync(ct));

        await Due();
        upstream.Status = HttpStatusCode.OK;
        upstream.Blob = "304";
        Require(await Refresh() == 1 && await Serial() == 305);
        Require(upstream.LastRequest == "https://mds.fidoalliance.org/");

        await Due();
        upstream.Blob = "305 changed";
        Require(await Refresh() == 1 && await Serial() == 305);

        await Due();
        upstream.Blob = "invalid";
        Require(await Refresh() == 1 && await Serial() == 305);

        await Due();
        upstream.Blob = "306 expired";
        Require(await Refresh() == 1 && await Serial() == 305);

        await Due();
        upstream.Blob = "306";
        var requestsBefore = upstream.Requests;
        Require((await Task.WhenAll(Refresh(), Refresh())).All(result => result == 0));
        Require(upstream.Requests == requestsBefore + 1 && await Serial() == 306 && await store.IsHealthyAsync(ct));

        // Backup restores cannot inherit active freshness authority from a different database.
        await using var foreign = operations.Command("UPDATE secpal.fido_metadata SET database_oid = 0");
        await foreign.ExecuteNonQueryAsync(ct);
        Require(!await store.IsHealthyAsync(ct));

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

        Console.WriteLine("FIDO refresh, conditional requests, failures, retries, rollback and restore boundary passed.");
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

    private static void Require(bool expected)
    {
        if (!expected)
        {
            throw new InvalidOperationException("FIDO metadata refresh fixture invariant failed.");
        }
    }

    private sealed class FixtureSource : HttpMessageHandler
    {
        internal HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        internal string Blob { get; set; } = "305";
        internal string? LastRequest { get; private set; }
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request.RequestUri!.AbsoluteUri;
            Requests++;
            return Task.FromResult(new HttpResponseMessage(Status) { Content = new StringContent(Blob) });
        }
    }
}
