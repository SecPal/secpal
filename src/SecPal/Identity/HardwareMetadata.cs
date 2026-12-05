using System.Globalization;
using Fido2NetLib;

namespace SecPal.Identity;

internal sealed class HardwareMetadata(MetadataBLOBPayload blob) : IMetadataService
{
    internal int Serial => blob.Number;

    internal bool IsCurrent =>
        Serial > 0
        && DateOnly.TryParseExact(blob.NextUpdate, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var nextUpdate)
        && nextUpdate >= DateOnly.FromDateTime(DateTime.UtcNow);

    public bool ConformanceTesting() => false;

    public Task<MetadataBLOBPayloadEntry?> GetEntryAsync(Guid aaguid, CancellationToken cancellationToken = default)
    {
        var entries = blob.Entries.Where(entry => entry.AaGuid == aaguid).Take(2).ToArray();
        return Task.FromResult(IsCurrent && entries is [var entry] && IsSuitable(entry, aaguid) ? entry : null);
    }

    private static bool IsSuitable(MetadataBLOBPayloadEntry entry, Guid aaguid) =>
        entry.MetadataStatement is { } statement
        && statement.AaGuid == aaguid
        && statement.KeyProtection is { } protection
        && protection.Any(kind => kind is "hardware" or "secure_element")
        && protection.All(kind => kind is "hardware" or "secure_element" or "tee")
        && statement.AttestationTypes?.Contains("basic_full") == true
        && statement.AttestationRootCertificates is { Length: > 0 }
        && string.IsNullOrEmpty(entry.RogueListURL)
        && entry.StatusReports is { Length: > 0 } statuses
        && statuses.Any(report => report.Status is AuthenticatorStatus.FIDO_CERTIFIED
            or AuthenticatorStatus.FIDO_CERTIFIED_L1 or AuthenticatorStatus.FIDO_CERTIFIED_L1plus
            or AuthenticatorStatus.FIDO_CERTIFIED_L2 or AuthenticatorStatus.FIDO_CERTIFIED_L2plus
            or AuthenticatorStatus.FIDO_CERTIFIED_L3 or AuthenticatorStatus.FIDO_CERTIFIED_L3plus)
        && statuses.All(report => report.Status is not (
            AuthenticatorStatus.USER_VERIFICATION_BYPASS or AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE
            or AuthenticatorStatus.USER_KEY_REMOTE_COMPROMISE or AuthenticatorStatus.USER_KEY_PHYSICAL_COMPROMISE
            or AuthenticatorStatus.REVOKED or AuthenticatorStatus.RETIRED));

    internal static async Task<HardwareMetadata> LoadAsync(CancellationToken cancellationToken)
    {
        var snapshot = Environment.GetEnvironmentVariable("SECPAL_FIDO_MDS_BLOB_FILE");
        if (snapshot is not null && !Path.IsPathFullyQualified(snapshot))
        {
            throw new InvalidOperationException("The signed FIDO metadata file must have an absolute path.");
        }

        var services = new ServiceCollection()
            .AddHttpClient(nameof(Fido2MetadataServiceRepository), client =>
            {
                client.BaseAddress = new Uri("https://mds.fidoalliance.org/");
                client.DefaultRequestHeaders.UserAgent.ParseAdd("SecPal-Identity");
                client.Timeout = TimeSpan.FromSeconds(30);
            })
            .ConfigurePrimaryHttpMessageHandler(() => snapshot is null
                ? new HttpClientHandler { AllowAutoRedirect = false }
                : new MetadataFileHandler(snapshot))
            .Services
            .AddHttpClient(string.Empty, client => client.Timeout = TimeSpan.FromSeconds(15))
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
            .Services;
        using var provider = services.BuildServiceProvider();
        var repository = new Fido2MetadataServiceRepository(provider.GetRequiredService<IHttpClientFactory>());
        return new HardwareMetadata(await repository.GetBLOBAsync(cancellationToken));
    }
    // Feed the library the original signed BLOB. Local custody changes its transport only.
    private sealed class MetadataFileHandler(string path) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await using var source = File.OpenRead(path);
            if (source.Length is <= 0 or > 16 * 1024 * 1024)
            {
                throw new InvalidOperationException("The signed FIDO metadata file has an invalid size.");
            }

            var contents = new byte[source.Length];
            await source.ReadExactlyAsync(contents, cancellationToken);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(contents) };
        }
    }

}
