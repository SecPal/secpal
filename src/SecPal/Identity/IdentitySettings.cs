namespace SecPal.Identity;

internal sealed record IdentitySettings(string Origin, string RpId, string KeyDirectory, string KeyCertificate, string? KeyPasswordFile, bool ProxyTerminatesHttps)
{
    internal static IdentitySettings? Read(IConfiguration configuration)
    {
        var origin = configuration["SECPAL_IDENTITY_ORIGIN"];
        var rpId = configuration["SECPAL_IDENTITY_RP_ID"];
        var directory = configuration["SECPAL_IDENTITY_KEY_DIRECTORY"];
        var certificate = configuration["SECPAL_IDENTITY_KEY_CERTIFICATE_FILE"];
        var passwordFile = configuration["SECPAL_IDENTITY_KEY_PASSWORD_FILE"];
        var proxied = configuration["SECPAL_IDENTITY_HTTPS_TERMINATED_AT_PROXY"];
        if (origin is null && rpId is null && directory is null && certificate is null && passwordFile is null && proxied is null)
        {
            return null;
        }

        if (directory is null || certificate is null || !Path.IsPathFullyQualified(directory)
            || !Path.IsPathFullyQualified(certificate)
            || (passwordFile is not null && !Path.IsPathFullyQualified(passwordFile)))
        {
            throw new InvalidOperationException("Identity requires a persistent key directory and a key certificate.");
        }

        return new IdentitySettings(ValidateOrigin(origin, rpId), rpId!, directory, certificate, passwordFile, proxied == "1");
    }

    internal static string ValidateOrigin(string? origin, string? rpId)
    {
        // Each installation is its own RP, even when it shares a parent domain with other installations.
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || uri.UserInfo.Length != 0
            || !string.Equals(origin, uri.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal)
            || !string.Equals(rpId, uri.IdnHost, StringComparison.Ordinal)
            || (uri.HostNameType != UriHostNameType.Dns && uri.Host != "127.0.0.1"))
        {
            throw new InvalidOperationException("Identity requires an explicit HTTPS origin and its exact hostname as RP ID.");
        }

        return origin;
    }
}
