// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record EnrollmentChallenge(string Challenge, string Profile);
internal sealed record AndroidEnrollment(string Challenge, string[] Chain, bool Resume = false);
internal sealed record EndpointReference(Guid Id, string Fingerprint);
internal sealed record AndroidEndpointStatus(Guid Id, string Fingerprint, WorkTenant[] Tenants, bool QualificationRequests, bool QualificationUse);

internal static class WorkEndpointWeb
{
    private const string ClientCertificateHeader = "SecPal-Work-Client-Cert";

    internal static void AddWorkEndpoints(this IServiceCollection services, AndroidWorkPolicy policy)
    {
        services.AddSingleton(policy);
        services.AddSingleton<AndroidAttestation>();
        services.AddSingleton<WorkEndpointStore>();
        services.AddSingleton(new AndroidAttestationStatus(new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(5),
            MaxResponseContentBufferSize = 2 * 1024 * 1024,
        }));
    }

    internal static void UseWorkClientCertificate(this WebApplication app, string unixSocket)
    {
        app.Use(async (http, next) =>
        {
            var forwarded = http.Request.Headers[ClientCertificateHeader];
            http.Request.Headers.Remove(ClientCertificateHeader);
            if (forwarded is not [string der] || der.Length is 0 or > 10924
                || http.Features.Get<IConnectionSocketFeature>()?.Socket.LocalEndPoint is not UnixDomainSocketEndPoint local
                || !string.Equals(local.ToString(), unixSocket, StringComparison.Ordinal))
            {
                await next();
                return;
            }

            X509Certificate2 certificate;
            try
            {
                var encoded = Convert.FromBase64String(der);
                certificate = X509CertificateLoader.LoadCertificate(encoded);
                if (!encoded.AsSpan().SequenceEqual(certificate.RawData))
                {
                    certificate.Dispose();
                    http.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
            }
            catch (Exception exception) when (exception is FormatException or CryptographicException)
            {
                http.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }
            using (certificate)
            {
                http.Connection.ClientCertificate = certificate;
                await next();
            }
        });
    }

    internal static void MapWorkEndpointEnrollment(this WebApplication app)
    {
        var endpoints = app.MapGroup("/api/work/android/enrollment").RequireRateLimiting("identity-user-enrollment");
        endpoints.AllowAnonymous();
        endpoints.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                return await next(invocation);
            }
            catch (NpgsqlException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        endpoints.MapPost("/challenge", async (WorkEndpointStore store, AndroidWorkPolicy policy, CancellationToken token) =>
            await store.StartEnrollmentAsync(token) is { } challenge
                ? Results.Ok(new EnrollmentChallenge(Convert.ToBase64String(challenge), policy.Profile.Name))
                : Results.StatusCode(StatusCodes.Status503ServiceUnavailable))
            .Produces<EnrollmentChallenge>().ExcludeFromDescription();
        endpoints.MapPost("", async (HttpContext http, AndroidEnrollment request, WorkEndpointStore store,
            AndroidAttestation attestation, CancellationToken token) =>
        {
            if (http.Connection.ClientCertificate is not { } certificate || DecodeChallenge(request.Challenge) is not { } challenge)
            {
                return TenantStore.Denied("work_endpoint");
            }

            var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
            var registered = await store.EnrollAsync(challenge, hash, () => attestation.VerifyAsync(challenge, request.Chain, token), token);
            if (registered is not null) return Results.Ok(registered);
            if (!request.Resume) return TenantStore.Denied("work_endpoint");

            // Lost response: only return the currently eligible binding of the
            // presented mTLS key. No new registration, approval or session.
            var receipt = await store.FindOfflineAsync(hash, token);
            if (!receipt.Known) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            return receipt.Endpoint is { } existing
                ? Results.Ok(new EndpointReference(existing.Id, existing.Evidence.PublicKeyHash))
                : Results.Conflict(new TenantDenial("enrollment_restart"));
        }).WithMetadata(new RequestSizeLimitAttribute(100_000)).Produces<EndpointReference>().ExcludeFromDescription();
    }

    internal static bool MatchesConfirmation(string? confirmation, X509Certificate2? certificate)
    {
        if (confirmation is null || certificate is null)
        {
            return false;
        }
        using var claim = JsonDocument.Parse(confirmation);
        return claim.RootElement.ValueKind == JsonValueKind.Object
            && claim.RootElement.TryGetProperty("x5t#S256", out var thumbprint) && thumbprint.ValueKind == JsonValueKind.String
            && thumbprint.GetString() == WebEncoders.Base64UrlEncode(certificate.GetCertHash(HashAlgorithmName.SHA256));
    }

    private static byte[]? DecodeChallenge(string? input)
    {
        if (input is not { Length: 44 })
        {
            return null;
        }
        Span<byte> decoded = stackalloc byte[32];
        return Convert.TryFromBase64String(input, decoded, out var length) && length == 32 ? decoded.ToArray() : null;
    }
}
