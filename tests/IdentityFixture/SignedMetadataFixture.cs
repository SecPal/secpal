// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Fido2NetLib;
using SecPal.Identity;

internal static class SignedMetadataFixture
{
    internal static async Task RunAsync()
    {
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=SecPal test metadata root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        using var port = new TcpListener(IPAddress.Loopback, 0);
        port.Start();
        var address = $"http://127.0.0.1:{((IPEndPoint)port.LocalEndpoint).Port}/";
        port.Stop();

        using var signerKey = RSA.Create(2048);
        using var valid = CreateSigner("mds.fidoalliance.org", "good", signerKey, root, address, now);
        using var revoked = CreateSigner("mds.fidoalliance.org", "revoked", signerKey, root, address, now);
        using var wrongHost = CreateSigner("unrelated.example", "good", signerKey, root, address, now);
        using var otherRootKey = RSA.Create(2048);
        var otherRequest = new CertificateRequest("CN=Unrelated metadata root", otherRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        otherRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var otherRoot = otherRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var list = new CertificateRevocationListBuilder();
        list.AddEntry(revoked, now.AddMinutes(-1));
        var crl = list.Build(root, 1, now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-2));

        using var listener = new HttpListener();
        listener.Prefixes.Add(address);
        listener.Start();
        var serve = ServeAsync(listener, crl);
        var signed = Sign(valid, root, signerKey);
        VerifiedFidoMetadata verified;
        try
        {
            verified = await SignedFidoMetadata.VerifyAsync(signed, root);
            MetadataRefreshFixture.Require(verified.Hardware.Serial == 17 && verified.Hardware.IsCurrent);
            var signatureStart = signed.LastIndexOf('.') + 1;
            var tampered = signed[..signatureStart] + (signed[signatureStart] == 'A' ? 'B' : 'A') + signed[(signatureStart + 1)..];
            await RejectAsync(tampered, root);
            await RejectAsync(Sign(revoked, root, signerKey), root);
            await RejectAsync(Sign(wrongHost, root, signerKey), root);
            await RejectAsync(signed, otherRoot);
#if SECPAL_NFC64
            await Nfc64MetadataFixture.ExerciseAsync(signed, verified);
#endif
        }
        finally
        {
            listener.Stop();
            await serve;
        }

        var offline = await SignedFidoMetadata.VerifyAsync(signed, root, verified.PayloadDigest);
        MetadataRefreshFixture.Require(offline.Hardware.Serial == verified.Hardware.Serial);
        await RejectAsync(signed, root, new byte[32]);
        Console.WriteLine("Production metadata verification and offline consumption of the accepted snapshot passed.");
    }

    private static X509Certificate2 CreateSigner(string host, string crlName, RSA key, X509Certificate2 root,
        string address, DateTimeOffset now)
    {
        var request = new CertificateRequest("CN=" + host, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([address + crlName], false));
        return request.Create(root, now.AddHours(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
    }

    private static string Sign(X509Certificate2 signer, X509Certificate2 root, RSA key)
    {
        var header = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(signer.RawData), Convert.ToBase64String(root.RawData) }
        }));
        var payload = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new
        {
            no = 17,
            nextUpdate = DateTime.UtcNow.AddDays(1).ToString("yyyy-MM-dd"),
            entries = Array.Empty<object>()
        }));
        var data = $"{header}.{payload}";
        var signature = key.SignData(Encoding.ASCII.GetBytes(data), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{data}.{Base64Url.EncodeToString(signature)}";
    }

    private static async Task RejectAsync(string blob, X509Certificate2 root, byte[]? acceptedDigest = null)
    {
        try
        {
            await SignedFidoMetadata.VerifyAsync(blob, root, acceptedDigest);
            throw new InvalidOperationException("Untrusted FIDO metadata passed validation.");
        }
        catch (Fido2MetadataException)
        {
        }
    }

    private static async Task ServeAsync(HttpListener listener, byte[] crl)
    {
        while (listener.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync();
            }
            catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException && !listener.IsListening)
            {
                return;
            }

            context.Response.ContentType = "application/pkix-crl";
            context.Response.ContentLength64 = crl.Length;
            await context.Response.OutputStream.WriteAsync(crl);
            context.Response.Close();
        }
    }
}
