// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;

namespace SecPal.Work;

internal sealed record AndroidAttestationEvidence(string PublicKeyHash, string CertificateHash, string ApplicationSigner,
    long ApplicationVersion, string BootKey, int OsVersion, int OsPatch, int VendorPatch, int BootPatch,
    string[] AttestationSerials, DateTimeOffset ExpiresAt, string ApplicationId, string AttestationSecurityLevel,
    string KeyMintSecurityLevel, string? KeyOrigin, string VerifiedBootState, bool DeviceLocked);

internal sealed class AndroidAttestation(AndroidWorkPolicy policy, AndroidAttestationStatus status)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly SemaphoreSlim verifierSlots = new(2);

    internal async Task<AndroidAttestationEvidence?> VerifyAsync(byte[] challenge, string[] chain, CancellationToken cancellationToken)
    {
        if (chain is not { Length: >= 3 and <= 8 } || chain.Any(value => value is not { Length: > 0 and <= 10924 }))
        {
            return null;
        }

        var restricted = await status.ReadAsync(cancellationToken);
        if (restricted is null || !await verifierSlots.WaitAsync(TimeSpan.Zero, cancellationToken))
        {
            return null;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var verifier = Process.Start(new ProcessStartInfo(policy.Verifier)
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (verifier is null)
            {
                return null;
            }

            try
            {
                var output = verifier.StandardOutput.ReadToEndAsync(timeout.Token);
                var error = verifier.StandardError.ReadToEndAsync(timeout.Token);
                var input = JsonSerializer.Serialize(new
                {
                    Challenge = Convert.ToBase64String(challenge),
                    Chain = chain,
                    RestrictedSerials = restricted,
                }, Json);
                await verifier.StandardInput.WriteAsync(input.AsMemory(), timeout.Token);
                verifier.StandardInput.Close();
                await verifier.WaitForExitAsync(timeout.Token);
                await error;
                if (verifier.ExitCode != 0 || await output is not { Length: > 0 and <= 4096 } report
                    || JsonSerializer.Deserialize<AndroidAttestationEvidence>(report, Json) is not { } evidence)
                {
                    return null;
                }

                var now = DateTimeOffset.UtcNow;
                if (!policy.Accepts(evidence, now) || evidence.AttestationSerials.Any(restricted.Contains))
                {
                    return null;
                }

                var limit = now.AddDays(7);
                return evidence with { ExpiresAt = evidence.ExpiresAt < limit ? evidence.ExpiresAt : limit };
            }
            finally
            {
                if (!verifier.HasExited)
                {
                    verifier.Kill(entireProcessTree: true);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or Win32Exception or JsonException or OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
        finally
        {
            verifierSlots.Release();
        }
    }
}
