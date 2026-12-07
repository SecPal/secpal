// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

namespace SecPal.Work;

internal sealed record AndroidWorkPolicy(string Origin, string Verifier, string AppSigner, long MinimumAppVersion,
    int MinimumOsVersion, int MinimumOsPatch, int MinimumVendorPatch, int MinimumBootPatch)
{
    // Official GrapheneOS release verified-boot fingerprint for Pixel 8.
    private const string Pixel8BootKey = "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233";
    internal const string QualificationOrigin = "https://android.product.preview.secpal.dev";

    internal static AndroidWorkPolicy? Read(IConfiguration configuration, string? origin)
    {
#if SECPAL_ANDROID_WORK_QUALIFICATION
        if (origin != QualificationOrigin || configuration["SECPAL_ANDROID_WORK_ENABLED"] != "1")
        {
            return null;
        }

        var verifier = configuration["SECPAL_ANDROID_WORK_VERIFIER"];
        var signer = configuration["SECPAL_ANDROID_WORK_SIGNER_SHA256"];
        if (verifier is null || !Path.IsPathFullyQualified(verifier) || !File.Exists(verifier)
            || signer is not { Length: 64 } || !signer.All(Uri.IsHexDigit)
            || !long.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_APP_VERSION"], out var appVersion) || appVersion <= 0
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_OS_VERSION"], out var osVersion) || osVersion < 160000
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_PATCH_MONTH"], out var osPatch) || osPatch < 202601
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_VENDOR_PATCH"], out var vendorPatch) || vendorPatch < 20260101
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_BOOT_PATCH"], out var bootPatch) || bootPatch < 20260101)
        {
            throw new InvalidOperationException("The Android qualification preview requires its verifier, test signer and security policy.");
        }

        return new AndroidWorkPolicy(origin, verifier, signer.ToLowerInvariant(), appVersion, osVersion, osPatch, vendorPatch, bootPatch);
#else
        return null;
#endif
    }

    internal bool Accepts(AndroidAttestationEvidence evidence, DateTimeOffset now) =>
        evidence.ApplicationSigner == AppSigner && evidence.BootKey == Pixel8BootKey
        && evidence.ApplicationVersion >= MinimumAppVersion && evidence.OsVersion >= MinimumOsVersion
        && evidence.OsPatch >= MinimumOsPatch && evidence.VendorPatch >= MinimumVendorPatch
        && evidence.BootPatch >= MinimumBootPatch && evidence.ExpiresAt > now;
}
