// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace SecPal.Work;

internal sealed record AndroidWorkPolicy(string Origin, string Verifier, string AppSigner, long AppVersion, AndroidWorkProfile Profile,
    int MinimumOsVersion, int MinimumOsPatch, int MinimumVendorPatch, int MinimumBootPatch)
{
#if SECPAL_NFC64
    internal const string QualificationOrigin = "https://nfc64.product.preview.secpal.dev";
    internal const string ApplicationId = "io.secpal.nfc64";
#else
    internal const string QualificationOrigin = "https://android.product.preview.secpal.dev";
    internal const string ApplicationId = "io.secpal";
#endif

    internal static AndroidWorkPolicy? Read(IConfiguration configuration, string? origin)
    {
#if SECPAL_ANDROID_WORK_QUALIFICATION
        if (origin != QualificationOrigin || configuration["SECPAL_ANDROID_WORK_ENABLED"] != "1")
        {
            return null;
        }

        var profile = AndroidWorkProfile.Read(configuration["SECPAL_ANDROID_WORK_PROFILE"]);
        var verifier = configuration["SECPAL_ANDROID_WORK_VERIFIER"];
        var signer = configuration["SECPAL_ANDROID_WORK_SIGNER_SHA256"];
        if (profile is null || verifier is null || !Path.IsPathFullyQualified(verifier) || !File.Exists(verifier)
            || signer is not { Length: 64 } || !signer.All(Uri.IsHexDigit)
            || !long.TryParse(configuration["SECPAL_ANDROID_WORK_APP_VERSION"], out var appVersion) || appVersion <= 0
#if SECPAL_NFC64
            || profile.Name != "samsung-xcover7-tee" || appVersion != 2026122401
            || !signer.Equals("2a962cccfc6708cac088804703f11704cf0c2568b563d925c42957f58899f7d2", StringComparison.OrdinalIgnoreCase)
#endif
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_OS_VERSION"], out var osVersion) || osVersion < profile.OsVersion
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_PATCH_MONTH"], out var osPatch) || osPatch < profile.OsPatch
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_VENDOR_PATCH"], out var vendorPatch) || vendorPatch < profile.VendorPatch
            || !int.TryParse(configuration["SECPAL_ANDROID_WORK_MIN_BOOT_PATCH"], out var bootPatch) || bootPatch < profile.BootPatch)
        {
            throw new InvalidOperationException("The Android qualification preview requires its verifier, test signer and security policy.");
        }

        return new AndroidWorkPolicy(origin, verifier, signer.ToLowerInvariant(), appVersion, profile, osVersion, osPatch, vendorPatch, bootPatch);
#else
        return null;
#endif
    }

    internal bool Accepts(AndroidAttestationEvidence evidence, DateTimeOffset now) =>
        evidence.ApplicationId == ApplicationId && evidence.ApplicationSigner == AppSigner
        && evidence.ApplicationVersion == AppVersion && evidence.BootKey == Profile.BootKey
        && evidence.AttestationSecurityLevel == Profile.SecurityLevel && evidence.KeyMintSecurityLevel == Profile.SecurityLevel
        && evidence.KeyOrigin == "GENERATED" && evidence.DeviceLocked && evidence.VerifiedBootState == Profile.BootState
        && evidence.OsVersion >= MinimumOsVersion
        && evidence.OsPatch >= MinimumOsPatch && evidence.VendorPatch >= MinimumVendorPatch
        && evidence.BootPatch >= MinimumBootPatch && evidence.ExpiresAt > now;
}

internal sealed record AndroidWorkProfile(string Name, string BootKey, string SecurityLevel, string BootState,
    int OsVersion, int OsPatch, int VendorPatch, int BootPatch)
{
    internal static AndroidWorkProfile? Read(string? name) => name switch
    {
        "samsung-xcover7-tee" => new(name,
            "21f1b58b82167db4494530f9403191e74c6ed214454f44e6a00f7d0405274cff",
            "TRUSTED_ENVIRONMENT", "VERIFIED", 170000, 202611, 20261105, 20261105),
        "grapheneos-pixel8-strongbox" => new(name,
            "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233",
            "STRONG_BOX", "SELF_SIGNED", 160000, 202601, 20260101, 20260101),
        _ => null,
    };
}
