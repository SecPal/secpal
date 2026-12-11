// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;
using SecPal.Work;

namespace SecPal.Tenants;

internal static class WorkClient
{
    internal static bool IsQualified(IdentitySettings? settings, AndroidWorkPolicy? androidWork)
    {
#if SECPAL_SYNTHETIC_WORK_PREVIEW && SECPAL_ANDROID_WORK_QUALIFICATION
        return androidWork is not null && settings?.Origin == AndroidWorkPolicy.QualificationOrigin;
#elif SECPAL_SYNTHETIC_WORK_PREVIEW
        // Only the designated synthetic installations may run these artifacts.
        return settings?.Origin == "https://tenants.product.preview.secpal.dev";
#elif SECPAL_SYNTHETIC_WORK_INTEGRATION
        return Uri.TryCreate(settings?.Origin, UriKind.Absolute, out var origin)
            && origin.Scheme == "https" && origin.Host == "localhost";
#else
        return false;
#endif
    }
}
