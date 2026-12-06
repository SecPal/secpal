// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

using SecPal.Identity;

namespace SecPal.Tenants;

internal static class WorkClient
{
    internal static bool IsQualified(IdentitySettings? settings)
    {
#if SECPAL_SYNTHETIC_WORK_PREVIEW
        // This artifact is published only to the independently provisioned
        // synthetic review installation. No request parameter enables WORK.
        return settings?.Origin == "https://tenants.product.preview.secpal.dev";
#elif SECPAL_SYNTHETIC_WORK_INTEGRATION
        return Uri.TryCreate(settings?.Origin, UriKind.Absolute, out var origin)
            && origin.Scheme == "https" && origin.Host == "localhost";
#else
        return false;
#endif
    }
}
