// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace SecPal.Documents;

// Match the worker's complete-document profile and the passive web page decoder.
internal static class DocumentLimits
{
    internal const int OriginalBytes = 32 << 20;
    internal const int Pages = 100;
    internal const int Edge = 1600;
    internal const int RgbBytes = 128 << 20;

    internal static int PackedBound(int size) => size + (size >> 12) + (size >> 14) + 13;
}
