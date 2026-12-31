// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace SecPal.Documents;

// Standalone build only. Remove this mirror when joining DocumentConverter.cs.
internal interface IDocumentConverter
{
    Task<DocumentConversion> ConvertAsync(byte[] original, CancellationToken token);
}

internal enum DocumentConversionStatus { Pending, Rejected, Success }
internal sealed record DocumentConversion(DocumentConversionStatus Status, string? ContentType, IReadOnlyList<DocumentPage> Pages);
internal sealed record DocumentPage(int Page, int PageCount, int Width, int Height, byte[] Bytes);
