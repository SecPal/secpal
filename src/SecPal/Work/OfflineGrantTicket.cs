// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json.Serialization;
using SecPal.GuardLog;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record OfflineGrantTicket(Guid Id, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy,
    Guid Admission, Guid Account, Guid Membership, Guid IdentityEpoch, string CredentialFingerprint,
    long IssuedAt, long ExpiresAt, long Permissions, string AuthorityRevision,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool PhotoAttachments = false,
    OfflineConfidentialAuthority? Confidential = null, ChangeAuthority? Changes = null, ChangeAuthority? PrivateChanges = null, ChangeAuthority? Matters = null, ChangeAuthority? PrivateMatters = null,
    DateTime? Sample = null, ChangeAuthority? Equipment = null, Guid? SealPolicy = null, bool StockEnabled = false, OfflineDutyAuthority? Duty = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool PngAttachments = false,
    [property: JsonPropertyName("attachments"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool HistoricalAttachments = false)
{
    // Only already sealed submissions and receipt probes can carry the
    // earlier "attachments" claim. It never authorizes delivery of a PDF.
    internal bool AllowsOriginal(OfflineGuardOriginal original) =>
        (HistoricalAttachments ^ PhotoAttachments) && (original.Type == "image/jpeg"
            || original is { Source: "imported", CapturedAt: null } &&
                PngAttachments && original.Type == GuardAttachmentValidation.Png);
}
internal sealed record ChangeAuthority(long Permissions, string Revision, long ExpiresAt, Guid OwnerToken, string? Authority = null);

internal sealed record OfflineConfidentialAuthority(Guid Revision, string AuthorRevision, long ExpiresAt, Guid? Primary, Guid? Alternate)
{
    internal bool Allows(OfflineGuardRoute route) => route.Revision == Revision
        && (route.Route == "primary" && route.Recipient == Primary
            || route.Route == "alternate" && route.Recipient == Alternate);
}
