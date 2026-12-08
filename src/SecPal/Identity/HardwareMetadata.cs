// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using Fido2NetLib;

namespace SecPal.Identity;

internal sealed class HardwareMetadata(MetadataBLOBPayload blob) : IMetadataService
{
    internal int Serial => blob.Number;

    internal DateOnly? NextUpdate => DateOnly.TryParseExact(blob.NextUpdate, "yyyy-MM-dd",
        CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    internal bool IsCurrent => Serial > 0 && NextUpdate >= DateOnly.FromDateTime(DateTime.UtcNow);

    internal Guid[] KnownModels => blob.Entries.Where(entry => entry.AaGuid.HasValue)
        .GroupBy(entry => entry.AaGuid!.Value)
        .Where(group => group.Count() == 1 && IsSuitable(group.Single(), group.Key))
        .Select(group => group.Key).ToArray();

    internal AuthenticatorRestriction[] Restrictions => blob.Entries.SelectMany(AuthenticatorRestrictions.FromEntry).ToArray();

    internal bool PermitsEnrollment(Guid model, AuthenticatorEvidence evidence) =>
        !Restrictions.Any(rule => rule.Model == model && rule.Since <= DateTimeOffset.UtcNow
            && (rule.Batch is null || evidence.ChainKeys is null || rule.Batch == evidence.BatchKey
                || evidence.ChainKeys.Contains(rule.Batch))
            && (rule.Certificate is null || evidence.ChainKeys is null || evidence.ChainKeys.Contains(rule.Certificate))
            && (rule.Version is null || evidence.Version is null || evidence.Version >= rule.Version));

    public bool ConformanceTesting() => false;

    public Task<MetadataBLOBPayloadEntry?> GetEntryAsync(Guid aaguid, CancellationToken cancellationToken = default)
    {
        var entries = blob.Entries.Where(entry => entry.AaGuid == aaguid).Take(2).ToArray();
        // The metadata service supplies trust roots. Apply the scoped status policy separately,
        // because the library's model-wide latest-status check cannot distinguish batches.
        return Task.FromResult(IsCurrent && entries is [var entry] && IsSuitable(entry, aaguid)
            ? new MetadataBLOBPayloadEntry { AaGuid = aaguid, MetadataStatement = entry.MetadataStatement, StatusReports = [] }
            : null);
    }

    private static bool IsSuitable(MetadataBLOBPayloadEntry entry, Guid aaguid) =>
        entry.MetadataStatement is { } statement
        && statement.AaGuid == aaguid
        && statement.KeyProtection is { } protection
        && protection.Any(kind => kind is "hardware" or "secure_element")
        && protection.All(kind => kind is "hardware" or "secure_element" or "tee")
        && statement.AttestationTypes?.Contains("basic_full") == true
        && statement.AttestationRootCertificates is { Length: > 0 }
        && string.IsNullOrEmpty(entry.RogueListURL)
        && entry.StatusReports is { Length: > 0 } statuses
        && statuses.Any(report => report.Status is AuthenticatorStatus.FIDO_CERTIFIED
            or AuthenticatorStatus.FIDO_CERTIFIED_L1 or AuthenticatorStatus.FIDO_CERTIFIED_L1plus
            or AuthenticatorStatus.FIDO_CERTIFIED_L2 or AuthenticatorStatus.FIDO_CERTIFIED_L2plus
            or AuthenticatorStatus.FIDO_CERTIFIED_L3 or AuthenticatorStatus.FIDO_CERTIFIED_L3plus);
}
