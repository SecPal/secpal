// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

using System.Security.Cryptography;
using System.Text.Json;

namespace SecPal.Tenants;

[Flags]
internal enum TenantPermission
{
    ReadProfile = 1,
    UpdateProfile = 2,
    ManageMemberships = 4,
    ManageRoles = 8,
    ManageAssignments = 16
}

internal sealed record TenantProfile(string LegalName, string LegalForm, string? TradingName, string Street,
    string PostalCode, string City, string Country)
{
    internal TenantProfile? Normalize()
    {
        if (Label(LegalName, 160) is not { } name || Label(LegalForm, 80) is not { } form
            || Label(Street, 160) is not { } street || Label(PostalCode, 24) is not { } postal
            || Label(City, 120) is not { } city || Country?.Trim().ToUpperInvariant() is not { Length: 2 } country
            || country.Any(letter => letter is < 'A' or > 'Z'))
        {
            return null;
        }

        var trading = string.IsNullOrWhiteSpace(TradingName) ? null : Label(TradingName, 160);
        return trading is null && !string.IsNullOrWhiteSpace(TradingName) ? null
            : new TenantProfile(name, form, trading, street, postal, city, country);
    }

    internal static string? Label(string? value, int limit) =>
        value?.Trim() is { Length: > 0 } candidate && candidate.Length <= limit && !candidate.Any(char.IsControl)
            ? candidate : null;

    internal object[] Parameters() => [LegalName, LegalForm, (object?)TradingName ?? DBNull.Value, Street, PostalCode, City, Country];
}

internal sealed record TenantEstablishment(TenantProfile Profile, Guid FirstAdministrator, string AdministratorRole)
{
    internal TenantEstablishment? Normalize() =>
        Profile?.Normalize() is { } profile && FirstAdministrator != Guid.Empty
        && TenantProfile.Label(AdministratorRole, 80) is { } name
            ? new TenantEstablishment(profile, FirstAdministrator, name) : null;

    internal byte[] Binding() => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(this));
}

internal sealed record TenantEstablishmentProof(TenantEstablishment Request, JsonElement Assertion);
internal sealed record TenantReference(Guid Id);
internal sealed record TenantSelection(Guid MembershipId);
internal sealed record PersonalTenant(Guid MembershipId, string LegalName, string State, bool Selected, bool RecoveryAvailable);
internal sealed record TenantMembership(Guid Id, Guid AccountId, string DisplayName, string State);
internal sealed record AddTenantMembership(Guid AccountId);
internal sealed record TenantMembershipState(string State);
internal sealed record TenantRole(Guid Id, string Name, int Permissions);
internal sealed record DefineTenantRole(string Name, int Permissions);
internal sealed record RenameTenantRole(string Name);
internal sealed record TenantAssignment(Guid Id, Guid MembershipId, Guid RoleId, string MembershipName, string RoleName,
    DateTime ValidFrom, DateTime? ValidUntil, string Status);
internal sealed record CreateTenantAssignment(Guid MembershipId, Guid RoleId, DateTimeOffset? ValidFrom, DateTimeOffset? ValidUntil);
internal sealed record TenantAssignmentDirectory(TenantMembership[] Memberships, TenantRole[] Roles, TenantAssignment[] Assignments);
internal sealed record EffectiveTenantPermission(int Permissions, bool HardwareVerified, DateTime? NextChange);
internal sealed record TenantDenial(string Reason);

internal sealed record TenantGrant(int Permissions, DateTime ValidFrom, DateTime? ValidUntil)
{
    internal bool Covers(TenantPermission operation, int permissions, DateTime from, DateTime? until) =>
        (Permissions & (permissions | (int)operation)) == (permissions | (int)operation)
        && ValidFrom <= from && (ValidUntil is null || until is not null && ValidUntil >= until);
}
