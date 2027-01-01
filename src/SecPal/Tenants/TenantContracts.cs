// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;

namespace SecPal.Tenants;

[Flags]
internal enum DutyAction
{
    ReceiveReport = 1,
    SendReport = 2,
    Clarify = 4,
    Hold = 8,
    Delete = 16,
    RouteReport = 32
}

[Flags]
internal enum TenantPermission : long
{
    ReadProfile = 1,
    UpdateProfile = 2,
    ManageMemberships = 4,
    ManageRoles = 8,
    ManageAssignments = 16,
    ReadOrganization = 32,
    ManageOrganization = 64,
    ReadPersonnel = 128,
    ManagePersonnel = 256,
    ReadEmployment = 512,
    ManageEmployment = 1024,
    ReadQualifications = 2048,
    ManageQualifications = 4096,
    LinkPersonnel = 8192,
    ManagePersonalAccess = 16384,
    VerifyQualifications = 32768,
    ReadCustomers = 65536,
    ManageCustomers = 131072,
    ReadSites = 262144,
    ManageSites = 524288,
    ReadActivities = 1048576,
    ManageActivities = 2097152,
    ManageOperationalAssignments = 4194304,
    ManageSiteActivities = 8388608,
    ReadGuardLog = 1L << 24,
    CreateGuardEntry = 1L << 25,
    CorrectOwnGuardEntry = 1L << 26,
    CorrectOtherGuardEntry = 1L << 27,
    CancelGuardEntry = 1L << 28,
    FlagGuardEntry = 1L << 29,
    ManageGuardMatters = 1L << 30,
    CreateConfidentialGuardEntry = 1L << 31,
    ReadConfidentialGuardEntry = 1L << 32,
    ManageGuardBooks = 1L << 33,
    ManageGuardTemplates = 1L << 34,
    ReadGuardHistory = 1L << 35,
    ExportGuardEvidence = 1L << 36,
    ManageGuardRetention = 1L << 37,
    ManageGuardRoutes = 1L << 38,
    ReviewOfflineGuardEntry = 1L << 39,
    ArchiveConfidentialGuardEntry = 1L << 40,
    ReadEquipment = 1L << 41,
    IssueEquipment = 1L << 42,
    ReceiveEquipment = 1L << 43,
    DocumentEquipment = 1L << 44,
    ManageEquipment = 1L << 45,
    ManageEquipmentRules = 1L << 46,
    ApproveEquipmentException = 1L << 47,
    ResolveEquipment = 1L << 48,
    EquipmentHistory = 1L << 49,
    EquipmentEvidence = 1L << 50,
    EquipmentExport = 1L << 51,
    EquipmentRetention = 1L << 52,
    EquipmentMask = ((1L << 53) - 1) ^ ((1L << 41) - 1),
    ReadDuty = 1L << 53,
    DeclareDuty = 1L << 54,
    WriteDutyNotice = 1L << 55,
    ManageDuty = 1L << 56,
    AmendDuty = 1L << 57,
    DutyEvidence = 1L << 58,
    ExportDuty = 1L << 59,
    DutyRetention = 1L << 60,
    ResolveDuty = 1L << 61,
    DutyMask = 511L << 53,
    ManageQualificationUse = 1L << 62,
    GuardLog = ReadGuardLog | CreateGuardEntry | CorrectOwnGuardEntry | CorrectOtherGuardEntry | CancelGuardEntry
        | FlagGuardEntry | ManageGuardMatters | CreateConfidentialGuardEntry | ReadConfidentialGuardEntry | ManageGuardBooks
        | ManageGuardTemplates | ReadGuardHistory | ExportGuardEvidence | ManageGuardRetention | ManageGuardRoutes | ReviewOfflineGuardEntry | ArchiveConfidentialGuardEntry,
    SiteOperations = ReadSites | ManageSites | ManageSiteActivities,
    SiteScoped = SiteOperations | GuardLog | EquipmentMask | DutyMask,
    EstablishmentScoped = ReadOrganization | ManageOrganization | ReadPersonnel | ManagePersonnel
        | ReadEmployment | ManageEmployment | ReadQualifications | ManageQualifications | VerifyQualifications | ManageQualificationUse | SiteScoped,
    EmploymentDependent = EstablishmentScoped | ReadProfile,
    BaseCatalog = (1L << 53) - 1,
    Catalog = BaseCatalog | DutyMask | ManageQualificationUse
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
internal sealed record PersonalTenant(Guid MembershipId, string LegalName, string State, bool Selected, bool RecoveryAvailable,
    bool PersonnelAuthorityAvailable, bool OperationsAuthorityAvailable);
internal sealed record TenantMembership(Guid Id, Guid AccountId, string DisplayName, string State);
internal sealed record AddTenantMembership(Guid AccountId);
internal sealed record TenantMembershipState(string State);
internal sealed record TenantRole(Guid Id, string Name, long Permissions, int DutyPermissions, bool QualificationUse)
{
    internal long Combined => DefineTenantRole.Combine(Permissions, DutyPermissions, QualificationUse);
    internal DutyAction Actions => (DutyAction)(DutyPermissions >> 9);
}
internal sealed record DefineTenantRole(string Name, long Permissions, int DutyPermissions = 0, bool QualificationUse = false)
{
    internal static long Combine(long permissions, int dutyPermissions, bool qualificationUse) =>
        permissions | ((long)(dutyPermissions & 511) << 53) | (qualificationUse ? (long)TenantPermission.ManageQualificationUse : 0);

    internal long Combined => Combine(Permissions, DutyPermissions, QualificationUse);
    internal DutyAction Actions => (DutyAction)(DutyPermissions >> 9);
}
internal sealed record RenameTenantRole(string Name);
internal sealed record TenantAssignment(Guid Id, Guid MembershipId, Guid RoleId, string MembershipName, string RoleName,
    DateTime ValidFrom, DateTime? ValidUntil, string Status, Guid? EstablishmentId, Guid? EmploymentPeriodId, Guid? SiteId);
internal sealed record CreateTenantAssignment(Guid MembershipId, Guid RoleId, DateTimeOffset? ValidFrom, DateTimeOffset? ValidUntil,
    Guid? EstablishmentId, Guid? EmploymentPeriodId, Guid? SiteId);
internal sealed record TenantAssignmentDirectory(TenantMembership[] Memberships, TenantRole[] Roles, TenantAssignment[] Assignments,
    EstablishmentSummary[] Establishments, SiteOption[] Sites);
internal sealed record EffectiveTenantPermission(long Permissions, bool HardwareVerified, DateTime? NextChange, PersonnelScope[] Establishments, PersonnelScope[] Sites, int DutyPermissions, bool QualificationUse);
internal sealed record TenantDenial(string Reason);

internal sealed record TenantGrant(long Permissions, DateTime ValidFrom, DateTime? ValidUntil,
    Guid? EstablishmentId, Guid? EmploymentPeriodId, bool EmploymentActive, Guid? SiteId, DutyAction Actions = 0)
{
    internal bool IsActive(DateTime now) => ValidFrom <= now && EmploymentActive;

    internal bool Covers(TenantPermission operation, long permissions, DateTime from, DateTime? until, DutyAction actions) =>
        (Actions & actions) == actions &&
        EstablishmentId is null && SiteId is null && EmploymentPeriodId is null && (Permissions & (permissions | (long)operation)) == (permissions | (long)operation)
        && ValidFrom <= from && (ValidUntil is null || until is not null && ValidUntil >= until);
}
