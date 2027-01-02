// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net.Mail;

namespace SecPal.Tenants;

internal sealed record EstablishmentSummary(Guid Id, string Name, string? Location, bool IsDefault);
internal sealed record EstablishmentInput(string Name, string? Location)
{
    internal EstablishmentInput? Normalize() => TenantProfile.Label(Name, 160) is { } name
        && PersonnelInput.Optional(Location, 120, out var location) ? new EstablishmentInput(name, location) : null;
}

internal sealed record PersonnelScope(Guid Id, string Name, long Permissions, int DutyPermissions, bool QualificationUse);
internal sealed record EmployeeInput(string Reference, string GivenName, string FamilyName, string? Email, string? Phone)
{
    internal EmployeeInput? Normalize() => TenantProfile.Label(Reference, 40) is { } reference
        && TenantProfile.Label(GivenName, 100) is { } given && TenantProfile.Label(FamilyName, 100) is { } family
        && PersonnelInput.Optional(Email, 254, out var email) && PersonnelInput.Optional(Phone, 40, out var phone)
        && (email is null || MailAddress.TryCreate(email, out var address) && address.Address == email)
        ? new EmployeeInput(reference, given, family, email, phone) : null;

    internal object[] Parameters() => [Reference, GivenName, FamilyName, PersonnelInput.Db(Email), PersonnelInput.Db(Phone)];
}

internal sealed record NewEmployee(EmployeeInput Employee, Guid EstablishmentId, DateOnly PlacementStartsOn);
internal sealed record EmployeeSummary(Guid Id, string Reference, string GivenName, string FamilyName,
    Guid EstablishmentId, string EstablishmentName, string? EmploymentState);
internal sealed record PersonnelDirectory(EmployeeSummary[] Employees, EstablishmentSummary[] Establishments,
    bool HasMore, int Offset, DateOnly BusinessDate);
internal sealed record EmployeeDetails(EmployeeSummary Summary, EmployeeInput Employee, long Permissions,
    PlacementSummary[]? Placements, EmploymentSummary[]? Employment, QualificationSummary[]? Qualifications,
    Guid? LinkedMembershipId, EstablishmentSummary[] TransferTargets, DateOnly BusinessDate);
internal sealed record TransferEmployee(Guid EstablishmentId, DateOnly StartsOn);
internal sealed record PlacementSummary(Guid Id, Guid EstablishmentId, string EstablishmentName, DateOnly StartsOn,
    DateOnly? EndsBefore);
internal sealed record EmploymentInput(DateOnly StartsOn, DateOnly? EndsBefore, EmploymentTermsInput Terms);
internal sealed record EmploymentEnd(DateOnly EndsBefore);
internal sealed record EmploymentTermsInput(DateOnly EffectiveOn, string Position, string WorkingTimeBasis, int? WeeklyMinutes)
{
    internal EmploymentTermsInput? Normalize() => PersonnelInput.IsDate(EffectiveOn)
        && TenantProfile.Label(Position, 120) is { } position
        && (WorkingTimeBasis == "fixed_weekly" && WeeklyMinutes is >= 1 and <= 10080
            || WorkingTimeBasis == "variable" && WeeklyMinutes is null)
        ? this with { Position = position } : null;
}

internal sealed record EmploymentSummary(Guid Id, DateOnly StartsOn, DateOnly? EndsBefore, string State,
    bool PersonalAccess, DateOnly? PersonalAccessUntil, DateOnly? ApplicableTermsOn, EmploymentTermsVersion[] Terms);
internal sealed record EmploymentTermsVersion(DateOnly EffectiveOn, string Position, string WorkingTimeBasis,
    int? WeeklyMinutes, DateTime ConfirmedAt);
internal sealed record PersonalEmployment(string LegalName, string PersonnelReference, DateOnly StartsOn,
    DateOnly? EndsBefore, DateOnly? PersonalAccessUntil, PersonalEmploymentTerms[] Terms);
internal sealed record PersonalEmploymentTerms(DateOnly EffectiveOn, string Position, string WorkingTimeBasis, int? WeeklyMinutes);
internal sealed record LinkEmployee(Guid? MembershipId);
internal sealed record PersonalEmploymentAccess(bool Enabled, DateOnly? Until);
internal sealed record PersonalEmploymentPolicy(int Months);
internal sealed record AssignmentEmploymentOption(Guid Id, string PersonnelReference, DateOnly StartsOn, DateOnly? EndsBefore);
internal sealed record QualificationInput(string Title, string? Issuer, string? EvidenceReference, DateOnly? AttainedOn,
    DateOnly? ValidThrough)
{
    internal QualificationInput? Normalize() => TenantProfile.Label(Title, 120) is { } title
        && PersonnelInput.Optional(Issuer, 120, out var issuer)
        && PersonnelInput.Optional(EvidenceReference, 160, out var evidence)
        && PersonnelInput.IsDate(AttainedOn) && PersonnelInput.IsDate(ValidThrough)
        && (AttainedOn is null || ValidThrough is null || AttainedOn <= ValidThrough)
        ? new QualificationInput(title, issuer, evidence, AttainedOn, ValidThrough) : null;
}

internal sealed record QualificationEvidence(string EvidenceReference);
internal sealed record QualificationVerification(Guid EvidenceVersion);
internal sealed record QualificationIntake(Guid PeriodId, string Revision, Guid? RequestId, DateTime? DeleteAt);
internal sealed record QualificationRequest(string Revision, DateTime DeleteAt);
internal sealed record QualificationWithdrawal(string Revision);
internal sealed record QualificationSummary(Guid Id, QualificationInput Qualification, string State, Guid EvidenceVersion,
    DateTime? VerifiedAt, string? VerifiedBy, DateTime? InvalidatedAt, string? InvalidatedBy, QualificationIntake? Intake);

internal static class PersonnelInput
{
    internal static bool IsDate(DateOnly? date) => date is null or { Year: >= 1900 and <= 9997 };
    internal static object Db(object? value) => value ?? DBNull.Value;

    internal static bool Optional(string? value, int limit, out string? normalized)
    {
        normalized = TenantProfile.Label(value, limit);
        return normalized is not null || string.IsNullOrWhiteSpace(value);
    }
}
