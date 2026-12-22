// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net.Mail;
using System.Text.Json.Serialization;

namespace SecPal.Tenants;

internal sealed record OperationsAddress(string Street, string PostalCode, string City, string Country)
{
    internal OperationsAddress? Normalize() => TenantProfile.Label(Street, 160) is { } street
        && TenantProfile.Label(PostalCode, 24) is { } postal && TenantProfile.Label(City, 120) is { } city
        && Country?.Trim().ToUpperInvariant() is { Length: 2 } country
        && country.All(letter => letter is >= 'A' and <= 'Z')
        ? new OperationsAddress(street, postal, city, country) : null;

    internal object[] Parameters() => [Street, PostalCode, City, Country];
}

internal sealed record CustomerInput(string Reference, string LegalName, string? TradingName, OperationsAddress Address,
    string? ContactName, string? Email, string? Phone, bool SameContractingParty = false)
{
    internal CustomerInput? Normalize() => TenantProfile.Label(Reference, 40) is { } reference
        && TenantProfile.Label(LegalName, 160) is { } legalName && Address?.Normalize() is { } address
        && PersonnelInput.Optional(TradingName, 160, out var tradingName)
        && PersonnelInput.Optional(ContactName, 120, out var contact)
        && PersonnelInput.Optional(Email, 254, out var email) && PersonnelInput.Optional(Phone, 40, out var phone)
        && (email is null || MailAddress.TryCreate(email, out var parsed) && parsed.Address == email)
        ? new CustomerInput(reference, legalName, tradingName, address, contact, email, phone, SameContractingParty) : null;
}

internal sealed record CustomerOption(Guid Id, string Reference, string LegalName, bool Active);
internal sealed record CustomerDetails(Guid Id, CustomerInput Customer, bool Active);
internal sealed record CustomerDirectory(CustomerOption[] Customers, bool HasMore);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record SiteInput(string Reference, string Name, string? Location, OperationsAddress Address)
{
    internal SiteInput? Normalize() => TenantProfile.Label(Reference, 40) is { } reference
        && TenantProfile.Label(Name, 160) is { } name && Address?.Normalize() is { } address
        && PersonnelInput.Optional(Location, 120, out var location)
        ? new SiteInput(reference, name, location, address) : null;
}

internal sealed record NewSite(Guid CustomerId, SiteInput Site, Guid? EstablishmentId, DateOnly? StartsOn, bool EstablishmentAccess);
internal sealed record SiteOption(Guid Id, string Reference, string Name, bool Active);
internal sealed record SiteSummary(Guid Id, string Reference, string Name, string City, string CustomerName, bool Active,
    Guid? EstablishmentId, string? EstablishmentName);
internal sealed record OperationsEstablishmentOption(Guid Id, string Name);
internal sealed record SiteDirectory(SiteSummary[] Sites, OperationsEstablishmentOption[] Establishments, bool HasMore, DateOnly BusinessDate);
internal sealed record SiteDetails(SiteSummary Summary, Guid? CustomerId, SiteInput Site, long Permissions, int DutyPermissions,
    SiteActivity[] Activities, OperationalHistory[] Establishments, OperationalHistory[] Responsibilities, DateOnly BusinessDate,
    bool CanWithdrawEstablishmentAccess);
internal sealed record SiteSetupOptions(CustomerOption[] Customers, OperationsEstablishmentOption[] Establishments);

internal sealed record ActivityInput(string Reference, string Name, string? Description)
{
    internal ActivityInput? Normalize() => TenantProfile.Label(Reference, 40) is { } reference
        && TenantProfile.Label(Name, 120) is { } name && PersonnelInput.Optional(Description, 400, out var description)
        ? new ActivityInput(reference, name, description) : null;
}

internal sealed record ActivityRecord(Guid Id, ActivityInput Activity, bool Active);
internal sealed record ActivityDirectory(ActivityRecord[] Activities, bool HasMore);
internal sealed record SiteActivity(Guid Id, Guid ActivityId, string Reference, string Name, DateTime EnabledAt, DateTime? DisabledAt);
internal sealed record SetSiteActivity(bool Available);
internal sealed record OperationalTarget(Guid? TargetId, DateOnly StartsOn);
internal sealed record OperationalHistory(Guid TargetId, string Name, DateOnly StartsOn, DateOnly? EndsBefore);
internal sealed record SiteResponsibilityMember(Guid Id, string DisplayName);
internal sealed record SiteResponsibilityOptions(OperationsEstablishmentOption[] Establishments, SiteResponsibilityMember[] Memberships);
internal sealed record EmployeeHomeSites(OperationalHistory[] History, SiteOption[] Sites, DateOnly BusinessDate);
