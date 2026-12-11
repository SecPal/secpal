// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.Mvc;

namespace SecPal.Tenants;

internal static partial class TenantEndpoints
{
    private static void MapOperations(RouteGroupBuilder work, RouteGroupBuilder writes)
    {
        work.MapGet("/customers", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            string? search, bool? includeInactive, int? offset) => SearchInput(search, offset, out var query)
                ? Run(http, store, membershipId, TenantPermission.ReadCustomers, false,
                    scope => scope.CustomersAsync(query, includeInactive ?? false, offset ?? 0)) : BadInput())
            .Produces<CustomerDirectory>();
        work.MapGet("/customers/{customer:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid customer) => Run(http, store, membershipId, TenantPermission.ReadCustomers, false, scope => scope.CustomerAsync(customer)))
            .Produces<CustomerDetails>();
        writes.MapPost("/customers", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, CustomerInput input) =>
            input.Normalize() is { } normalized ? Run(http, store, membershipId, TenantPermission.ManageCustomers, true,
                scope => scope.SaveCustomerAsync(null, normalized)) : BadInput()).Produces<TenantReference>(201);
        writes.MapPost("/customers/{customer:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid customer, CustomerInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, TenantPermission.ManageCustomers, true, scope => scope.SaveCustomerAsync(customer, normalized))
                : BadInput()).Produces(204);
        writes.MapPost("/customers/{customer:guid}/deactivate", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid customer) => Run(http, store, membershipId, TenantPermission.ManageCustomers, true,
                scope => scope.DeactivateCustomerAsync(customer))).Produces(204);

        work.MapGet("/sites", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, string? search,
            Guid? customer, Guid? establishment, string? state, int? offset) =>
            SearchInput(search, offset, out var query) && state is null or "active" or "inactive"
                ? Run(http, store, membershipId, null, false,
                    scope => scope.SitesAsync(query, customer, establishment, state, offset ?? 0)) : BadInput()).Produces<SiteDirectory>();
        work.MapGet("/sites/setup", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ManageSites, true, scope => scope.SiteSetupOptionsAsync()))
            .Produces<SiteSetupOptions>();
        work.MapGet("/sites/{site:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
            Run(http, store, membershipId, null, false, scope => scope.SiteAsync(site))).Produces<SiteDetails>();
        writes.MapPost("/sites", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, NewSite input) =>
            input.Site?.Normalize() is { } normalized && PersonnelInput.IsDate(input.StartsOn)
                && (input.EstablishmentId.HasValue || !input.StartsOn.HasValue && !input.EstablishmentAccess)
                ? Run(http, store, membershipId, TenantPermission.ManageSites, true, scope => scope.CreateSiteAsync(input, normalized))
                : BadInput()).Produces<TenantReference>(201);
        writes.MapPost("/sites/{site:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site, SiteInput input) =>
            input.Normalize() is { } normalized
                ? Run(http, store, membershipId, null, true, scope => scope.SaveSiteAsync(site, normalized)) : BadInput()).Produces(204);
        writes.MapPost("/sites/{site:guid}/deactivate", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, Guid site) =>
            Run(http, store, membershipId, TenantPermission.ManageSites, true, scope => scope.DeactivateSiteAsync(site))).Produces(204);

        MapOperationalAssignments(work, writes);
        MapOperationalActivities(work, writes);
    }

    private static void MapOperationalAssignments(RouteGroupBuilder work, RouteGroupBuilder writes)
    {
        work.MapGet("/sites/{site:guid}/responsibility-options", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid site) => Run(http, store, membershipId, TenantPermission.ManageOperationalAssignments, true,
                scope => scope.SiteResponsibilityOptionsAsync(site))).Produces<SiteResponsibilityOptions>();
        writes.MapPost("/sites/{site:guid}/establishment", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid site, OperationalTarget input) => PersonnelInput.IsDate(input.StartsOn)
                ? Run(http, store, membershipId, TenantPermission.ManageOperationalAssignments, true,
                    scope => scope.ChangeSiteEstablishmentAsync(site, input)) : BadInput()).Produces(204);
        writes.MapPost("/sites/{site:guid}/establishment/access/withdraw", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site) => Run(http, store, membershipId, TenantPermission.ManageAssignments, true,
                scope => scope.WithdrawSiteEstablishmentAccessAsync(site))).Produces(204);
        writes.MapPost("/sites/{site:guid}/responsibility", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid site, OperationalTarget input) => PersonnelInput.IsDate(input.StartsOn)
                ? Run(http, store, membershipId, TenantPermission.ManageOperationalAssignments, true,
                    scope => scope.ChangeSiteResponsibilityAsync(site, input)) : BadInput()).Produces(204);
        work.MapGet("/personnel/{employee:guid}/home-site", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee) => Run(http, store, membershipId, TenantPermission.ManageOperationalAssignments, true,
                scope => scope.EmployeeHomeSitesAsync(employee))).Produces<EmployeeHomeSites>();
        writes.MapPost("/personnel/{employee:guid}/home-site", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, OperationalTarget input) => PersonnelInput.IsDate(input.StartsOn)
                ? Run(http, store, membershipId, TenantPermission.ManageOperationalAssignments, true,
                    scope => scope.ChangeEmployeeHomeSiteAsync(employee, input)) : BadInput()).Produces(204);
    }

    private static void MapOperationalActivities(RouteGroupBuilder work, RouteGroupBuilder writes)
    {
        work.MapGet("/activities", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            string? search, bool? includeInactive, int? offset) => SearchInput(search, offset, out var query)
                ? Run(http, store, membershipId, TenantPermission.ReadActivities, false,
                    scope => scope.ActivitiesAsync(query, includeInactive ?? false, offset ?? 0)) : BadInput()).Produces<ActivityDirectory>();
        writes.MapPost("/activities", (HttpContext http, [FromServices] TenantStore store, Guid membershipId, ActivityInput input) =>
            input.Normalize() is { } normalized ? Run(http, store, membershipId, TenantPermission.ManageActivities, true,
                scope => scope.SaveActivityAsync(null, normalized)) : BadInput()).Produces(204);
        writes.MapPost("/activities/{activity:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid activity, ActivityInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, TenantPermission.ManageActivities, true, scope => scope.SaveActivityAsync(activity, normalized))
                : BadInput()).Produces(204);
        writes.MapPost("/activities/{activity:guid}/deactivate", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid activity) => Run(http, store, membershipId, TenantPermission.ManageActivities, true,
                scope => scope.DeactivateActivityAsync(activity))).Produces(204);
        writes.MapPost("/sites/{site:guid}/activities/{activity:guid}", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid site, Guid activity, SetSiteActivity input) => Run(http, store, membershipId, null, true,
                scope => scope.SetSiteActivityAsync(site, activity, input.Available))).Produces(204);
    }

    private static bool SearchInput(string? search, int? offset, out string query)
    {
        var valid = PersonnelInput.Optional(search, 120, out var normalized) && (offset ?? 0) is >= 0 and <= 1000000;
        query = normalized ?? "";
        return valid;
    }
}
