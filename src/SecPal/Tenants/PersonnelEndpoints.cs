// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Microsoft.AspNetCore.Mvc;
using SecPal.Identity;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Tenants;

internal static partial class TenantEndpoints
{
    private static void MapPersonalEmployment(RouteGroupBuilder personal)
    {
        personal.MapGet("/employment", async (HttpContext http, [FromServices] TenantStore tenants) =>
            ReadManagedSession(http) is { } session
                ? Results.Ok(await tenants.PersonalEmploymentAsync(session, http.RequestAborted)) : Results.Unauthorized())
            .Produces<PersonalEmployment[]>();
    }

    private static void MapPersonnel(RouteGroupBuilder work, RouteGroupBuilder writes)
    {
        work.MapGet("/organization", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, null, false, scope => scope.ListEstablishmentsAsync()))
            .Produces<EstablishmentSummary[]>();
        writes.MapPost("/organization", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            EstablishmentInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, TenantPermission.ManageOrganization, true,
                    scope => scope.SaveEstablishmentAsync(null, normalized)) : BadInput()).Produces(204);
        writes.MapPost("/organization/{unit:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid unit, EstablishmentInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, null, true, scope => scope.SaveEstablishmentAsync(unit, normalized))
                : BadInput()).Produces(204);
        work.MapGet("/personnel", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            string? search, Guid? establishment, string? state, int? offset) =>
            PersonnelInput.Optional(search, 120, out var query) && (offset ?? 0) is >= 0 and <= 1000000
                && state is null or "none" or "planned" or "current" or "completed"
                ? Run(http, store, membershipId, null, false,
                    scope => scope.ListEmployeesAsync(query ?? "", establishment, state, offset ?? 0)) : BadInput())
            .Produces<PersonnelDirectory>();
        work.MapGet("/personnel/{employee:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee) => Run(http, store, membershipId, null, false, scope => scope.EmployeeAsync(employee)))
            .Produces<EmployeeDetails>();
        writes.MapPost("/personnel", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            NewEmployee request) => request.Employee?.Normalize() is { } input && PersonnelInput.IsDate(request.PlacementStartsOn)
                ? Run(http, store, membershipId, TenantPermission.ManagePersonnel, true,
                    scope => scope.CreateEmployeeAsync(request, input)) : BadInput()).Produces<TenantReference>(201);
        writes.MapPost("/personnel/{employee:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, EmployeeInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, null, true, scope => scope.UpdateEmployeeAsync(employee, normalized)) : BadInput())
            .Produces(204);
        writes.MapPost("/personnel/{employee:guid}/transfer", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, TransferEmployee request) => PersonnelInput.IsDate(request.StartsOn)
                ? Run(http, store, membershipId, null, true, scope => scope.TransferAsync(employee, request)) : BadInput()).Produces(204);
        writes.MapPost("/personnel/{employee:guid}/membership", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, LinkEmployee request) =>
            Run(http, store, membershipId, TenantPermission.LinkPersonnel, true, scope => scope.SaveEmployeeLinkAsync(employee, request)))
            .Produces(204);
        MapEmployment(work, writes);
        MapQualifications(writes);
    }

    private static void MapEmployment(RouteGroupBuilder work, RouteGroupBuilder writes)
    {
        work.MapGet("/personnel-policy", (HttpContext http, [FromServices] TenantStore store, Guid membershipId) =>
            Run(http, store, membershipId, TenantPermission.ManagePersonalAccess, true, scope => scope.PersonalPolicyAsync()))
            .Produces<PersonalEmploymentPolicy>();
        writes.MapPost("/personnel-policy", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            PersonalEmploymentPolicy request) => request.Months >= 0
                ? Run(http, store, membershipId, TenantPermission.ManagePersonalAccess, true, scope => scope.SetPersonalPolicyAsync(request))
                : BadInput()).Produces(204);
        work.MapGet("/assignments/employment/{target:guid}", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid target) => Run(http, store, membershipId, TenantPermission.ManageAssignments, true,
                scope => scope.AssignmentEmploymentAsync(target))).Produces<AssignmentEmploymentOption[]>();
        writes.MapPost("/personnel/{employee:guid}/employment", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, EmploymentInput request) => request.Terms?.Normalize() is { } terms && terms.EffectiveOn == request.StartsOn
                && PersonnelInput.IsDate(request.EndsBefore) && (request.EndsBefore is null || request.EndsBefore > request.StartsOn)
                ? Run(http, store, membershipId, null, true, scope => scope.AddEmploymentAsync(employee, request, terms))
                : BadInput()).Produces<TenantReference>(201);
        writes.MapPost("/personnel/{employee:guid}/employment/{period:guid}/terms", (HttpContext http,
            [FromServices] TenantStore store, Guid membershipId, Guid employee, Guid period, EmploymentTermsInput request) =>
            request.Normalize() is { } terms
                ? Run(http, store, membershipId, null, true, scope => scope.ConfirmTermsAsync(employee, period, terms)) : BadInput())
            .Produces(204);
        writes.MapPost("/personnel/{employee:guid}/employment/{period:guid}/end", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid employee, Guid period, EmploymentEnd request) => PersonnelInput.IsDate(request.EndsBefore)
                ? Run(http, store, membershipId, null, true, scope => scope.EndEmploymentAsync(employee, period, request)) : BadInput())
            .Produces(204);
        writes.MapPost("/personnel/{employee:guid}/employment/{period:guid}/personal-access", (HttpContext http,
            [FromServices] TenantStore store, Guid membershipId, Guid employee, Guid period, PersonalEmploymentAccess request) =>
            PersonnelInput.IsDate(request.Until) && (request.Enabled || request.Until is null)
                ? Run(http, store, membershipId, TenantPermission.ManagePersonalAccess, true,
                    scope => scope.SavePersonalAccessAsync(employee, period, request)) : BadInput()).Produces(204);
    }

    private static void MapQualifications(RouteGroupBuilder writes)
    {
        writes.MapPost("/personnel/{employee:guid}/qualifications", (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, QualificationInput input) => input.Normalize() is { } normalized
                ? Run(http, store, membershipId, null, true, scope => scope.AddQualificationAsync(employee, normalized)) : BadInput())
            .Produces(204);
        const string intake = "/personnel/{employee:guid}/qualifications/{qualification:guid}/requests";
        writes.MapPost(intake, (HttpContext http, [FromServices] TenantStore store, Guid membershipId,
            Guid employee, Guid qualification, QualificationRequest request) =>
            request.Revision is { Length: 64 } && request.DeleteAt is { Year: <= 9997, Kind: DateTimeKind.Utc }
                ? Run(http, store, membershipId, null, true, scope => scope.ChangeQualificationIntakeAsync(
                    employee, qualification, request.Revision, request.DeleteAt, null)) : BadInput())
            .Produces<TenantReference>(201).Produces(409);
        writes.MapPost(intake + "/{requestId:guid}/withdraw", (HttpContext http, [FromServices] TenantStore store,
            Guid membershipId, Guid employee, Guid qualification, Guid requestId, QualificationWithdrawal request) =>
            request.Revision is { Length: 64 }
                ? Run(http, store, membershipId, null, true, scope => scope.ChangeQualificationIntakeAsync(
                    employee, qualification, request.Revision, null, requestId)) : BadInput())
            .Produces(204).Produces(409);
        writes.MapPost("/personnel/{employee:guid}/qualifications/{qualification:guid}/evidence", (HttpContext http,
            [FromServices] TenantStore store, Guid membershipId, Guid employee, Guid qualification, QualificationEvidence input) =>
            TenantProfile.Label(input.EvidenceReference, 160) is { } reference
                ? Run(http, store, membershipId, null, true, scope => scope.AddQualificationEvidenceAsync(employee, qualification, reference))
                : BadInput()).Produces(204);
        writes.MapPost("/personnel/{employee:guid}/qualifications/{qualification:guid}/verify", (HttpContext http,
            [FromServices] TenantStore store, Guid membershipId, Guid employee, Guid qualification, QualificationVerification request) =>
            request.EvidenceVersion != Guid.Empty
                ? Run(http, store, membershipId, null, true, scope => scope.ReviewQualificationAsync(employee, qualification, request.EvidenceVersion))
                : BadInput()).Produces(204).Produces(409);
        writes.MapPost("/personnel/{employee:guid}/qualifications/{qualification:guid}/invalidate", (HttpContext http,
            [FromServices] TenantStore store, Guid membershipId, Guid employee, Guid qualification) =>
            Run(http, store, membershipId, null, true, scope => scope.ReviewQualificationAsync(employee, qualification, null))).Produces(204);
    }

    private static Task<IResult> BadInput() => Task.FromResult(Results.BadRequest());
}
