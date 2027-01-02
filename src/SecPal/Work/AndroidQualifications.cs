// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal static class AndroidQualifications
{
    internal static Task<IResult> RunAsync(TenantStore tenants, ManagedSession session, Guid endpoint, Guid membership,
        Func<TenantWork, Task<IResult>> operation, CancellationToken token) =>
        tenants.WorkAsync(session, membership, null, requireHardware: true, operation, token, endpoint);

#if SECPAL_ANDROID_WORK_QUALIFICATION
    // Always below WorkOAuth's certificate-bound Android filter, never MapPersonnel.
    internal static void Map(RouteGroupBuilder api, PersonalDocuments? documents)
    {
        var personnel = api.MapGroup("/tenants/{membership:guid}").ExcludeFromDescription();
        personnel.AddEndpointFilter((invocation, next) =>
        {
            invocation.HttpContext.Response.Headers.CacheControl = "no-store";
            return next(invocation);
        });
        var group = personnel.MapGroup("/qualification-requests");
        group.MapGet("", (HttpContext http, TenantStore tenants, Guid membership, string? cursor) =>
            Intakes(http, tenants, membership, cursor));
        group.MapPost("", (HttpContext http, TenantStore tenants, Guid membership, QualificationFilter filter) =>
            Intakes(http, tenants, membership, filter.Cursor, filter));

        static Task<IResult> Intakes(HttpContext http, TenantStore tenants, Guid membership, string? cursor,
            QualificationFilter? filter = null) =>
            Page(http, membership, false, cursor, filter) is { } page
                ? Run(http, tenants, membership, work => work.AndroidIntakesAsync(page))
                : Task.FromResult(Results.BadRequest());

        const string target = "/{employee:guid}/{qualification:guid}";
        group.MapPost(target, (HttpContext http, TenantStore tenants, Guid membership, Guid employee,
            Guid qualification, QualificationRequest request) =>
            request.Revision is { Length: 64 } && request.DeleteAt is { Year: <= 9997, Kind: DateTimeKind.Utc }
                ? Run(http, tenants, membership, work => work.ChangeQualificationIntakeAsync(employee,
                    qualification, request.Revision, request.DeleteAt, null))
                : Task.FromResult(Results.BadRequest()));
        group.MapPost(target + "/{requestId:guid}/withdraw", (HttpContext http, TenantStore tenants, Guid membership,
            Guid employee, Guid qualification, Guid requestId, QualificationWithdrawal request) =>
            request.Revision is { Length: 64 }
                ? Run(http, tenants, membership, work => work.ChangeQualificationIntakeAsync(employee,
                    qualification, request.Revision, null, requestId))
                : Task.FromResult(Results.BadRequest()));

        // Only the process serving USER output owns the document gate and vault.
        // Never start a second owner or enter WorkAsync before taking that gate.
        var use = personnel.MapGroup("/qualification-use");
        use.AddEndpointFilter(async (invocation, next) =>
        {
            if (documents is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            try { return await next(invocation); }
            catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException
                or OperationCanceledException or InvalidDataException or JsonException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        use.MapGet("", (HttpContext http, TenantStore tenants, Guid membership, string? cursor) =>
            Uses(http, tenants, membership, cursor));
        use.MapPost("", (HttpContext http, TenantStore tenants, Guid membership, QualificationFilter filter) =>
            Uses(http, tenants, membership, filter.Cursor, filter));

        Task<IResult> Uses(HttpContext http, TenantStore tenants, Guid membership, string? cursor,
            QualificationFilter? filter = null)
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return Page(http, membership, true, cursor, filter) is { } page
                ? documents!.QualificationUsesAsync(tenants, current.Session, current.Endpoint.Id, membership,
                    page, http.RequestAborted)
                : Task.FromResult(Results.BadRequest());
        }

        const string requestTarget = target + "/{requestId:guid}";
        use.MapGet(requestTarget, (HttpContext http, TenantStore tenants, Guid membership, Guid employee,
            Guid qualification, Guid requestId) =>
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return documents!.QualificationUseAsync(tenants, current.Session, current.Endpoint.Id, membership,
                employee, qualification, requestId, http.RequestAborted);
        });
        use.MapPost(requestTarget, (HttpContext http, TenantStore tenants, Guid membership, Guid employee,
            Guid qualification, Guid requestId, QualificationUseDecision decision) =>
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return decision.Revision is { Length: 64 } && decision.ViewId != Guid.Empty
                ? documents!.ChangeQualificationUseAsync(tenants, current.Session, current.Endpoint.Id, membership,
                    employee, qualification, requestId, decision, http.RequestAborted)
                : Task.FromResult(Results.BadRequest());
        });

        static QualificationPage? Page(HttpContext http, Guid membership, bool use, string? cursor, QualificationFilter? filter)
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return QualificationPage.Open(http.RequestServices.GetRequiredService<IDataProtectionProvider>(),
                current.Session, current.Endpoint.Id, membership, use, cursor, filter);
        }

        static Task<IResult> Run(HttpContext http, TenantStore tenants, Guid membership, Func<TenantWork, Task<IResult>> operation)
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return RunAsync(tenants, current.Session, current.Endpoint.Id, membership, operation, http.RequestAborted);
        }
    }
#endif
}
