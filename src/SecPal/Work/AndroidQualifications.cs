// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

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
    internal static void Map(RouteGroupBuilder api, bool documentsEnabled)
    {
        var group = api.MapGroup("/tenants/{membership:guid}/qualification-requests").ExcludeFromDescription();
        group.AddEndpointFilter((invocation, next) =>
        {
            invocation.HttpContext.Response.Headers.CacheControl = "no-store";
            return next(invocation);
        });
        group.MapGet("", (HttpContext http, TenantStore tenants, Guid membership, int? offset) =>
            offset is < 0 or > 10000 ? Task.FromResult(Results.BadRequest()) :
                Run(http, tenants, membership, work => work.AndroidIntakesAsync(offset ?? 0)));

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

        Task<IResult> Run(HttpContext http, TenantStore tenants, Guid membership, Func<TenantWork, Task<IResult>> operation)
        {
            if (!documentsEnabled) return Task.FromResult(Results.StatusCode(StatusCodes.Status503ServiceUnavailable));
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return RunAsync(tenants, current.Session, current.Endpoint.Id, membership, operation, http.RequestAborted);
        }
    }
#endif
}
