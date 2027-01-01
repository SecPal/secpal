// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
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
        use.MapGet("", (HttpContext http, TenantStore tenants, Guid membership, int? offset) =>
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return offset is < 0 or > 10000 ? Task.FromResult(Results.BadRequest()) :
                documents!.QualificationUsesAsync(tenants, current.Session, current.Endpoint.Id, membership,
                    offset ?? 0, http.RequestAborted);
        });
        use.MapGet(target, (HttpContext http, TenantStore tenants, Guid membership, Guid employee, Guid qualification) =>
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return documents!.QualificationUseAsync(tenants, current.Session, current.Endpoint.Id, membership,
                employee, qualification, http.RequestAborted);
        });
        use.MapPost(target, (HttpContext http, TenantStore tenants, Guid membership, Guid employee, Guid qualification,
            QualificationUseDecision decision) =>
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return decision.Revision is { Length: 64 } && decision.ViewId != Guid.Empty
                ? documents!.ChangeQualificationUseAsync(tenants, current.Session, current.Endpoint.Id, membership,
                    employee, qualification, decision, http.RequestAborted)
                : Task.FromResult(Results.BadRequest());
        });

        static Task<IResult> Run(HttpContext http, TenantStore tenants, Guid membership, Func<TenantWork, Task<IResult>> operation)
        {
            var current = http.Features.Get<WorkOAuth.AndroidWorkSession>()!;
            return RunAsync(tenants, current.Session, current.Endpoint.Id, membership, operation, http.RequestAborted);
        }
    }
#endif
}
