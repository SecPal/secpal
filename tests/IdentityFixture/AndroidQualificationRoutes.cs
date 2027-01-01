// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static partial class PersonalDocumentFixture
{
    // Exercise the mapped delegates after the OAuth filter. Supply only its
    // session feature; the production TenantStore still verifies all bindings.
    private sealed class QualificationRoutes : IAsyncDisposable
    {
        private readonly WebApplication app;
        private readonly RouteEndpoint[] routes;
        private sealed class Body : IHttpRequestBodyDetectionFeature { public bool CanHaveBody => true; }

        internal QualificationRoutes(TenantStore tenants, PersonalDocuments? documents)
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(tenants);
            app = builder.Build();
            AndroidQualifications.Map(app.MapGroup("/api/work/android"), documents);
            routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(s => s.Endpoints).OfType<RouteEndpoint>().ToArray();
        }

        public ValueTask DisposeAsync() => app.DisposeAsync();

        internal async Task<byte[]> SendAsync(ManagedSession session, Guid endpoint, Guid membership, string path,
            int status, object? body = null, Guid? employee = null, Guid? qualification = null,
            Guid? requestId = null, int offset = 0)
        {
            var http = new DefaultHttpContext { RequestServices = app.Services };
            http.Features.Set(new WorkOAuth.AndroidWorkSession(session, new(endpoint, null!)));
            http.Request.Method = body is null ? "GET" : "POST";
            http.Request.RouteValues["membership"] = membership.ToString();
            if (employee.HasValue)
            {
                http.Request.RouteValues["employee"] = employee.ToString();
                http.Request.RouteValues["qualification"] = qualification.ToString();
                path += "/{employee:guid}/{qualification:guid}";
            }
            if (requestId.HasValue)
            {
                http.Request.RouteValues["requestId"] = requestId.ToString();
                path += "/{requestId:guid}/withdraw";
            }
            if (body is not null)
            {
                var data = JsonSerializer.SerializeToUtf8Bytes(body, JsonSerializerOptions.Web);
                http.Features.Set<IHttpRequestBodyDetectionFeature>(new Body());
                http.Request.Body = new MemoryStream(data);
                http.Request.ContentType = "application/json";
                http.Request.ContentLength = data.Length;
            }
            else http.Request.QueryString = new("?offset=" + offset);
            using var output = new MemoryStream();
            http.Response.Body = output;
            var route = routes.Single(r => r.RoutePattern.RawText?.TrimEnd('/') == "/api/work/android/tenants/{membership:guid}/" + path &&
                r.Metadata.GetMetadata<IHttpMethodMetadata>()!.HttpMethods.Contains(http.Request.Method));
            await route.RequestDelegate!(http);
            Check(http.Response.StatusCode == status && http.Response.Headers.CacheControl == "no-store",
                $"{path}: expected {status}, got {http.Response.StatusCode}");
            return output.ToArray();
        }
    }

    private static async Task AndroidUseAsync(NpgsqlConnection db, UseWork work, DocumentCase target, Guid view,
        HttpClient client, string confirmation, Send post, string pageFile)
    {
        const string path = "qualification-use";
        await using var routes = new QualificationRoutes(work.Tenants, work.Documents);
        Task<byte[]> SendAsync(int expected, QualificationUseDecision? change = null) =>
            routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, expected, change, work.Employee, work.Qualification);
        async Task<QualificationUseOption> ReadAsync() =>
            JsonSerializer.Deserialize<QualificationUseOption>(await SendAsync(200), JsonSerializerOptions.Web)!;
        // Remove the independent request right for the entire release cycle.
        await using var rights = db.Command("""
            UPDATE secpal.tenant_role SET permissions = permissions & ~4096::bigint
            WHERE tenant_id = $1 AND name = 'Requests'
            """, target.Tenant);
        Check(await rights.ExecuteNonQueryAsync() == 1, "remove request right");
        var intake = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, "qualification-requests", 200);
        Check(JsonSerializer.Deserialize<AndroidIntakes>(intake, JsonSerializerOptions.Web)!.Choices.Length == 0,
            "release role does not imply request rights");
        AndroidIntake? chosen = null;
        for (var offset = 0; offset <= 10000; offset += 25)
        {
            var data = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 200, offset: offset);
            var page = JsonSerializer.Deserialize<AndroidIntakes>(data, JsonSerializerOptions.Web)!;
            chosen = page.Choices.SingleOrDefault(item => item.RequestId == target.Id);
            if (chosen is not null || !page.HasMore) break;
        }
        var option = await ReadAsync();
        Check(chosen?.Revision == option.Revision && option.RequestId == target.Id && option.PeriodId == target.Period &&
            option.PageCount == 2 && option.ViewId == view && !option.Released, "exact accepted two-page case");
        var grant = new QualificationUseDecision(view, option.Revision, true, true, true, false);
        await SendAsync(400, grant with { SourceChecked = false });
        await SendAsync(400, grant with { Words = false });
        await SendAsync(409, grant with { ViewId = Guid.NewGuid() });
        await routes.SendAsync(work.Staff, work.Endpoint, Guid.NewGuid(), path, 403, grant, work.Employee, work.Qualification);
        await routes.SendAsync(work.Staff, Guid.NewGuid(), work.Member, path, 401, grant, work.Employee, work.Qualification);
        // A manifest alone is not sufficient. A fault after selection must
        // not create a release. It must not prevent a later withdrawal either.
        async Task MissingPage(Func<Task> probe)
        {
            File.Move(pageFile, pageFile + ".missing");
            try { await probe(); }
            finally { File.Move(pageFile + ".missing", pageFile); }
        }
        await MissingPage(async () =>
        {
            await SendAsync(503);
            await SendAsync(503, grant);
        });
        Check(await ReadAsync() == option, "failed grant did not change authority");
        await SendAsync(204, grant);
        await SendAsync(409, grant);
        var selected = new Selection(target.Id, view, confirmation);
        var recognized = await Read(await post(selected.Page(1), proof: confirmation));
        Check(recognized.GetProperty("words")[0].GetProperty("text").GetString() == "Case", "issued document OCR");
        var hits = (await Read(await SearchAsync(post, "Case", selected))).GetProperty("hits");
        Check(hits.GetArrayLength() == 1 && hits[0].GetProperty("viewId").GetGuid() == view, "issued document search");
        using var pdf = await post(selected.Pdf, proof: confirmation);
        Check(pdf.IsSuccessStatusCode && (await pdf.Content.ReadAsByteArrayAsync()).AsSpan().StartsWith("%PDF-"u8),
            "issued document PDF");
        var current = await ReadAsync();
        Check(current.Released && current.Pdf && current.Revision != option.Revision, "explicit PDF");
        await MissingPage(() => SendAsync(204, new(view, current.Revision, false, false, false, true)));
        await SendAsync(409, grant);
        Check((await SearchAsync(post, "Case", selected)).StatusCode == HttpStatusCode.NotFound &&
            (await post(selected.Pdf, proof: confirmation)).StatusCode == HttpStatusCode.NotFound &&
            (await GetUseAsync(client, selected)).StatusCode == HttpStatusCode.NotFound, "revocation closes every route");
        rights.CommandText = "UPDATE secpal.tenant_role SET permissions = permissions | 4096 WHERE tenant_id = $1 AND name = 'Requests'";
        Check(await rights.ExecuteNonQueryAsync() == 1, "restore separate request authority");
        Console.WriteLine("Mapped Android selection, grant without intake permission, USER search, PDF and withdrawal passed.");
    }
}
#endif
