// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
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

        internal QualificationRoutes(TenantStore tenants, PersonalDocuments? documents, IServiceProvider? authority = null)
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(tenants);
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            if (authority is not null)
            {
                builder.Services.AddSingleton(authority.GetRequiredService<TenantHardware>());
                builder.Services.AddSingleton(authority.GetRequiredService<SessionStore>());
            }
            app = builder.Build();
            var api = app.MapGroup("/api/work/android");
            AndroidQualifications.Map(api, documents);
            if (authority is not null) WorkMandates.MapAndroid(api);
            routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(s => s.Endpoints).OfType<RouteEndpoint>().ToArray();
        }

        public ValueTask DisposeAsync() => app.DisposeAsync();

        internal async Task<byte[]> SendAsync(ManagedSession session, Guid endpoint, Guid membership, string path,
            int status, object? body = null, Guid? employee = null, Guid? qualification = null,
            Guid? requestId = null, string? cursor = null)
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
                path += path.StartsWith("qualification-use", StringComparison.Ordinal)
                    ? "/{requestId:guid}" : "/{requestId:guid}/withdraw";
            }
            if (body is not null)
            {
                var data = JsonSerializer.SerializeToUtf8Bytes(body, JsonSerializerOptions.Web);
                http.Features.Set<IHttpRequestBodyDetectionFeature>(new Body());
                http.Request.Body = new MemoryStream(data);
                http.Request.ContentType = "application/json";
                http.Request.ContentLength = data.Length;
            }
            else if (cursor is not null) http.Request.QueryString = QueryString.Create("cursor", cursor);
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

    private static async Task AndroidUseAsync(IServiceProvider services, NpgsqlConnection db, UseWork work, DocumentCase target, Guid view,
        HttpClient client, string confirmation, Send post, string pageFile)
    {
        const string path = "qualification-use";
        foreach (var directory in new[] { "qualification-requests", path })
        {
            using var denied = await client.PostAsJsonAsync($"/api/work/android/tenants/{work.Member}/{directory}",
                new { reference = "DOC", requestId = target.Id });
            Check(denied.StatusCode == HttpStatusCode.Unauthorized, "no cookie access to filtered Android directories");
        }
        await using var routes = new QualificationRoutes(work.Tenants, work.Documents);
        Task<byte[]> SendAsync(int expected, QualificationUseDecision? change = null, Guid? request = null) =>
            routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, expected, change, work.Employee,
                work.Qualification, request ?? target.Id);
        async Task<QualificationUseOption> ReadAsync() =>
            JsonSerializer.Deserialize<QualificationUseOption>(await SendAsync(200), JsonSerializerOptions.Web)!;
        // The same continuing link and unverified claim also had an open
        // request in a previous employment. Its deadline has not passed.
        await using var earlier = db.Command("""
            WITH previous AS (
                INSERT INTO secpal.employment_period (tenant_id, employee_id, employee_key, starts_on, ends_before,
                    personal_access, personal_access_months, personal_access_epoch)
                SELECT tenant_id, employee_id, employee_key, starts_on - 10, starts_on,
                    personal_access, personal_access_months, personal_access_epoch
                FROM secpal.employment_period WHERE id = $1 RETURNING id
            )
            INSERT INTO secpal.personal_document_request
                (tenant_id, employee_id, membership_id, link_id, period_id, tenant_epoch, identity_epoch, delete_at,
                 qualification_id, evidence_version, requested_by)
            SELECT tenant_id, employee_id, membership_id, link_id, previous.id, tenant_epoch, identity_epoch, delete_at,
                qualification_id, evidence_version, requested_by
            FROM secpal.personal_document_request, previous WHERE personal_document_request.id = $2 RETURNING id
            """, target.Period, target.Id);
        var previousId = (Guid)(await earlier.ExecuteScalarAsync())!;
        async Task<AndroidIntakes> RequestsAsync(string? position = null)
        {
            var bytes = await routes.SendAsync(work.Staff, work.Endpoint, work.Member,
                "qualification-requests", 200, cursor: position);
            return JsonSerializer.Deserialize<AndroidIntakes>(bytes, JsonSerializerOptions.Web)!;
        }
        // Hold off autoanalyze during the bulk insert and first HTTP reads.
        // This separate fixture transaction allows ordinary reads and writes.
        await using var owner = new NpgsqlConnection(
            File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!));
        await owner.OpenAsync();
        await using var statistics = await owner.BeginTransactionAsync();
        await using (var hold = owner.Command("""
            LOCK TABLE secpal.employee_qualification, secpal.personal_document_request IN SHARE UPDATE EXCLUSIVE MODE
            """))
            await hold.ExecuteNonQueryAsync();

        // Start with two full pages of authorized requests with no manifest.
        // Their IDs sort before every generated v4 request.
        await using var waiting = db.Command("""
            WITH claims AS (
                INSERT INTO secpal.employee_qualification (tenant_id, id, employee_id, title)
                SELECT tenant_id, lpad(to_hex(n),32,'0')::uuid, employee_id, 'Waiting'
                FROM secpal.personal_document_request, generate_series($2,$3) n WHERE id = $1
                RETURNING id, evidence_version
            )
            INSERT INTO secpal.personal_document_request
                (id, tenant_id, employee_id, membership_id, link_id, period_id, tenant_epoch, identity_epoch, delete_at,
                 qualification_id, evidence_version, requested_by)
            SELECT claims.id, tenant_id, employee_id, membership_id, link_id, period_id, tenant_epoch, identity_epoch, delete_at,
                claims.id, claims.evidence_version, requested_by
            FROM secpal.personal_document_request r, claims WHERE r.id = $1
            """, target.Id, 14001, 14050);
        Check(await waiting.ExecuteNonQueryAsync() == 50, "pending candidates");
        var firstRequests = await RequestsAsync();
        Check(firstRequests is { Choices.Length: 25, Next: not null } &&
            firstRequests.Choices.All(c => c.Title == "Waiting"), "first intake page");
        // Remove the independent request right for the entire release cycle.
        await using var rights = db.Command("""
            UPDATE secpal.tenant_role SET permissions = permissions & ~4096::bigint
            WHERE tenant_id = $1 AND name = 'Requests'
            """, target.Tenant);
        Check(await rights.ExecuteNonQueryAsync() == 1, "remove request right");
        Check(await RequestsAsync(firstRequests.Next) is { Choices.Length: 0, Next: null },
            "release role does not imply request rights even with a continuation");
        string? cursor = null;
        AndroidIntakes page;
        var empty = 0;
        do
        {
            var data = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 200, cursor: cursor);
            page = JsonSerializer.Deserialize<AndroidIntakes>(data, JsonSerializerOptions.Web)!;
            if (page.Choices.Length != 0) break;
            Check(++empty <= 2 && page.Next is { Length: > 0 and <= 256 } && page.Next != cursor &&
                JsonSerializer.Deserialize<JsonElement>(data).EnumerateObject().Count() == 2, "opaque empty page");
            cursor = page.Next;
            if (empty == 1)
            {
                // Add 560 earlier pages while the selection is open. The
                // continuation must still pass the empty intermediate page
                // and reach the accepted case beyond position 10,025.
                waiting.Parameters[1].Value = 1;
                waiting.Parameters[2].Value = 14000;
                Check(await waiting.ExecuteNonQueryAsync() == 14000, "earlier pending candidates");
            }
        } while (cursor is not null);
        Check(empty == 2 && page.Next is null && page.Choices.All(c => c.RequestId != previousId), "past the old cutoff");
        var chosen = page.Choices.Single(item => item.RequestId == target.Id);
        await routes.SendAsync(work.Staff, work.Endpoint, work.Member, "qualification-requests", 400, cursor: cursor);
        await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 400, cursor: cursor + "x");
        await routes.SendAsync(work.Staff, work.Endpoint, Guid.NewGuid(), path, 400, cursor: cursor);
        await routes.SendAsync(work.Staff, Guid.NewGuid(), work.Member, path, 400, cursor: cursor);
        await routes.SendAsync(new(work.Staff.AccountId, new byte[32]), work.Endpoint, work.Member, path, 400, cursor: cursor);
        await SendAsync(404, request: previousId);
        await SendAsync(404, request: Guid.NewGuid());
        var option = await ReadAsync();
        Check(chosen.Revision == option.Revision && option.RequestId == target.Id && option.PeriodId == target.Period &&
            option.PageCount == 2 && option.ViewId == view && !option.Released, "exact accepted two-page case");
        var grant = new QualificationUseDecision(view, option.Revision, true, true, true, false);
        await CheckUseRightsAsync(db, routes, work, target, grant, cursor);
        await SendAsync(404, grant, previousId);
        await SendAsync(400, grant with { SourceChecked = false });
        await SendAsync(400, grant with { Words = false });
        await SendAsync(409, grant with { ViewId = Guid.NewGuid() });
        await routes.SendAsync(work.Staff, work.Endpoint, Guid.NewGuid(), path, 403, grant, work.Employee, work.Qualification, target.Id);
        await routes.SendAsync(work.Staff, Guid.NewGuid(), work.Member, path, 401, grant, work.Employee, work.Qualification, target.Id);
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
        // Pin the USER decision once, including the negative checks after WORK withdrawal.
        var selected = await OpenAsync(client, new(target.Id, view, confirmation));
        var recognized = await Read(await post(selected.Page(1), proof: confirmation, binding: selected.Binding));
        Check(recognized.GetProperty("words")[0].GetProperty("text").GetString() == "Case", "issued document OCR");
        var hits = (await Read(await SearchAsync(post, "Case", selected))).GetProperty("hits");
        Check(hits.GetArrayLength() == 1 && hits[0].GetProperty("viewId").GetGuid() == view, "issued document search");
        using var pdf = await post(selected.Pdf, proof: confirmation, binding: selected.Binding);
        Check(pdf.IsSuccessStatusCode && (await pdf.Content.ReadAsByteArrayAsync()).AsSpan().StartsWith("%PDF-"u8),
            "issued document PDF");
        var current = await ReadAsync();
        Check(current.Released && current.Pdf && current.Revision != option.Revision, "explicit PDF");
        var revoke = new QualificationUseDecision(view, current.Revision, false, false, false, true);
        await CheckUseRightsAsync(db, routes, work, target, revoke, cursor);
        var again = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 200, cursor: cursor);
        Check(JsonSerializer.Deserialize<AndroidIntakes>(again, JsonSerializerOptions.Web)!.Choices
            .Single(item => item.RequestId == target.Id).Revision == current.Revision, "grant remains on last page");
        await MissingPage(() => SendAsync(204, revoke));
        await SendAsync(409, grant);
        Check((await SearchAsync(post, "Case", selected)).StatusCode == HttpStatusCode.NotFound &&
            (await post(selected.Pdf, proof: confirmation, binding: selected.Binding)).StatusCode == HttpStatusCode.NotFound &&
            (await GetUseAsync(client, selected)).StatusCode == HttpStatusCode.NotFound, "revocation closes every route");
        rights.CommandText = "UPDATE secpal.tenant_role SET permissions = permissions | 4096 WHERE tenant_id = $1 AND name = 'Requests'";
        Check(await rights.ExecuteNonQueryAsync() == 1, "restore separate request authority");
        var following = await RequestsAsync(firstRequests.Next);
        Check(following is { Choices.Length: 25, Next: not null } &&
            following.Choices.All(c => c.Title == "Waiting") &&
            !following.Choices.Intersect(firstRequests.Choices).Any(), "intake continuation after 560 earlier pages");
        var beyond = await RequestsAsync(following.Next);
        Check(beyond.Choices.Length > 0 && beyond.Choices.All(c => c.Title != "Waiting"), "past the intake cutoff");
        await FilteredSelectionAsync(services, db, work, target, view, previousId, statistics);
        await using var cleanup = db.Command("""
            DELETE FROM secpal.personal_document_request WHERE tenant_id = $1
                AND qualification_id IN (SELECT id FROM secpal.employee_qualification WHERE tenant_id = $1 AND title = 'Waiting');
            """, target.Tenant);
        Check(await cleanup.ExecuteNonQueryAsync() == 50, "remove remaining temporary requests");
        cleanup.CommandText = "DELETE FROM secpal.employee_qualification WHERE tenant_id = $1 AND title = 'Waiting'";
        Check(await cleanup.ExecuteNonQueryAsync() == 14050, "remove temporary claims");
        Console.WriteLine("Mapped Android selection, grant without intake permission, USER search, PDF and withdrawal passed.");
    }

    private static async Task CheckUseRightsAsync(NpgsqlConnection db, QualificationRoutes routes, UseWork work,
        DocumentCase target, QualificationUseDecision decision, string? cursor)
    {
        const string path = "qualification-use";
        async Task DeniedAsync()
        {
            foreach (var position in new[] { null, cursor }.Distinct())
            {
                var response = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 200, cursor: position);
                var page = JsonSerializer.Deserialize<AndroidIntakes>(response, JsonSerializerOptions.Web)!;
                Check(page is { Choices.Length: 0, Next: null }, "no out-of-area choice or continuation");
            }
            await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 403, null,
                work.Employee, work.Qualification, target.Id);
            await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 403, decision,
                work.Employee, work.Qualification, target.Id);
        }

        // The other establishment still has ManageQualificationUse. Give it
        // all three read bits as well, but never combine them across areas.
        await using var other = db.Command("""
            WITH role AS (
                INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
                VALUES ($1,'Other readers',128 | 512 | 2048) RETURNING id
            )
            INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id,
                identity_epoch, tenant_epoch, valid_from, establishment_id)
            SELECT a.tenant_id, a.membership_id, role.id, a.scope_tenant_id, a.identity_epoch, a.tenant_epoch,
                now(), a.establishment_id
            FROM secpal.tenant_assignment a JOIN secpal.establishment e ON e.id = a.establishment_id, role
            WHERE a.tenant_id = $1 AND a.membership_id = $2 AND e.name = 'Other use area' AND a.revoked_at IS NULL
            """, target.Tenant, work.Member);
        Check(await other.ExecuteNonQueryAsync() == 1, "other area reader");
        foreach (var read in new[] { TenantPermission.ReadPersonnel, TenantPermission.ReadEmployment, TenantPermission.ReadQualifications })
        {
            await using var change = db.Command("""
                UPDATE secpal.tenant_role SET permissions = permissions & ~$2
                WHERE tenant_id = $1 AND name = 'Requests'
                """, target.Tenant, (long)read);
            Check(await change.ExecuteNonQueryAsync() == 1, $"remove {read}");
            await DeniedAsync();
            change.CommandText = "UPDATE secpal.tenant_role SET permissions = permissions | $2 WHERE tenant_id = $1 AND name = 'Requests'";
            Check(await change.ExecuteNonQueryAsync() == 1, $"restore {read}");
        }
        await using var scope = db.Command("""
            UPDATE secpal.tenant_assignment a SET revoked_at = now()
            FROM secpal.establishment e, secpal.tenant_role r
            WHERE a.tenant_id = $1 AND a.membership_id = $2 AND a.establishment_id = e.id AND e.is_default
                AND a.role_id = r.id AND r.name = 'Use' AND a.revoked_at IS NULL RETURNING a.id
            """, target.Tenant, work.Member);
        var assignment = (Guid)(await scope.ExecuteScalarAsync())!;
        await DeniedAsync();
        await using var restore = db.Command("UPDATE secpal.tenant_assignment SET revoked_at = NULL WHERE id = $1", assignment);
        Check(await restore.ExecuteNonQueryAsync() == 1, "restore local use assignment");
        await using var cleanup = db.Command("""
            DELETE FROM secpal.tenant_assignment WHERE role_id IN
                (SELECT id FROM secpal.tenant_role WHERE tenant_id = $1 AND name = 'Other readers');
            """, target.Tenant);
        Check(await cleanup.ExecuteNonQueryAsync() == 1, "remove temporary reader");
        cleanup.CommandText = "DELETE FROM secpal.tenant_role WHERE tenant_id = $1 AND name = 'Other readers'";
        Check(await cleanup.ExecuteNonQueryAsync() == 1, "remove temporary role");
    }

    private static async Task RehireAsync(NpgsqlConnection db, UseWork work, ManagedSession user, DocumentCase target)
    {
        const string use = "qualification-use";
        const string intake = "qualification-requests";
        await using var routes = new QualificationRoutes(work.Tenants, work.Documents);
        Task<byte[]> SendAsync(Guid id, int status, QualificationUseDecision? change = null) =>
            routes.SendAsync(work.Staff, work.Endpoint, work.Member, use, status, change, work.Employee, work.Qualification, id);
        async Task<QualificationUseOption> ReadAsync(Guid id) =>
            JsonSerializer.Deserialize<QualificationUseOption>(await SendAsync(id, 200), JsonSerializerOptions.Web)!;
        async Task<AndroidIntake[]> ChoicesAsync(string path)
        {
            List<AndroidIntake> choices = [];
            string? cursor = null;
            do
            {
                var response = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, path, 200, cursor: cursor);
                var page = JsonSerializer.Deserialize<AndroidIntakes>(response, JsonSerializerOptions.Web)!;
                choices.AddRange(page.Choices.Where(c => c.QualificationId == work.Qualification));
                cursor = page.Next;
            } while (cursor is not null);
            return choices.ToArray();
        }

        var first = await ReadAsync(target.Id);
        var originalGrant = new QualificationUseDecision(first.ViewId, first.Revision, true, true, true, false);
        await SendAsync(target.Id, 204, originalGrant);
        // Keep the employee, link, claim and deletion deadline. Only employment changes.
        var period = Guid.NewGuid();
        await using var end = db.Command("UPDATE secpal.employment_period SET ends_before = current_date WHERE id = $1", target.Period);
        Check(await end.ExecuteNonQueryAsync() == 1, "end first employment");
        await using var move = db.Command("""
            INSERT INTO secpal.employment_period (tenant_id, id, employee_id, employee_key, starts_on,
                personal_access, personal_access_months, personal_access_epoch)
            SELECT tenant_id, $2, employee_id, employee_key, ends_before, true, 0, personal_access_epoch
            FROM secpal.employment_period WHERE id = $1;
            """, target.Period, period);
        Check(await move.ExecuteNonQueryAsync() == 1, "new employment");
        var choice = (await ChoicesAsync(intake)).Single();
        Check(choice.RequestId is null, "previous request does not occupy new employment");
        var result = await routes.SendAsync(work.Staff, work.Endpoint, work.Member, intake, 201,
            new QualificationRequest(choice.Revision, target.DeleteAt.UtcDateTime), work.Employee, work.Qualification);
        var id = JsonSerializer.Deserialize<JsonElement>(result).GetProperty("id").GetGuid();
        var next = (await work.Documents.RequestsAsync(user, id, default)).Single();
        Check(next.Period == period && next.Link == target.Link && next.DeleteAt == target.DeleteAt &&
            (await work.Documents.RequestsAsync(user, target.Id, default)).Length == 0, "new request only");
        Check(await work.Documents.SubmitAsync(user, next, "new employment"u8.ToArray()) == DocumentStatus.Queued &&
            await work.Documents.ResumeAsync(user, next) == DocumentStatus.Accepted, "accept new submission");
        var choices = await ChoicesAsync(use);
        var old = await ReadAsync(target.Id);
        var fresh = await ReadAsync(id);
        Check(choices.Length == 2 && choices.Single(c => c.RequestId == id).Revision == fresh.Revision &&
            choices.Single(c => c.RequestId == target.Id).Revision == old.Revision &&
            old.Released && old.Pdf && old.PeriodId == target.Period && !fresh.Released && !fresh.Pdf &&
            fresh.PeriodId == period && fresh.ViewId != old.ViewId, "two periods, no inherited grant");
        var grant = new QualificationUseDecision(fresh.ViewId, fresh.Revision, true, true, false, false);
        var revoke = new QualificationUseDecision(old.ViewId, old.Revision, false, false, false, true);
        await SendAsync(target.Id, 409, grant);
        await SendAsync(id, 409, revoke);
        await SendAsync(id, 409, grant with { Revision = old.Revision });
        await SendAsync(id, 204, grant);
        var released = await ReadAsync(id);
        Check(released.Released && !released.Pdf && await ReadAsync(target.Id) == old, "grant only new view");
        await SendAsync(id, 409, revoke);
        await SendAsync(target.Id, 204, revoke);
        await SendAsync(target.Id, 404);
        await SendAsync(target.Id, 404, originalGrant);
        Check((await ChoicesAsync(use)).Single().RequestId == id && await ReadAsync(id) == released,
            "old grant withdrawn alone, no new grant for previous period");
        await SendAsync(id, 204, new(fresh.ViewId, released.Revision, false, false, false, true));
        Check(!(await ReadAsync(id)).Released && await work.Documents.EraseAsync(next), "new grant withdrawn");
        await using var remove = db.Command("DELETE FROM secpal.personal_document_request WHERE period_id = $1", period);
        Check(await remove.ExecuteNonQueryAsync() == 1, "remove synthetic request");
        remove.CommandText = "DELETE FROM secpal.employment_period WHERE id = $1";
        Check(await remove.ExecuteNonQueryAsync() == 1, "remove synthetic period");
        end.CommandText = "UPDATE secpal.employment_period SET ends_before = NULL WHERE id = $1";
        Check(await end.ExecuteNonQueryAsync() == 1, "restore synthetic period");
        Console.WriteLine("Re-employment: separate grants, swapped requests denied, independent withdrawals passed.");
    }
}
#endif
