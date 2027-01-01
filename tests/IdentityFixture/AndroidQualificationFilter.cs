// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static partial class PersonalDocumentFixture
{
    private static async Task FilteredSelectionAsync(IServiceProvider services, NpgsqlConnection db, UseWork work,
        DocumentCase target, Guid view, Guid previousId, NpgsqlTransaction statistics)
    {
        // The entire backlog exists before login, even for this one employee.
        await using var earlier = db.Command("""
            SELECT count(*) FROM secpal.personal_document_request
            WHERE tenant_id = $1 AND employee_id = $2 AND id < $3 AND qualification_id < $4
            """, target.Tenant, work.Employee, target.Id, work.Qualification);
        Check(await earlier.ExecuteScalarAsync() is long count && count >= 14050, "pre-existing backlog in both lists");

        // Synthetic fresh assertion on the original login. Redeem once; do
        // not renew the proof or reuse a selection from the previous exchange.
        await using var assertion = db.Command("""
            INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, expires_at, set_id)
            SELECT w.source_hash, p.credential_id, now() + interval '5 minutes', p.set_id
            FROM secpal.work_session w JOIN secpal.tenant_hardware_proof p USING (session_hash)
            WHERE w.session_hash = $1 RETURNING session_hash
            """, work.Staff.Hash);
        var source = new ManagedSession(work.Staff.AccountId, (byte[])(await assertion.ExecuteScalarAsync())!);
        var endpoints = services.GetRequiredService<WorkEndpointStore>();
        var fresh = (await endpoints.RedeemAsync(Guid.NewGuid(), source, work.Endpoint, default))!;
        Check(!fresh.Hash.SequenceEqual(work.Staff.Hash) && await work.Tenants.SelectAsync(fresh, work.Member, default)
            && await endpoints.HasPersonalProofAsync(fresh, default), "fresh hardware-bound selection");

        // Production policy and middleware, one client, no clock changes.
        // As in the delegate tests only the post-OAuth feature is supplied.
        var socketPath = Path.Combine(Environment.GetEnvironmentVariable("SECPAL_TEST_FIXTURE")!, "filter.sock");
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.ListenUnixSocket(socketPath));
        builder.Services.AddSingleton(work.Tenants);
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddRateLimiter(_ => { });
        builder.Services.AddSingleton(services.GetRequiredService<IOptions<RateLimiterOptions>>());
        await using var app = builder.Build();
        var calls = 0;
        app.Use((http, next) =>
        {
            Interlocked.Increment(ref calls);
            return next(http);
        });
        app.UseRateLimiter();
        var api = app.MapGroup("/api/work/android").RequireRateLimiting("identity-login");
        api.AddEndpointFilter((invocation, next) =>
        {
            invocation.HttpContext.Features.Set(new WorkOAuth.AndroidWorkSession(fresh, new(work.Endpoint, null!)));
            return next(invocation);
        });
        AndroidQualifications.Map(api, work.Documents);
        await app.StartAsync();
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), token);
                return new NetworkStream(socket, ownsSocket: true);
            }
        })
        { BaseAddress = new Uri($"http://localhost/api/work/android/tenants/{work.Member}/") };
        const string intake = "qualification-requests", use = "qualification-use";
        async Task<AndroidIntakes> List(string path, string reference, Guid? requestId = null, string? cursor = null)
        {
            using var response = await client.PostAsJsonAsync(path, new { reference, requestId, cursor });
            Check(response.StatusCode == HttpStatusCode.OK, $"{path} selection: HTTP {(int)response.StatusCode}");
            return (await response.Content.ReadFromJsonAsync<AndroidIntakes>())!;
        }
        foreach (var path in new[] { intake, use })
        {
            Check(await List(path, "DO") is { Choices.Length: 0, Next: null } &&
                await List(path, "DO%", target.Id) is { Choices.Length: 0, Next: null }, "exact reference, no wildcard");
            Check(await List(path, "SELF", target.Id) is { Choices.Length: 0, Next: null },
                "another existing personnel reference cannot select this request");
            Check(await List(path, "DOC", previousId) is { Choices.Length: 0, Next: null },
                "previous employment cannot select the current case");
            await Select(path);
            var first = await List(path, "DOC");
            Check(first.Next is not null && (await List(path, "DOC", cursor: first.Next)).Next is not null,
                "same filter continues");
            foreach (var changed in new object[] { new { reference = "OTHER", cursor = first.Next },
                new { reference = "DOC", requestId = target.Id, cursor = first.Next }, new { cursor = first.Next },
                new { reference = "" }, new { reference = "DOC", requestId = Guid.Empty } })
            {
                using var invalid = await client.PostAsJsonAsync(path, changed);
                Check(invalid.StatusCode == HttpStatusCode.BadRequest, "invalid or changed selection");
            }
        }

        // Repeat both first pages with current statistics on the same backlog.
        await statistics.CommitAsync();
        await using var analyze = db.Command("ANALYZE secpal.employee_qualification, secpal.personal_document_request");
        await analyze.ExecuteNonQueryAsync();
        foreach (var path in new[] { intake, use })
            Check((await List(path, "DOC")).Next is not null, "full first page after analyze");

        // All four required rights outside the employee's unit cannot confer access.
        async Task MoveAsync(bool other)
        {
            await using var move = db.Command("""
                UPDATE secpal.tenant_assignment a SET establishment_id = e.id FROM secpal.establishment e, secpal.tenant_role r
                WHERE a.tenant_id = $1 AND a.membership_id = $2 AND a.revoked_at IS NULL
                    AND r.id = a.role_id AND r.name = 'Requests' AND e.tenant_id = a.tenant_id
                    AND CASE WHEN $3 THEN e.name = 'Other use area' ELSE e.is_default END
                """, target.Tenant, work.Member, other);
            Check(await move.ExecuteNonQueryAsync() == 1, "move read and intake rights");
        }
        await MoveAsync(true);
        foreach (var path in new[] { intake, use })
            Check(await List(path, "DOC") is { Choices.Length: 0, Next: null } &&
                await List(path, "DOC", target.Id) is { Choices.Length: 0, Next: null }, "no foreign choice or cursor");
        await MoveAsync(false);

        async Task<AndroidIntake> Select(string path)
        {
            var result = await List(path, "doc", target.Id);
            var choice = result.Choices.Single();
            Check(result.Next is null && choice.Reference == "DOC" && choice.RequestId == target.Id &&
                choice.EmployeeId == work.Employee && choice.QualificationId == work.Qualification,
                "one targeted choice, no traversal");
            return choice;
        }
        var before = calls;
        await Select(intake);
        async Task<(string Path, QualificationUseOption Option)> Inspect(bool released)
        {
            var choice = await Select(use);
            var path = $"{use}/{choice.EmployeeId}/{choice.QualificationId}/{choice.RequestId}";
            var option = (await client.GetFromJsonAsync<QualificationUseOption>(path))!;
            Check(option.ViewId == view && option.RequestId == target.Id && option.Revision == choice.Revision &&
                option.Released == released, "exact accepted version and decision");
            return (path, option);
        }
        foreach (var withdraw in new[] { false, true })
        {
            var (path, option) = await Inspect(withdraw);
            using var response = await client.PostAsJsonAsync(path,
                new QualificationUseDecision(view, option.Revision, !withdraw, !withdraw, false, withdraw));
            Check(response.StatusCode == HttpStatusCode.NoContent, "grant then revoke through limited HTTP routes");
        }
        await Inspect(false);
        Check(calls - before == 9, "bounded selection, grant, withdrawal and read-back");
        // Exhaust the remaining budget with cheap invalid reads, not page scans.
        for (var i = calls + 1; i <= 91; i++)
        {
            using var response = await client.PostAsJsonAsync(use, new { reference = "" });
            Check(response.StatusCode == (i == 91 ? HttpStatusCode.TooManyRequests : HttpStatusCode.BadRequest),
                "identity-login shared across both directories and decisions");
        }
        Console.WriteLine("WORK: 14,050 earlier cases, targeted grant and withdrawal in nine calls; 91st returned 429.");
    }
}
#endif
