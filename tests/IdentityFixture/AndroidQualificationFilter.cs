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
        app.Use(async (http, next) =>
        {
            var call = Interlocked.Increment(ref calls);
            try { await next(http); }
            catch (Exception error)
            {
                // Kestrel returns 500. Identify the failure without logging
                // routes, request data, SQL, exception messages or responses.
                Console.WriteLine($"WORK call {call}: {error.GetType().Name} {error.InnerException?.GetType().Name}");
                throw;
            }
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
            Check(response.StatusCode == HttpStatusCode.OK,
                $"{path} selection (id={requestId.HasValue}, continuation={cursor is not null}): HTTP {(int)response.StatusCode}");
            return (await response.Content.ReadFromJsonAsync<AndroidIntakes>())!;
        }
        static Guid Waiting(int number) => Guid.ParseExact(number.ToString("x32"), "N");
        async Task<string> Page(string path, int start, string? cursor = null)
        {
            var page = await List(path, "DOC", cursor: cursor);
            Check(page.Next is not null, "full candidate page");
            if (path == intake)
            {
                Check(page.Choices.Length == 25, "full intake page");
                for (var i = 0; i < page.Choices.Length; i++)
                {
                    var item = page.Choices[i];
                    Check(item.QualificationId == Waiting(start + i) && item.RequestId == item.QualificationId &&
                        item.EmployeeId == work.Employee, "ordered pending requests");
                }
            }
            else
                Check(page.Choices.Length == 0, "pending cases disclose no use choices");
            return page.Next!;
        }

        List<string> continuations = [];
        foreach (var path in new[] { intake, use })
        {
            Check(await List(path, "DO") is { Choices.Length: 0, Next: null } &&
                await List(path, "DO%", target.Id) is { Choices.Length: 0, Next: null }, "exact reference, no wildcard");
            Check(await List(path, "SELF", target.Id) is { Choices.Length: 0, Next: null },
                "another existing personnel reference cannot select this request");
            Check(await List(path, "DOC", previousId) is { Choices.Length: 0, Next: null },
                "previous employment cannot select the current case");
            await Select(path);
            var next = await Page(path, 1);
            var second = await Page(path, 26, next);
            if (path == use) continuations.Add(second);
            foreach (var changed in new object[] { new { reference = "OTHER", cursor = next },
                new { reference = "DOC", requestId = target.Id, cursor = next }, new { cursor = next },
                new { reference = "" }, new { reference = "DOC", requestId = Guid.Empty } })
            {
                using var invalid = await client.PostAsJsonAsync(path, changed);
                Check(invalid.StatusCode == HttpStatusCode.BadRequest, "invalid or changed selection");
            }
        }

        // Repeat both page pairs with current statistics on the same backlog.
        await statistics.CommitAsync();
        await using var analyze = db.Command("ANALYZE secpal.employee_qualification, secpal.personal_document_request");
        await analyze.ExecuteNonQueryAsync();
        await Page(intake, 26, await Page(intake, 1));
        continuations.Add(await Page(use, 26, await Page(use, 1)));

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

        // The last pending request is well past the directory limit. Both
        // personnel detail and withdrawal use the complete one-argument lookup.
        var late = Waiting(14050);
        var selected = await List(intake, "DOC", late);
        var pending = selected.Choices.Single();
        Check(selected.Next is null && pending.RequestId == late && pending.QualificationId == late &&
            pending.EmployeeId == work.Employee, "late request selected by ID");
        async Task<QualificationIntake> Detail()
        {
            var result = await AndroidQualifications.RunAsync(work.Tenants, fresh, work.Endpoint, work.Member,
                scope => scope.EmployeeAsync(work.Employee), default);
            return Value<EmployeeDetails>(result).Qualifications!.Single(q => q.Id == late).Intake!;
        }
        var detail = await Detail();
        Check(detail.RequestId == late && detail.Revision == pending.Revision, "same late revision in personnel detail");
        using var withdrawn = await client.PostAsJsonAsync($"{intake}/{work.Employee}/{late}/{late}/withdraw",
            new QualificationWithdrawal(detail.Revision));
        Check(withdrawn.StatusCode == HttpStatusCode.NoContent && await Detail() is { RequestId: null } &&
            await List(intake, "DOC", late) is { Choices.Length: 0, Next: null }, "old ID cannot select a new offer");

        // Leave exactly the first two pending pages before the accepted cases.
        // Both second-page cursors must now reach them, not repeat page two.
        await using var trim = db.Command("""
            DELETE FROM secpal.personal_document_request
            WHERE tenant_id = $1 AND employee_id = $2 AND id = qualification_id AND id > $3 AND id <= $4
            """, target.Tenant, work.Employee, Waiting(50), late);
        Check(await trim.ExecuteNonQueryAsync() == 14000, "remove later pending requests");
        Check(continuations.Count == 2, "use continuations before and after analyze");
        foreach (var cursor in continuations)
        {
            var accepted = await List(use, "DOC", cursor: cursor);
            Check(accepted.Next is null && accepted.Choices.Any(item => item.RequestId == target.Id &&
                item.QualificationId == work.Qualification), "accepted case on third page");
        }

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
