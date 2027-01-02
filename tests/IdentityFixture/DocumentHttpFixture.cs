// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;
#if SECPAL_ANDROID_WORK_QUALIFICATION
using SecPal.Work;
#endif

internal static partial class PersonalDocumentFixture
{
    private const string Documents = "/api/identity/documents";

    private enum SampleCase { Application, Replacement, Rejections }
    private enum ReviewProbe { PersonalAccess, Membership, EarliestReceipt, Output }

    private static async Task HttpAsync(string directory, NpgsqlDataSource runtime, NpgsqlConnection db,
        IdentityProcess process, ManagedSession session, string secret, Guid tenant, Guid link, Guid period, string? samples = null,
        SampleCase sampleCase = SampleCase.Application, ReviewProbe? probe = null)
    {
        // Isolate from the earlier storage-only cases in this disposable database.
        await using (var reset = db.Command("DELETE FROM secpal.personal_document_request WHERE tenant_id = $1", tenant))
            await reset.ExecuteNonQueryAsync();
        var target = new DocumentCase(Guid.NewGuid(), tenant, link, period, session.AccountId,
            DocumentPurpose.Qualification, DateTimeOffset.UtcNow.AddHours(1), "Synthetic", "First aid");
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var root = Directory.CreateDirectory(Path.Combine(directory, "http"), DocumentVault.PrivateDirectory).FullName;
        var ring = Directory.CreateDirectory(Path.Combine(directory, "ring")).FullName;
        var certificate = Path.Combine(directory, "test.pfx");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Synthetic", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        File.WriteAllBytes(certificate, cert.Export(X509ContentType.Pfx));
        var settings = new IdentitySettings(Origin, new Uri(Origin).Host, ring, certificate, null, true, null);
        var socketPath = Path.Combine(directory, "app.sock");
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.ListenUnixSocket(socketPath));
        builder.Services.AddSingleton(runtime);
        builder.Services.AddIdentityWeb(settings);
        builder.Services.AddMemoryCache();
        builder.Services.AddSingleton<TenantStore>();
        builder.Services.AddSingleton(process);
        var converted = 0;
        var converter = new Converter
        {
            Convert = bytes =>
            {
                if (bytes[0] != 0) converted++;
                return Task.FromResult(bytes[0] == 0 ? new DocumentConversion(DocumentConversionStatus.Rejected, null, [])
                    : converted == 1 ? new DocumentConversion(DocumentConversionStatus.Pending, null, []) : Complete());
            }
        };
        Directory.CreateDirectory(Path.Combine(root, "content"), DocumentVault.PrivateDirectory);
        Directory.CreateDirectory(Path.Combine(root, "control"), DocumentVault.PrivateDirectory);
        var lease = Path.Combine(root, "control", ".lock");
        File.WriteAllBytes(lease, []);
        File.SetUnixFileMode(lease, DocumentVault.PrivateFile);
        var keyFile = Path.Combine(directory, "document-test-key");
        File.WriteAllBytes(keyFile, RandomNumberGenerator.GetBytes(32));
        File.SetUnixFileMode(keyFile, DocumentVault.PrivateFile);
        builder.Configuration["SECPAL_DOCUMENT_DIRECTORY"] = root;
        builder.Configuration["SECPAL_DOCUMENT_KEY_FILE"] = keyFile;
        var clock = probe == ReviewProbe.EarliestReceipt ? new Clock() : null;
        var sweepClock = probe is null && samples is null ? new SweepClock() : null;
        builder.AddPersonalDocuments(settings, samples is null ? converter : new DocumentConverter(),
            (TimeProvider?)sweepClock ?? clock);
#if SECPAL_ANDROID_WORK_QUALIFICATION
        var restrictions = new MandateRestrictions();
        using var statusClient = new HttpClient(restrictions);
        if (probe is null && samples is null)
        {
            var password = Path.Combine(directory, "oauth-password");
            File.WriteAllText(password, "");
            var encryption = Path.Combine(directory, "oauth-encryption");
            File.WriteAllBytes(encryption, RandomNumberGenerator.GetBytes(32));
            builder.Configuration["SECPAL_ANDROID_WORK_OAUTH_SIGNING_CERTIFICATE"] = certificate;
            builder.Configuration["SECPAL_ANDROID_WORK_OAUTH_SIGNING_PASSWORD_FILE"] = password;
            builder.Configuration["SECPAL_ANDROID_WORK_OAUTH_ENCRYPTION_KEY_FILE"] = encryption;
            builder.Services.AddSingleton<TenantHardware>();
            builder.Services.AddWorkEndpoints(IntakePolicy);
            // Give each verification a cold status cache, without network I/O
            // or altering the production provider's freshness/backoff rules.
            builder.Services.AddSingleton(restrictions);
            builder.Services.AddTransient(_ => new AndroidAttestationStatus(statusClient));
            builder.Services.AddTransient<WorkEndpointStore>();
            builder.Services.AddWorkOAuth(IntakePolicy, builder.Configuration);
        }
#endif
        await using var app = builder.Build();
        app.Use(async (http, next) =>
        {
            http.Request.Scheme = Uri.UriSchemeHttps;
            await next();
        });
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapIdentityEndpoints(settings);
        await app.MapPersonalDocumentsAsync(settings);
#if SECPAL_ANDROID_WORK_QUALIFICATION
        if (probe is null && samples is null)
        {
            app.MapWorkOAuth(IntakePolicy);
            app.MapWorkSignIn(settings);
            WorkMandates.MapBrowser(app, settings);
        }
#endif
        await app.StartAsync();
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false,
            UseProxy = false,
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), token);
                return new NetworkStream(socket, ownsSocket: true);
            }
        })
        { BaseAddress = new Uri("http://" + settings.RpId) };
        Check((await client.GetAsync(Documents)).StatusCode == HttpStatusCode.Unauthorized, "HTTP: anonymous access denied");
        var login = await SessionCookieAsync(app, session.AccountId, secret);
        client.DefaultRequestHeaders.Add("Cookie", login);
        var list = await client.GetAsync(Documents);
        Check(list.StatusCode == HttpStatusCode.OK && (await Read(list)).GetArrayLength() == 0, "HTTP: no self-grant");
        await using (var rights = db.Command("""
            SELECT has_table_privilege('secpal_runtime', 'secpal.personal_document_request',
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
            """))
            Check(await rights.ExecuteScalarAsync() is false, "no direct request privileges");
        Func<Task>? afterStop = null;
        if (probe is null && samples is null)
        {
#if SECPAL_ANDROID_WORK_QUALIFICATION
            await SeedGenerationAsync(db);
            var mandates = $"/api/work/android/tenants/{Guid.NewGuid()}/qualification-mandates";
            Check((await client.GetAsync(mandates)).StatusCode == HttpStatusCode.Unauthorized &&
                (await Post(mandates + "/verify", "{\"ticket\":\"invalid\"}"u8.ToArray(), media: "application/json"))
                    .StatusCode == HttpStatusCode.Unauthorized, "no browser access to WORK mandates even with CSRF");
            var requests = $"/api/work/android/tenants/{Guid.NewGuid()}/qualification-requests";
            Check((await client.GetAsync(requests)).StatusCode == HttpStatusCode.Unauthorized &&
                (await Post($"{requests}/{Guid.NewGuid()}/{Guid.NewGuid()}",
                    JsonSerializer.SerializeToUtf8Bytes(new { revision = new string('a', 64), deleteAt = target.DeleteAt }),
                    media: "application/json")).StatusCode == HttpStatusCode.Unauthorized,
                "Android request routes reject a live browser session even with CSRF");
            var usePath = $"/api/work/android/tenants/{Guid.NewGuid()}/qualification-use";
            Check((await client.GetAsync(usePath)).StatusCode == HttpStatusCode.Unauthorized &&
                (await Post($"{usePath}/{Guid.NewGuid()}/{Guid.NewGuid()}/{Guid.NewGuid()}",
                    JsonSerializer.SerializeToUtf8Bytes(new QualificationUseDecision(Guid.NewGuid(), new string('a', 64),
                        true, true, true, false)), media: "application/json")).StatusCode == HttpStatusCode.Unauthorized,
                "no browser release even with CSRF");
            Check((await Post("/api/identity/work-sign-in/hardware/options",
                JsonSerializer.SerializeToUtf8Bytes(new { request = "?endpoint=" + Guid.NewGuid() }),
                media: "application/json")).StatusCode == HttpStatusCode.Forbidden,
                "browser session is not an Android sign-in continuation");
#endif
            var work = new IdentityProcess();
            var tenants = ActivatorUtilities.CreateInstance<TenantStore>(app.Services, work);
            (target, afterStop) = await PersonnelRequestAsync(tenants, db, work,
                app.Services.GetRequiredService<PersonalDocuments>(), session, target, converter, runtime, sweepClock!);
        }
        else
            await IssueAsync(db, target);
        var path = $"{Documents}/{target.Id}";
        var open = (await Read(await client.GetAsync(Documents)))[0];
        Check(open.GetProperty("id").GetGuid() == target.Id && Status(open) == "open" &&
            open.GetProperty("employer").GetString() == "Synthetic" &&
            open.GetProperty("qualification").GetString() == "First aid" &&
            open.GetProperty("purpose").GetString() == "qualification", "HTTP: authorized request");
        var confirmation = open.GetProperty("confirmation").GetString()!;
        Check((await client.GetAsync($"{Documents}/{Guid.NewGuid()}")).StatusCode == HttpStatusCode.NotFound, "unknown request");
        Check((await client.GetAsync(path + "/pages/1")).StatusCode == HttpStatusCode.NotFound, "no unverified page");
        Check((await client.PostAsync(path + "/resume", null)).StatusCode == HttpStatusCode.Forbidden, "no CSRF");
        if (samples is not null)
        {
            switch (sampleCase)
            {
                case SampleCase.Application:
                    await ApplicationAsync(app, db, client, session, target, confirmation, Post, samples);
                    break;
                case SampleCase.Replacement:
                    await ReplacementAsync(app, client, path, target.Id, Post, samples);
                    break;
                case SampleCase.Rejections:
                    await RejectionsAsync(app, db, client, target, Post, samples);
                    break;
            }
            await app.StopAsync();
            return;
        }

        var source = RandomNumberGenerator.GetBytes(100_000);
        source[0] = 1;
        Check((await Post(path + "/submit", source)).StatusCode == HttpStatusCode.Conflict, "missing confirmation");
        Check((await Post(path + "/submit", source, "!")).StatusCode == HttpStatusCode.Conflict, "bad confirmation");
        Check((await Post(path + "/submit", source, confirmation, origin: "https://other.invalid")).StatusCode
            == HttpStatusCode.Forbidden, "cross-origin submit");
        Check((await Post(path + "/submit", source, confirmation, media: "multipart/form-data")).StatusCode
            == HttpStatusCode.UnsupportedMediaType, "no multipart spooling");
        Check((await Post(path + "/submit", source, confirmation, media: "text/plain")).StatusCode
            == HttpStatusCode.UnsupportedMediaType, "no arbitrary content type");
        if (probe == ReviewProbe.Output)
        {
            converter.Convert = bytes => Task.FromResult(bytes[0] == 0
                ? new DocumentConversion(DocumentConversionStatus.Rejected, null, []) : UsePages());
            await OutputAsync(client, db, Post, path, target, confirmation, source, await SecondSessionAsync());
            await app.StopAsync();
            return;
        }
        if (probe is not null)
        {
            converter.Convert = _ => Task.FromResult(Unclear());
            await Read(await Post(path + "/submit", source, confirmation));
            Check((await Post(path + "/resume")).StatusCode == HttpStatusCode.Conflict &&
                Status(await Read(await client.GetAsync(path))) == "queued", "no implicit resume");
            var pending = await Read(await Post(path + "/resume", proof: confirmation));
            if (probe == ReviewProbe.EarliestReceipt)
                await EarliestReceiptAsync(app, client, Post, path, pending, clock!);
            else
            {
                await using var change = db.Command(probe == ReviewProbe.Membership ? """
                    UPDATE secpal.tenant_membership m SET state = CASE WHEN $1 THEN 'active' ELSE 'suspended' END
                    FROM secpal.personal_document_request r
                    WHERE (m.tenant_id, m.id) = (r.tenant_id, r.membership_id) AND r.id = $2
                    """ : """
                    UPDATE secpal.employment_period p SET personal_access = $1,
                        personal_access_months = CASE WHEN $1 THEN 0 END,
                        personal_access_epoch = CASE WHEN $1 THEN t.authority_epoch END
                    FROM secpal.tenant t, secpal.personal_document_request r
                    WHERE t.id = p.tenant_id AND r.period_id = p.id AND r.id = $2
                    """, false, target.Id);
                await ReviewAsync(client, Post, path, pending, false, change: change);
            }
            Console.WriteLine($"Kestrel review: {probe} passed.");
            await app.StopAsync();
            return;
        }
        // The real WORK assignment survives refusal; only the USER attempt changes.
        await Read(await Post(path + "/submit", [0], confirmation));
        Check((await Post(path + "/resume", proof: confirmation)).StatusCode == HttpStatusCode.UnprocessableEntity,
            "definitive rejection");
        var fresh = (await Read(await client.GetAsync(Documents)))[0];
        Check(Status(fresh) == "open" && fresh.GetProperty("id").GetGuid() == target.Id &&
            fresh.GetProperty("attempt").GetGuid() != open.GetProperty("attempt").GetGuid() &&
            fresh.GetProperty("deleteAt").GetDateTimeOffset() == target.DeleteAt &&
            !Directory.EnumerateFileSystemEntries(Path.Combine(root, "content")).Any() &&
            (await Post(path + "/submit", source, confirmation)).StatusCode == HttpStatusCode.Conflict,
            "HTTP: fresh confirmation after joint erasure, same case and retention");
        confirmation = fresh.GetProperty("confirmation").GetString()!;
        var alternate = await SecondSessionAsync();
        using var detail = new HttpRequestMessage(HttpMethod.Get, path);
        detail.Headers.Add("X-Document-Confirmation", confirmation);
        Check(Status(await Read(await client.SendAsync(detail))) == "open", "HTTP: original session confirmed");
        using var switched = new HttpRequestMessage(HttpMethod.Get, path);
        switched.Headers.Add("Cookie", alternate);
        switched.Headers.Add("X-Document-Confirmation", confirmation);
        Check((await client.SendAsync(switched)).StatusCode == HttpStatusCode.Conflict,
            "HTTP: same request in a new session must fail before transmitting the file");
        Check((await Post(path + "/submit", source, confirmation, cookie: alternate)).StatusCode
            == HttpStatusCode.Conflict, "another active session cannot reuse confirmation");
        Check(Status(await Read(await Post(path + "/submit", source, confirmation))) == "queued", "HTTP: protected intake");
        Check(Status(await Read(await Post(path + "/resume", proof: confirmation))) == "retry", "HTTP: retry without upload");
        var accepted = await Read(await Post(path + "/resume", proof: confirmation));
        Check(Status(accepted) == "accepted" && accepted.GetProperty("pageCount").GetInt32() == 2, "HTTP: accepted");
        await using (var unchanged = db.Command("""
            SELECT q.verified_at IS NULL AND q.evidence_reference IS NULL AND q.evidence_version = r.evidence_version
                AND NOT EXISTS (SELECT FROM secpal.personal_document_release g WHERE g.request_id = r.id)
            FROM secpal.personal_document_request r JOIN secpal.employee_qualification q
                ON (q.tenant_id, q.id) = (r.tenant_id, r.qualification_id) WHERE r.id = $1
            """, target.Id))
            Check(await unchanged.ExecuteScalarAsync() is true, "technical acceptance does not verify or release");
        var page = await Read(await client.GetAsync(path + "/pages/2"));
        Check(page.GetProperty("page").GetInt32() == 2 && page.GetProperty("pageCount").GetInt32() == 2 &&
            page.GetProperty("width").GetInt32() == 3 && page.GetProperty("height").GetInt32() == 2 &&
            page.GetProperty("bytes").GetBytesFromBase64().SequenceEqual(Page(2).Bytes), "HTTP: RGB page contract");
        Check((await client.GetAsync(path + "/pages/3")).StatusCode == HttpStatusCode.NotFound, "HTTP: unknown page");
        Check((await client.GetAsync(path + "/original")).StatusCode == HttpStatusCode.NotFound, "no original route");
        using var useProbe = new HttpRequestMessage(HttpMethod.Get, path + "/use");
        useProbe.Headers.Add("X-Document-Confirmation", confirmation);
        Check((await client.SendAsync(useProbe)).StatusCode == HttpStatusCode.NotFound, "view alone grants no use");
        Check((await client.PostAsync(Documents + "/search", null)).StatusCode == HttpStatusCode.Forbidden,
            "protected document search must exist and enforce CSRF");
        // A distinct, authenticated USER with membership of the same employer
        // does not acquire the target's employment link or assigned request.
        var other = Guid.NewGuid();
        var otherSecret = IdentitySecrets.Create();
        await using (var create = db.Command("""
            WITH account AS (
                INSERT INTO secpal.identity_account (id, kind, activated_at)
                VALUES ($1, 'user', now()) RETURNING id
            ), person AS (
                INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
                SELECT a.id, t.installation_id, 'Other', 'active'
                FROM account a, secpal.tenant t WHERE t.id = $2 RETURNING *
            ), member AS (
                INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
                SELECT t.installation_id, t.id, p.account_id, t.authority_epoch FROM person p, secpal.tenant t WHERE t.id = $2
            ), credential AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
                SELECT $3, account_id, $3, 0, 'user' FROM person RETURNING id
            )
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
            SELECT $4, account_id, $5, now() + interval '1 hour', credential.id, generation FROM person, credential
            """, other, tenant, RandomNumberGenerator.GetBytes(32), IdentitySecrets.Hash(otherSecret)!, process.Id))
            await create.ExecuteNonQueryAsync();
        var foreign = await SessionCookieAsync(app, other, otherSecret);
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", foreign);
        Check((await Read(await client.GetAsync(Documents))).GetArrayLength() == 0, "HTTP: another member sees nothing");
        Check((await client.GetAsync(path)).StatusCode == HttpStatusCode.NotFound, "HTTP: another member cannot read status");
        Check((await client.GetAsync(path + "/pages/1")).StatusCode == HttpStatusCode.NotFound, "HTTP: no cross-user page");
        Check((await Post(path + "/submit", source, confirmation, cookie: foreign)).StatusCode
            == HttpStatusCode.NotFound, "HTTP: no cross-user submission");
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", login);
        var reviewCase = target with { Id = Guid.NewGuid() };
        await IssueAsync(db, reviewCase);
        var reviewPath = $"{Documents}/{reviewCase.Id}";
        var reviewOpen = await Read(await client.GetAsync(reviewPath));
        var convert = converter.Convert;
        converter.Convert = _ => Task.FromResult(Unclear());
        await Read(await Post(reviewPath + "/submit", source, reviewOpen.GetProperty("confirmation").GetString()));
        await ReviewAsync(client, Post, reviewPath, await Read(await Post(reviewPath + "/resume", proof: reviewOpen.GetProperty("confirmation").GetString())), true, alternate, foreign);
        converter.Convert = convert;
        var owner = app.Services.GetRequiredService<PersonalDocuments>();
        Check(await owner.EraseAsync((await owner.RequestsAsync(session, reviewCase.Id, default)).Single()), "review cleanup");
        await UseAsync(app, db, client, session, target, converter, foreign, alternate, Post);
        await using var access = db.Command("UPDATE secpal.tenant_membership SET state = 'suspended' WHERE tenant_id = $1", tenant);
        await access.ExecuteNonQueryAsync();
        Check((await client.GetAsync(path + "/pages/2")).StatusCode == HttpStatusCode.NotFound, "HTTP: access revoked");
        Check((await Read(await client.GetAsync(Documents))).GetArrayLength() == 0, "HTTP: no counts after revocation");
        access.CommandText = "UPDATE secpal.tenant_membership SET state = 'active' WHERE tenant_id = $1";
        await access.ExecuteNonQueryAsync();
        var documents = app.Services.GetRequiredService<PersonalDocuments>();
        var assigned = (await documents.RequestsAsync(session, target.Id, default)).Single();
        Check(await documents.EraseAsync(assigned), "trusted retention");
        Check((await client.GetAsync(path)).StatusCode == HttpStatusCode.NotFound, "HTTP: closed");
        Check((await Post(path + "/submit", source, confirmation)).StatusCode == HttpStatusCode.NotFound, "HTTP: no replay");
        Check((await client.GetAsync(path + "/pages/2")).StatusCode == HttpStatusCode.NotFound, "HTTP: no deleted page");
        Check((await Read(await client.GetAsync(Documents))).GetArrayLength() == 0 &&
            !Directory.EnumerateFileSystemEntries(Path.Combine(root, "content")).Any(), "HTTP: joint erasure");
        await using var logout = db.Command("DELETE FROM secpal.identity_session WHERE hash = $1", session.Hash);
        await logout.ExecuteNonQueryAsync();
        Check((await client.GetAsync(Documents)).StatusCode == HttpStatusCode.Unauthorized, "HTTP: session revoked");
        await app.StopAsync();
        await afterStop!();
        Console.WriteLine("Kestrel USER document routes, sessions, CSRF, confirmation, retry, pages, revocation and erasure passed.");

        async Task<string> SecondSessionAsync()
        {
            var second = IdentitySecrets.Create();
            await using (var session2 = db.Command("""
                INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
                SELECT $2, account_id, process_id, expires_at, credential_id, generation FROM secpal.identity_session WHERE hash = $1
                """, session.Hash, IdentitySecrets.Hash(second)!))
                Check(await session2.ExecuteNonQueryAsync() == 1, "second session");
            return await SessionCookieAsync(app, session.AccountId, second);
        }

        async Task<HttpResponseMessage> Post(string url, byte[]? body = null, string? proof = null,
            string origin = Origin, string media = "application/octet-stream", string? cookie = null, string? binding = null)
        {
            // A proof in a different browser or the installation account
            // must not change the default USER for subsequent GET requests.
            using var csrfRequest = new HttpRequestMessage(HttpMethod.Get, "/api/identity/csrf");
            csrfRequest.Headers.Add("Cookie", cookie ?? login);
            using var csrf = await client.SendAsync(csrfRequest);
            csrf.EnsureSuccessStatusCode();
            var token = (await csrf.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
            using var post = new HttpRequestMessage(HttpMethod.Post, url);
            post.Headers.Add("Origin", origin);
            post.Headers.Add("X-CSRF-Token", token);
            post.Headers.Add("Cookie", (cookie ?? login) + "; " + csrf.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
            if (proof is not null)
                post.Headers.Add("X-Document-Confirmation", proof);
            if (binding is not null)
                post.Headers.Add("X-Document-Use", binding);
            if (body is not null)
            {
                post.Content = new ByteArrayContent(body);
                post.Content.Headers.ContentType = new(media);
            }
            return await client.SendAsync(post);
        }
    }

    private static string Status(JsonElement json) => json.GetProperty("status").GetString()!;

    private static async Task<JsonElement> Read(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        Check(response.Headers.CacheControl?.NoStore == true, "no-store");
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<string> SessionCookieAsync(WebApplication app, Guid account, string secret)
    {
        using var scope = app.Services.CreateScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Scheme = Uri.UriSchemeHttps;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim(ClaimTypes.NameIdentifier, account.ToString("D")),
            new Claim(IdentityWeb.SessionClaim, secret)
        ], IdentityWeb.Scheme));
        await context.SignInAsync(IdentityWeb.Scheme, principal);
        return context.Response.Headers.SetCookie.Single()!.Split(';')[0];
    }
}
