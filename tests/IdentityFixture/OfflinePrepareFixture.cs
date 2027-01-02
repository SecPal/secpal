// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static class OfflinePrepareFixture
{
    private const string Host = "work-offline.synthetic.invalid";
    private const string Origin = "https://" + Host;
    private const TenantPermission Reader = TenantPermission.ReadSites | TenantPermission.ReadGuardLog;
    private const TenantPermission Writer = Reader | TenantPermission.CreateGuardEntry | TenantPermission.CorrectOwnGuardEntry;
    private const string Png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC";

    // Synthetic 1x1 baseline JFIF, one grey component, DC difference zero and EOB.
    private const string Jpeg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQH/wAALCAABAAEBAREA/8QAJgABAAAAAAAAAAAAAAAAAAAAABABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAAPwA//9k=";

    private static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }

    private sealed class Body : IHttpRequestBodyDetectionFeature
    {
        public bool CanHaveBody => true;
    }

    private sealed class Status : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage { Content = new StringContent("""{"entries":{}}""") });
    }

    // One fresh migrated disposable database. Only the seed and independent
    // read-back use migration authority; every mapped request uses runtime.
    internal static async Task ExerciseAsync(string directory)
    {
        static NpgsqlDataSource Connect(string variable) =>
            NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable(variable)!).Trim());
        await using var owner = Connect("SECPAL_MIGRATION_CONNECTION_FILE");
        await using var db = await owner.OpenConnectionAsync();
        await using var runtime = Connect("SECPAL_RUNTIME_CONNECTION_FILE");
        await using (var role = runtime.CreateCommand("""
            SELECT current_user = 'secpal_runtime' AND NOT rolsuper AND NOT rolbypassrls
            FROM pg_roles WHERE rolname = current_user
            """))
            Check(await role.ExecuteScalarAsync() is true, "Runtime role required");

        using var endpoint = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=Offline fixture", endpoint, HashAlgorithmName.SHA256);
        using var certificate = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        var digest = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var profile = AndroidWorkProfile.Read("samsung-xcover7-tee")!;
        var policy = new AndroidWorkPolicy(Origin, "", Convert.ToHexStringLower(digest), 1, profile,
            profile.OsVersion, profile.OsPatch, profile.VendorPatch, profile.BootPatch);
        using var status = new HttpClient(new Status());
        var endpoints = new WorkEndpointStore(runtime, new(), policy, new(status));
        var keys = new EphemeralDataProtectionProvider();
        var protector = keys.CreateProtector("SecPal.Work.OfflineGuardGrant.v1");
        var storage = new GuardAttachmentStorage(new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["SECPAL_GUARD_ATTACHMENT_DIRECTORY"] = directory }).Build());
        Check(storage.Available && GuardAttachmentValidation.Available.JpegReady, "Need private storage and JPEG worker");
        var protection = new GuardAttachmentProtection(keys);
        var offline = new WorkOffline(runtime, new(Origin, Host, "", "", null, false, null), endpoints,
            keys, new(Origin, Host), protection, storage);
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton(offline);
        await using var app = builder.Build();
        WorkOffline.Map(app);
        var routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(s => s.Endpoints)
            .OfType<RouteEndpoint>().ToDictionary(r => r.RoutePattern.RawText!, r => r.RequestDelegate!);

        async Task<byte[]> Send(string action, int expected, Guid? challenge = null, object? body = null)
        {
            var http = new DefaultHttpContext { RequestServices = app.Services };
            http.Connection.ClientCertificate = certificate;
            http.Request.Path = "/api/work/android/offline/" + action;
            http.Request.Method = body is null ? "GET" : "POST";
            if (challenge.HasValue) http.Request.QueryString = new("?timeChallenge=" + challenge);
            if (body != null)
            {
                var data = JsonSerializer.SerializeToUtf8Bytes(body, GuardInput.Json);
                http.Features.Set<IHttpRequestBodyDetectionFeature>(new Body());
                http.Request.Body = new MemoryStream(data);
                http.Request.ContentType = "application/json";
                http.Request.ContentLength = data.Length;
            }
            using var response = new MemoryStream();
            http.Response.Body = response;
            await routes[http.Request.Path.Value!](http);
            Check(http.Response.StatusCode == expected, $"{action}: expected {expected}, got {http.Response.StatusCode}");
            return response.ToArray();
        }

        var grants = new HashSet<Guid>();
        async Task<OfflineGrantResponse> Prepare(bool png = true)
        {
            var challenge = Guid.NewGuid();
            var bytes = await Send("prepare", 200, challenge);
            var view = JsonSerializer.Deserialize<OfflineGrantResponse>(bytes, GuardInput.Json)!;
            Check(view.TimeChallenge == challenge && grants.Add(view.Id) && bytes.Length <= 524_000, "Stale or oversized grant");
            Check(view.AttachmentFormats.SequenceEqual(png ? ["image/jpeg", "image/png"] : new[] { "image/jpeg" }), "Format probe");
            foreach (var credential in view.Credentials)
            {
                var ticket = Ticket(credential);
                Check(ticket.Id == view.Id && ticket.Membership == credential.Membership && credential.Ticket.Length <= 4096
                    && ticket.PhotoAttachments && !ticket.HistoricalAttachments && ticket.PngAttachments == png, "Ticket binding");
            }
            return view;
        }

        async Task<OfflineCredentialGrant> WithoutPng()
        {
            // Occupy both slots: the worker is present but the live probe cannot run.
            var slots = GuardAttachmentValidation.WorkerSlots;
            Check(slots.Wait(0), "No worker slot");
            try
            {
                Check(slots.Wait(0), "Only one worker slot");
                try { return (await Prepare(png: false)).Credentials.Single(); }
                finally { slots.Release(); }
            }
            finally { slots.Release(); }
        }

        OfflineGrantTicket Ticket(OfflineCredentialGrant c) =>
            JsonSerializer.Deserialize<OfflineGrantTicket>(protector.Unprotect(c.Ticket), GuardInput.Json)!;

        async Task Execute(string sql, params object[] values)
        {
            await using var command = db.Command(sql, values);
            Check(await command.ExecuteNonQueryAsync() > 0, "Empty fixture change");
        }
        Task Rights(TenantPermission value) =>
            Execute("UPDATE secpal.tenant_role SET permissions=$1 WHERE name='Operator'", (long)value);

        await Send("prepare", 403, Guid.NewGuid());
        await Seed(db, digest, profile, signer);
        var first = await Prepare();
        Check(first.Credentials.Single() is { CanRead: true, CanWrite: true, Changes: not null }
            && first.Logbook.Books.Length == 1 && first.Logbook.Templates.Length == 1, "Writer");
        Check((await WithoutPng()).CanWrite, "JPEG-only writer");
        await Rights(Reader);
        var reader = await Prepare();
        Check(reader.Credentials.Single() is { CanRead: true, CanWrite: false, Changes: null, PrivateChanges: null }
            && reader.Logbook.Templates.Length == 0 && Ticket(reader.Credentials.Single()).Permissions == (long)Reader, "Reader");

        Check(await WithoutPng() is { CanRead: true, CanWrite: false }, "JPEG-only reader");

        await Rights(TenantPermission.ReadSites | TenantPermission.ReadConfidentialGuardEntry | TenantPermission.CorrectOtherGuardEntry);
        var personal = await Prepare();
        var editor = personal.Credentials.Single();
        Check(editor is { CanRead: false, CanWrite: false, Changes: null, PrivateChanges: not null }
            && Ticket(editor).PrivateChanges == editor.PrivateChanges && personal.Logbook.Books.Length == 0
            && personal.Logbook.Templates.Length == 0 && personal.Logbook.Entries.Length == 0, "Personal-only editor");
        Check(await WithoutPng() is { CanRead: false, CanWrite: false, PrivateChanges: not null }, "JPEG-only private editor");
        await Rights(TenantPermission.ReadSites);
        Check((await Prepare()).Credentials.Length == 0, "Revoked editor");

        await Rights(Writer);
        await Supplements(() => Prepare(), Send, signer, endpoint, db, storage, protection);
        await Rights(Writer | TenantPermission.CreateConfidentialGuardEntry | (TenantPermission)(3L << 53));
        await Budgets(() => Prepare(), Ticket, Execute, protector);
        var conflict = await Send("prepare", 409, Guid.NewGuid());
        Check(JsonSerializer.Deserialize<TenantDenial>(conflict, GuardInput.Json)?.Reason == "offline_snapshot_limit",
            "Wrong snapshot conflict");
        await Execute("UPDATE secpal.work_offline_site_approval SET seconds=0");
        await Send("prepare", 403, Guid.NewGuid());
    }

    private static async Task Supplements(Func<Task<OfflineGrantResponse>> prepare,
        Func<string, int, Guid?, object?, Task<byte[]>> send, ECDsa signer, ECDsa endpoint, NpgsqlConnection db,
        GuardAttachmentStorage storage, GuardAttachmentProtection protection)
    {
        const DSASignatureFormat der = DSASignatureFormat.Rfc3279DerSequence;
        OfflineSubmission Seal(OfflineGrantResponse grant, GuardRecord record, OfflineGuardEntry? target = null,
            OfflineGuardOriginal? original = null, byte[]? photo = null, string kind = "supplemented", string? reason = null)
        {
            var c = grant.Credentials.Single();
            var nonce = RandomNumberGenerator.GetBytes(32);
            var context = Encoding.UTF8.GetBytes($"SecPal WORK offline assertion v1\n{grant.Id:D}\n");
            var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData([.. context, .. nonce]));
            var client = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.get", origin = Origin, challenge });
            byte[] auth = [.. SHA256.HashData(Encoding.UTF8.GetBytes(Host)), 5, 0, 0, 0, 1];
            byte[] assertion = [.. auth, .. SHA256.HashData(client)];
            var start = grant.IssuedAt + 997;
            var end = grant.IssuedAt + 3003;
            var capture = new OfflineCapture(grant.Id, grant.Installation, grant.Endpoint, grant.Tenant, grant.Site,
                grant.Policy, c.Membership, Convert.ToHexStringLower(SHA256.HashData(c.Credential)), start, end, start, end,
                nonce, client, auth, signer.SignData(assertion, HashAlgorithmName.SHA256, der), c.UserHandle, record,
                original == null ? null : [original], Amendment: target == null ? null : new(target.Id, target.Version, kind, reason),
                Target: target?.Target, Timing: new(0, 2000, 2000));
            var payload = JsonSerializer.SerializeToUtf8Bytes(capture, GuardInput.Json);
            return new(c.Ticket, payload, endpoint.SignData(payload, HashAlgorithmName.SHA256, der), true,
                photo == null ? null : [new(original!.Source, photo, original.CapturedAt)]);
        }

        async Task Counts(Guid entry, int events, int photos)
        {
            await using var query = db.Command("""
                SELECT (SELECT count(*) FROM secpal.guard_evidence WHERE entry_id=$1)=$2
                   AND (SELECT count(*) FROM secpal.guard_attachment WHERE entry_id=$1)=$3
                """, entry, events, photos);
            Check(await query.ExecuteScalarAsync() is true, "Wrong event or photo count");
        }

        foreach (var (length, answer, type, source, encoded) in new[]
        {
            (40959, new string('ä', 138) + "//", "image/png", "imported", Png),
            (40960, new string('ä', 138) + "///", "image/png", "imported", Png),
            (40136, "x\u0085", "image/jpeg", "captured", Jpeg)
        })
        {
            var photo = Convert.FromBase64String(encoded);
            var original = new OfflineGuardOriginal(type, photo.Length.ToString(),
                Convert.ToHexStringLower(SHA256.HashData(photo)), source,
                source == "captured" ? GuardInput.WithOffset(DateTimeOffset.UtcNow) : null);
            var basis = await prepare();
            var template = basis.Logbook.Templates.Single();
            var answers = Enumerable.Range(0, 10).ToDictionary(i => $"f{i}", _ => new string('x', 4000));
            var content = new GuardContent("A", "N", JsonSerializer.SerializeToElement(answers));
            var stamp = GuardInput.Instant(DateTime.UtcNow);
            var record = new GuardRecord(Guid.NewGuid(), basis.Logbook.Books.Single().Id, template.CategoryId, template.Version,
                stamp, stamp, content, false, null, null, false, null);
            var created = JsonSerializer.Deserialize<GuardReceipt>(
                await send("submit", 201, null, Seal(basis, record)), GuardInput.Json)!;
            Check(created.State == null, "Ordinary entry withheld");
            var grant = await prepare();
            var target = grant.Logbook.Entries.Single(e => e.Id == created.EntryId);
            OfflineSubmission Supplement(string value, Guid? request = null) => Seal(grant, record with
            {
                RequestId = request ?? Guid.NewGuid(),
                Content = new("A", "M", JsonSerializer.SerializeToElement(new { f10 = value }))
            }, target, original, photo);
            foreach (var blank in new[] { "\u0085", " \u0085 " })
            {
                await send("submit", 400, null, Supplement(blank));
                var correction = record with { RequestId = Guid.NewGuid() };
                await send("submit", 400, null, Seal(grant, correction, target, kind: "corrected", reason: blank));
                await send("submit", 400, null, Seal(grant, correction with { Content = content with { Title = blank } },
                    target, kind: "corrected", reason: "R"));
                await send("submit", 400, null, Seal(grant, correction with
                {
                    Content = new("A", blank, JsonSerializer.SerializeToElement(new { }))
                }, target));
            }
            await send("submit", 400, null, Supplement(new string('x', 4000)));
            await send("submit", 400, null, Supplement(new string('x', 832)));
            await Counts(target.Id, 1, 0);
            var valid = Supplement(answer);
            var id = JsonSerializer.Deserialize<OfflineCapture>(valid.Payload, GuardInput.Json)!.Record.RequestId;
            var probe = new PrivateProbe(valid.Ticket, SHA256.HashData(valid.Payload), valid.Signature, id, Guid.Empty, false);
            async Task Receipt(string state)
            {
                using var result = JsonDocument.Parse(await send("receipt", 200, null, probe));
                var row = result.RootElement;
                Check(row.GetProperty("state").GetString() == state && row.GetProperty("request").GetGuid() == id
                    && row.GetProperty("digest").GetBytesFromBase64().SequenceEqual(probe.Digest), "Unbound receipt");
            }
            await Receipt("unconfirmed");
            await send("submit", 200, null, valid); // Lose the response.
            await Counts(target.Id, 2, 1);
            await Receipt("accepted");
            // Another valid signature for the same request is not its receipt.
            var other = Supplement("different", id);
            await send("receipt", 401, null, probe with { Digest = SHA256.HashData(other.Payload), Signature = other.Signature });
            await send("receipt", 401, null, probe with { Request = record.RequestId });
            await send("submit", 409, null, other);
            await Counts(target.Id, 2, 1);
            using var replay = JsonDocument.Parse(await send("submit", 200, null, valid));
            Check(replay.RootElement.GetProperty("state").GetString() == "accepted", "Retry not acknowledged");
            await Counts(target.Id, 2, 1);
            await Receipt("accepted");
            await Receipt("accepted");
            var current = (await prepare()).Logbook.Entries.Single(e => e.Id == created.EntryId);
            Check(current.Content.Notes == "N\nM" && current.Version != target.Version
                && current.Content.Answers.GetProperty("f10").GetString() == answer
                && JsonSerializer.SerializeToUtf8Bytes(current.Content, GuardInput.Json).Length == length, "Wrong merged version");
            await using var verify = db.Command("""
                SELECT id,wrapped_key,ciphertext_length,ciphertext_digest FROM secpal.guard_attachment
                WHERE entry_id=$1 AND event_id=$2 AND (SELECT count(*) FROM secpal.guard_evidence WHERE entry_id=$1)=2
                """, current.Id, current.Version);
            await using var row = await verify.ExecuteReaderAsync();
            Check(await row.ReadAsync(), "Missing or duplicate supplement");
            var file = new GuardAttachmentOriginal(row.GetGuid(0), original.Type, original.Length,
                original.Sha256, original.Source, original.CapturedAt);
            var encrypted = await storage.ReadAsync(grant.Tenant, file.Id, row.GetInt32(2), row.GetFieldValue<byte[]>(3), default);
            var restored = protection.Decrypt(grant.Tenant, grant.Site, current.Id, current.Version, file,
                row.GetFieldValue<byte[]>(1), encrypted);
            Check(photo.SequenceEqual(restored) && !await row.ReadAsync(), "Changed or duplicate photo");
        }
    }

    private delegate Task ChangeData(string sql, params object[] values);

    private static async Task Budgets(Func<Task<OfflineGrantResponse>> prepare,
        Func<OfflineCredentialGrant, OfflineGrantTicket> ticket, ChangeData change, IDataProtector protector)
    {
        var grant = await prepare();
        var user = grant.Credentials.Single();
        Check(user.Confidential?.Routes.Length == 2 && ticket(user).Confidential != null
            && ticket(user).Duty?.Areas.Length == 1, "Missing duty or routes");
        // Grow real revision lists across the protected 4,096-character ticket
        // boundary. A shorter reissued ticket must carry no duty authority.
        for (var n = 1; n <= 32 && !user.DutyUnavailable; n++)
        {
            var duty = ticket(user).Duty!;
            await change("INSERT INTO secpal.guard_book(tenant_id,site_id,name,general) VALUES ($1,$2,$3,false)",
                grant.Tenant, grant.Site, $"Book {n}");
            grant = await prepare();
            user = grant.Credentials.Single();
            var current = ticket(user);
            var complete = current with { Duty = duty with { Areas = grant.Duty!.Select(a => a.Revision!).ToArray() } };
            var length = protector.Protect(JsonSerializer.Serialize(complete, GuardInput.Json)).Length;
            Check(user.DutyUnavailable == (length > 4096), "Incorrect ticket cutoff");
            if (!user.DutyUnavailable) Check(current.Duty?.Areas.Length == n + 1, "Truncated duty ticket");
        }
        Check(user.DutyUnavailable && ticket(user) is { Duty: null, Confidential: not null, Changes: not null },
            "Oversized duty ticket retained");
        await change("UPDATE secpal.guard_book SET archived_at=now() WHERE NOT general");
        grant = await prepare();

        // Fill with valid forms, not arbitrary response padding. Confidential
        // defaults occur only in the optional catalog, ordinary forms in both.
        async Task AddForms(int count, int bytes, bool confidential)
        {
            var fields = Enumerable.Range(0, 20).Select(i =>
                new GuardField($"f{i}", new("A"), "long", false, [])).ToArray();
            var form = new GuardForm(new("Form"), fields);
            var row = new GuardTemplate(Guid.NewGuid(), null, Guid.NewGuid(), true, confidential, form);
            var extra = bytes - JsonSerializer.SerializeToUtf8Bytes(row, GuardInput.Json).Length - 1;
            for (var i = 0; i < fields.Length && extra > 0; i++)
            {
                var part = Math.Min(extra, 660);
                fields[i] = fields[i] with { Label = new("A" + new string('ä', part / 6) + new string('x', part % 6)) };
                extra -= part;
            }
            Check(extra == 0 && form.IsValid(), "Invalid budget fixture");
            await change("""
                WITH categories AS (
                    INSERT INTO secpal.guard_category(tenant_id,id)
                    SELECT $1,gen_random_uuid() FROM generate_series(1,$2) RETURNING tenant_id,id)
                INSERT INTO secpal.guard_template(tenant_id,category_id,version,configuration,enabled,confidential_default)
                SELECT tenant_id,id,gen_random_uuid(),$3::jsonb,true,$4 FROM categories
                """, grant.Tenant, count, JsonSerializer.Serialize(form, GuardInput.Json), confidential);
        }
        // The baseline excludes the optional history and standalone entries.
        var empty = grant with
        {
            Logbook = grant.Logbook with { Entries = [] },
            Credentials = [grant.Credentials.Single() with { DutyHistory = null }]
        };
        var remaining = 524_000 - JsonSerializer.SerializeToUtf8Bytes(empty, GuardInput.Json).Length;
        var count = remaining / 10000;
        await AddForms(count - 1, 10000, true);
        var last = remaining - (count - 1) * 10000;
        await AddForms(1, last / 2, true);
        await AddForms(1, last - last / 2, true);
        var full = await prepare();
        var size = JsonSerializer.SerializeToUtf8Bytes(full, GuardInput.Json).Length;
        Check(size == 524_000 && full.Duty?.Length == 1 && ticket(full.Credentials.Single()).Duty?.Areas.Length == 1,
            $"Full snapshot: {size} bytes, {full.Duty?.Length} areas");
        await change("UPDATE secpal.tenant SET legal_name=legal_name||'x'");
        var reduced = await prepare();
        Check(reduced.Duty?.Length == 0 && ticket(reduced.Credentials.Single()) is { Duty.Areas.Length: 0, Confidential: not null },
            "Duty fallback did not reissue");
        await AddForms(1, 10000, true);
        var ordinary = await prepare();
        var credential = ordinary.Credentials.Single();
        Check(ordinary.Logbook.ConfidentialTemplates.Length == 0 && credential.Confidential == null
            && credential.OpeningTargets == null && ticket(credential) is { Confidential: null, Changes: not null }
            && credential.CanWrite, "Route fallback retained private or lost ordinary rights");
        await AddForms(53, 10000, false);
    }

    private static async Task Seed(NpgsqlConnection db, byte[] digest, AndroidWorkProfile profile, ECDsa signer)
    {
        var point = signer.ExportParameters(false).Q;
        byte[] cose = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, .. point.X!, 0x22, 0x58, 32, .. point.Y!];
        var form = new GuardForm(new("Photo"), Enumerable.Range(0, 11)
            .Select(i => new GuardField($"f{i}", new($"Field {i}"), "long", false, [])).ToArray());
        await using var tx = await db.BeginTransactionAsync();
        await using var seed = new NpgsqlCommand("""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT FROM secpal.installation WHERE identity_setup_required)
                   OR EXISTS (SELECT FROM secpal.identity_account) THEN
                    RAISE EXCEPTION 'Need a fresh test database';
                END IF;
            END $$;
            UPDATE secpal.installation SET identity_setup_required=false;
            INSERT INTO secpal.installation_identity_continuity(installation_id,origin,database_oid)
                SELECT id,@origin,(SELECT oid FROM pg_database WHERE datname=current_database()) FROM secpal.installation;
            INSERT INTO secpal.tenant(installation_id,legal_name,legal_form,street,postal_code,city,country)
                SELECT id,'Offline','GmbH','Test','12345','Berlin','DE' FROM secpal.installation;
            INSERT INTO secpal.tenant_continuity(tenant_id) SELECT id FROM secpal.tenant;
            INSERT INTO secpal.guard_logbook_admission(tenant_id,authority) SELECT id,gen_random_uuid() FROM secpal.tenant;
            INSERT INTO secpal.customer(tenant_id,reference,legal_name,street,postal_code,city,country)
                SELECT id,'A','Customer','Test','12345','Berlin','DE' FROM secpal.tenant;
            INSERT INTO secpal.customer_site(tenant_id,customer_id,reference,name,street,postal_code,city,country)
                SELECT tenant_id,id,'A','Site','Test','12345','Berlin','DE' FROM secpal.customer;
            INSERT INTO secpal.guard_book(tenant_id,site_id,name,general)
                SELECT tenant_id,id,'General',true FROM secpal.customer_site;
            INSERT INTO secpal.guard_retention_policy(tenant_id,days) SELECT id,30 FROM secpal.tenant;
            INSERT INTO secpal.guard_category(tenant_id,id) SELECT id,gen_random_uuid() FROM secpal.tenant;
            INSERT INTO secpal.guard_template(tenant_id,category_id,version,configuration,enabled,confidential_default)
                SELECT tenant_id,id,gen_random_uuid(),@form::jsonb,true,false FROM secpal.guard_category;
            INSERT INTO secpal.identity_account(id,kind,activated_at)
                SELECT gen_random_uuid(),'user',now() FROM generate_series(1,3);
            INSERT INTO secpal.user_identity(account_id,installation_id,display_name,state)
                SELECT a.id,i.id,'User '||row_number() OVER (ORDER BY a.id),'active'
                FROM secpal.identity_account a CROSS JOIN secpal.installation i;
            INSERT INTO secpal.tenant_membership(installation_id,tenant_id,account_id,tenant_epoch)
                SELECT t.installation_id,t.id,u.account_id,t.authority_epoch FROM secpal.tenant t CROSS JOIN secpal.user_identity u;
            INSERT INTO secpal.tenant_role(tenant_id,name,permissions)
                SELECT id,'Operator',@writer FROM secpal.tenant UNION ALL
                SELECT id,'Recipient',@recipient FROM secpal.tenant;
            INSERT INTO secpal.tenant_assignment(tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,site_id,valid_from)
                SELECT m.tenant_id,m.id,r.id,m.tenant_id,u.authority_epoch,m.tenant_epoch,s.id,now()-interval '1 minute'
                FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id=m.account_id
                JOIN secpal.tenant_role r ON r.tenant_id=m.tenant_id AND (r.name='Operator')=(u.display_name='User 1')
                JOIN secpal.customer_site s ON s.tenant_id=m.tenant_id;
            INSERT INTO secpal.guard_route(tenant_id,site_id,primary_membership,alternate_membership)
                SELECT s.tenant_id,s.id,m.id,n.id FROM secpal.customer_site s
                JOIN secpal.tenant_membership m ON m.tenant_id=s.tenant_id
                JOIN secpal.tenant_membership n ON n.tenant_id=s.tenant_id
                JOIN secpal.user_identity a ON a.account_id=m.account_id AND a.display_name='User 2'
                JOIN secpal.user_identity b ON b.account_id=n.account_id AND b.display_name='User 3';
            INSERT INTO secpal.identity_credential(id,account_id,public_key,signature_counter,account_kind)
                SELECT sha256(@cose),account_id,@cose,0,'user' FROM secpal.user_identity WHERE display_name='User 1';
            INSERT INTO secpal.employee(tenant_id,reference,given_name,family_name)
                SELECT id,'A','Synthetic','Operator' FROM secpal.tenant;
            INSERT INTO secpal.employee_membership(tenant_id,employee_id,membership_id,linked_by)
                SELECT e.tenant_id,e.id,m.id,m.id FROM secpal.employee e JOIN secpal.tenant_membership m ON m.tenant_id=e.tenant_id
                JOIN secpal.identity_credential c ON c.account_id=m.account_id;
            INSERT INTO secpal.employment_period(tenant_id,employee_id,employee_key,starts_on)
                SELECT tenant_id,id,range_key,current_date-2 FROM secpal.employee;
            INSERT INTO secpal.work_offline_site_approval
                (endpoint_id,installation_id,tenant_id,tenant_epoch,site_id,policy_id,method,seconds,decided_by)
                SELECT secpal.register_work_endpoint(t.installation_id,@origin,@digest,@digest,@digest,1,@boot,
                    170000,202612,20261201,20261201,ARRAY['1','2','3'],now()+interval '1 day',
                    'io.secpal','TRUSTED_ENVIRONMENT','TRUSTED_ENVIRONMENT','GENERATED','VERIFIED',true),
                    t.installation_id,t.id,t.authority_epoch,s.id,gen_random_uuid(),'fido2-uv',86400,e.membership_id
                FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
                JOIN secpal.employee_membership e ON e.tenant_id=t.id;
            """, db);
        seed.Parameters.AddWithValue("origin", Origin);
        seed.Parameters.AddWithValue("form", JsonSerializer.Serialize(form, GuardInput.Json));
        seed.Parameters.AddWithValue("writer", (long)Writer);
        seed.Parameters.AddWithValue("recipient", (long)(TenantPermission.ReadSites | TenantPermission.ReadConfidentialGuardEntry));
        seed.Parameters.AddWithValue("cose", cose);
        seed.Parameters.AddWithValue("digest", digest);
        seed.Parameters.AddWithValue("boot", Convert.FromHexString(profile.BootKey));
        await seed.ExecuteNonQueryAsync();
        await tx.CommitAsync();
    }
}
#endif
