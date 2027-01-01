// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static partial class PersonalDocumentFixture
{
    // Synthetic authenticator. The runtime verifies real ES256 assertions,
    // UV, account handles, counters, challenge bindings and eligible key sets.
    private sealed class MandateKey : IDisposable
    {
        private readonly ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private uint counter;

        internal byte[] PublicKey()
        {
            var point = signer.ExportParameters(false).Q;
            return [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, .. point.X!, 0x22, 0x58, 32, .. point.Y!];
        }

        internal JsonElement Sign(JsonElement options, byte[] id, byte[] handle)
        {
            var challenge = options.GetProperty("challenge").GetString();
            var client = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.get", origin = Origin, challenge });
            var rp = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(new Uri(Origin).Host));
            byte[] data = [.. rp, 5, 0, 0, 0, 0];
            BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(33), ++counter);
            byte[] signed = [.. data, .. SHA256.HashData(client)];
            var signature = signer.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            var rawId = Base64Url.EncodeToString(id);
            return JsonSerializer.SerializeToElement(new
            {
                type = "public-key",
                id = rawId,
                rawId,
                clientExtensionResults = new { },
                response = new
                {
                    authenticatorData = Base64Url.EncodeToString(data),
                    clientDataJSON = Base64Url.EncodeToString(client),
                    signature = Base64Url.EncodeToString(signature),
                    userHandle = Base64Url.EncodeToString(handle)
                }
            });
        }

        public void Dispose() => signer.Dispose();
    }

    private sealed class MandateRestrictions : HttpMessageHandler
    {
        internal HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        internal bool Suspended { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(Status)
            {
                Content = new StringContent(Suspended
                    ? """{"entries":{"00B2":{"status":"SUSPENDED"}}}"""
                    : """{"entries":{"ff":{"status":"REVOKED"}}}""")
            });
    }

    private static async Task MandateCycleAsync(WebApplication app, NpgsqlConnection db, Send post, UseWork work,
        WorkEndpointStore endpoints, ManagedSession personnel, Guid requester, Guid unit, Guid otherUnit)
    {
        const string directory = "qualification-mandates";
        const string bridge = "/api/identity/work-mandate";
        const string admin = "/api/identity/tenant-establishment/qualification-mandates";
        var hardware = app.Services.GetRequiredService<TenantHardware>();
        using var key = new MandateKey();
        using var independent = new MandateKey();
        var authority = RandomNumberGenerator.GetBytes(32);
        var secret = IdentitySecrets.Create();

        // Supply only enrollment, the separate installation login and the
        // requester's device approval. No mandate or action proof is seeded.
        await using var seed = db.Command("""
            UPDATE secpal.identity_credential SET public_key = $1 WHERE id =
                (SELECT first_key FROM secpal.tenant_hardware_set WHERE account_id = $2) RETURNING id
            """, key.PublicKey(), personnel.AccountId);
        var credential = (byte[])(await seed.ExecuteScalarAsync())!;
        await using var setup = db.Command("""
            WITH approved AS (
                INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
                SELECT installation_id, tenant_id, id, $1, 'approved', $2 FROM secpal.tenant_membership WHERE id = $3
            ), keys AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, aaguid, metadata_serial)
                SELECT k, account_id, CASE WHEN k = $4 THEN $5 ELSE k END, 0, known_models[1], serial
                FROM secpal.installation_identity_authority, secpal.fido_metadata, unnest(ARRAY[$4::bytea,$6::bytea]) k
                RETURNING id
            )
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
            SELECT $7, account_id, $8, now() + interval '10 minutes', $4, generation
            FROM secpal.installation_identity_authority WHERE (SELECT count(*) FROM keys) = 2 RETURNING account_id
            """, work.Endpoint, personnel.AccountId, requester, authority, independent.PublicKey(),
            RandomNumberGenerator.GetBytes(32), IdentitySecrets.Hash(secret)!, app.Services.GetRequiredService<IdentityProcess>().Id);
        var owner = (Guid)(await setup.ExecuteScalarAsync())!;
        var login = await SessionCookieAsync(app, owner, secret);
        var native = (await endpoints.RedeemAsync(Guid.NewGuid(), personnel, work.Endpoint, default))!;
        Check(await work.Tenants.SelectAsync(native, requester, default), "standing personnel WORK selection");
        var handle = Passkeys.TenantHardwareHandle(personnel.AccountId);
        async Task Prove(ManagedSession session)
        {
            var options = await hardware.BeginAsync(session, false, default);
            var signed = key.Sign(JsonSerializer.Deserialize<JsonElement>(options!), credential, handle);
            Check(await hardware.ProveAsync(session, IdentityEndpoints.ReadCredential<AuthenticatorAssertionRawResponse>(signed),
                default), "fresh personal proof");
        }

        var restrictions = app.Services.GetRequiredService<MandateRestrictions>();
        Check(await app.Services.GetRequiredService<WorkEndpointStore>().FindAsync(work.Endpoint, default) is not null,
            "request endpoint qualifies before the status change");
        await using var routes = new QualificationRoutes(work.Tenants, work.Documents, app.Services);
        Task<byte[]> Work(string route, int status, object? body = null, Guid? endpoint = null) =>
            routes.SendAsync(native, endpoint ?? work.Endpoint, requester, directory + route, status, body);
        Task<HttpResponseMessage> Browser(string route, object body, string? cookie = null, string origin = Origin) =>
            post(route, JsonSerializer.SerializeToUtf8Bytes(body, JsonSerializerOptions.Web), origin: origin,
                media: "application/json", cookie: cookie);
        // Empty is a real result for authorized personnel, not a way to
        // represent missing authority or an expired personal proof.
        Check(JsonSerializer.Deserialize<JsonElement>(await Work("", 200)).GetProperty("items").GetArrayLength() == 0,
            "empty mandate directory");
        foreach (var path in new[] { "", "/members", "/units" })
            await routes.SendAsync(work.Staff, work.Endpoint, work.Member, directory + path, 403);
        var members = JsonSerializer.Deserialize<JsonElement>(await Work("/members", 200)).GetProperty("items")
            .EnumerateArray().Select(m => m.GetProperty("id").GetGuid()).ToArray();
        Check(members.Contains(work.Member) && !members.Contains(requester), "only other members");
        const long reads = (long)(TenantPermission.ReadPersonnel | TenantPermission.ReadEmployment | TenantPermission.ReadQualifications);
        await using var reader = db.Command("""
            UPDATE secpal.tenant_role SET permissions = $1 WHERE name = 'Requests' AND tenant_id =
                (SELECT tenant_id FROM secpal.tenant_membership WHERE id = $2) RETURNING id
            """, reads, work.Member);
        var readerId = (Guid)(await reader.ExecuteScalarAsync())!;
        async Task MinimalRights()
        {
            await using var masks = db.Command("""
                SELECT a.membership_id, r.permissions, a.establishment_id FROM secpal.tenant_assignment a
                JOIN secpal.tenant_role r ON r.id = a.role_id
                WHERE a.membership_id IN ($1,$2) AND a.revoked_at IS NULL
                ORDER BY a.membership_id = $1 DESC
                """, requester, work.Member);
            var held = await TenantStore.ReadAsync(masks, r => (r.GetGuid(0), r.GetInt64(1),
                r.IsDBNull(2) ? (Guid?)null : r.GetGuid(2)), default);
            Check(held.SequenceEqual([(requester, 65535L, null), (work.Member, reads, unit)]), "only personnel and three scoped reads");
        }
        await MinimalRights();
        var target = new MandateTarget(work.Member, unit, DateTime.UtcNow.Date.AddDays(2));
        await Work("/preview", 400, target with { MemberId = requester });
        await Work("/preview", 400, target with { ValidUntil = target.ValidUntil.AddMilliseconds(1) });
        var draft = JsonSerializer.Deserialize<QualificationMandate>(await Work("/preview", 200, target), JsonSerializerOptions.Web)!;
        var request = new MandateAction("request", draft, true);
        await Work("/options", 400, request with { Checked = false });
        await Work("/options", 400, request with { Action = "approve" });
        await Work("/options", 409, request with { Mandate = draft with { MemberName = "Changed" } });
        await Work("/options", 409, request with { Mandate = draft with { ValidUntil = draft.ValidUntil.AddDays(1) } });

        async Task Change(MandateAction action, bool supersede = false)
        {
            var draft = action.Mandate;
            var handoff = JsonSerializer.Deserialize<JsonElement>(await Work("/options", 200, action));
            var ticket = new { ticket = handoff.GetProperty("ticket").GetString() };
            await Work("/verify", 409, ticket);
            using var foreign = await Browser(bridge + "/options", ticket, origin: "https://other.invalid");
            Check(foreign.StatusCode == HttpStatusCode.Forbidden, "wrong origin");
            using var open = await Browser(bridge + "/options", ticket, cookie: "unrelated=1");
            var browser = await Read(open);
            var cookie = open.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
            Check(browser.EnumerateObject().Count() == 3 && browser.GetProperty("action").GetString() == action.Action &&
                browser.GetProperty("fingerprint").GetString() == draft.Fingerprint &&
                (await Browser(bridge + "/options", ticket)).StatusCode == HttpStatusCode.Forbidden, "one-time options");
            var proof = new { ticket.ticket, assertion = key.Sign(browser.GetProperty("options"), credential, handle) };
            Check((await Browser(bridge + "/verify", proof)).StatusCode == HttpStatusCode.Forbidden &&
                (await Browser(bridge + "/verify", proof, cookie)).StatusCode == HttpStatusCode.NoContent &&
                (await Browser(bridge + "/verify", proof, cookie)).StatusCode == HttpStatusCode.Forbidden,
                "browser-bound one-use transfer");
            await Work("/verify", 409, ticket, Guid.NewGuid());
            if (supersede)
            {
                // A new challenge for another valid statement invalidates this exact return.
                var another = JsonSerializer.Deserialize<QualificationMandate>(await Work("/preview", 200, target),
                    JsonSerializerOptions.Web)!;
                await Work("/options", 200, action with { Mandate = another });
                await Work("/verify", 403, ticket);
                return;
            }
            var receipt = JsonSerializer.Deserialize<JsonElement>(await Work("/verify", 200, ticket));
            Check(receipt.GetProperty("requestId").GetGuid() == draft.RequestId &&
                receipt.GetProperty("fingerprint").GetString() == draft.Fingerprint &&
                !await endpoints.HasPersonalProofAsync(native, default), "exact effect consumes proof");
            await Work("/verify", 409, ticket);
        }

        await Change(request, supersede: true);
        await Change(request);
        await Work("", 403);
        Check(StatusCode(await work.ReadAsync()) == 403, "pending is not active");
        var review = draft.Review();
        Check((await Browser(admin + "/review", review)).StatusCode == HttpStatusCode.Forbidden, "no USER confirmation");
        var pending = await Read(await Browser(admin + "/review", review, login));
        Check(pending.GetProperty("state").GetString() == "pending" &&
            pending.GetProperty("memberId").GetGuid() == work.Member, "independent exact review");
        Check((await Browser(admin + "/options", review, login)).StatusCode == HttpStatusCode.Forbidden, "no blind approval");
        review = review with { Checked = true };
        async Task<JsonElement> SignApproval(MandateReview selected)
        {
            var options = await Read(await Browser(admin + "/options", selected, login));
            return independent.Sign(options, authority, owner.ToByteArray());
        }
        var altered = new { request = review with { RequestId = Guid.NewGuid() }, assertion = await SignApproval(review) };
        Check((await Browser(admin + "/verify", altered, login)).StatusCode == HttpStatusCode.Forbidden &&
            (await Browser(admin + "/verify", new { request = review, altered.assertion }, login)).StatusCode == HttpStatusCode.Forbidden,
            "different request consumes the challenge without approval");
        async Task Verify(MandateReview selected, JsonElement assertion, HttpStatusCode expected, string reason)
        {
            using var response = await Browser(admin + "/verify", new { request = selected, assertion }, login);
            Check(response.StatusCode == expected, $"{reason}: expected {expected}, got {response.StatusCode}");
        }
        foreach (var suspended in new[] { true, false })
        {
            var signed = await SignApproval(review);
            restrictions.Suspended = suspended;
            restrictions.Status = suspended ? HttpStatusCode.OK : HttpStatusCode.ServiceUnavailable;
            await Verify(review, signed, HttpStatusCode.Forbidden, suspended ? "attestation suspended" : "unknown status");
            restrictions.Suspended = false;
            restrictions.Status = HttpStatusCode.OK;
            await Verify(review, signed, HttpStatusCode.Forbidden, "failed approval consumed the challenge");
            Check(StatusCode(await work.ReadAsync()) == 403 &&
                (await Read(await Browser(admin + "/review", review, login))).GetProperty("state").GetString() == "pending",
                "status failure leaves request pending");
        }
        var approval = await SignApproval(review);
        Check(!await endpoints.HasPersonalProofAsync(native, default), "no renewed applicant proof");
        await Verify(review, approval, HttpStatusCode.NoContent, "fresh approval");
        await Verify(review, approval, HttpStatusCode.Forbidden, "no repeat approval");

        const string use = "qualification-use";
        Task<byte[]> List(int status) => routes.SendAsync(work.Staff, work.Endpoint, work.Member, use, status,
            new { reference = "DOC" });
        async Task<AndroidIntake> Select()
        {
            var page = JsonSerializer.Deserialize<AndroidIntakes>(await List(200), JsonSerializerOptions.Web)!;
            var choice = page.Choices.Single(c => c.QualificationId == work.Qualification);
            Check(choice.RequestId == work.RequestId && choice.EmployeeId == work.Employee, "discover accepted case by reference");
            return choice;
        }
        Task<byte[]> Decision(AndroidIntake choice, int status, QualificationUseDecision? body = null) =>
            routes.SendAsync(work.Staff, work.Endpoint, work.Member, use, status, body,
                choice.EmployeeId, choice.QualificationId, choice.RequestId);
        async Task<QualificationUseOption> Inspect(AndroidIntake choice)
        {
            var option = JsonSerializer.Deserialize<QualificationUseOption>(await Decision(choice, 200), JsonSerializerOptions.Web)!;
            Check(option.Revision == choice.Revision && option.RequestId == choice.RequestId, "exact list selection");
            return option;
        }
        await MinimalRights();
        var first = await Select();
        var option = await Inspect(first);
        Check(!option.Released, "no automatic release");
        await Decision(first, 204, new(option.ViewId, option.Revision, true, true, false, false));
        var open = await Select();
        var current = await Inspect(open);
        Check(current.Released && !current.Pdf, "individual release from mandate");
        var withdraw = new QualificationUseDecision(current.ViewId, current.Revision, false, false, false, true);

        await Prove(personnel);
        Task<IResult> Manage(TenantPermission permission, Func<TenantWork, Task<IResult>> action) =>
            work.Tenants.WorkAsync(personnel, requester, permission, true, action, default);
        async Task Assign(Guid role, Guid? area) =>
            Check(StatusCode(await Manage(TenantPermission.ManageAssignments,
                w => w.AssignAsync(new(work.Member, role, null, null, area, null, null)))) == 204, "assign through personnel");
        await CheckDelegationAsync(db, work, draft, Manage, Assign);

        // A second, pending request and an active grant must both end on
        // membership suspension. Keep the already signed approval open.
        await Prove(native);
        async Task<QualificationMandate> Request(Guid area)
        {
            var next = JsonSerializer.Deserialize<QualificationMandate>(
                await Work("/preview", 200, target with { EstablishmentId = area }), JsonSerializerOptions.Web)!;
            await Change(new("request", next, true));
            return next;
        }
        var pendingOther = (await Request(otherUnit)).Review() with { Checked = true };
        var pendingProof = await SignApproval(pendingOther);
        foreach (var state in new[] { "suspended", "active" })
            Check(StatusCode(await Manage(TenantPermission.ManageMemberships,
                w => w.ChangeMembershipAsync(work.Member, state))) == 204, "membership " + state);
        await Assign(readerId, unit);
        await MinimalRights();
        await Verify(pendingOther, pendingProof, HttpStatusCode.Forbidden, "pending ended on suspension");
        async Task Denied(AndroidIntake selected, QualificationUseDecision decision)
        {
            await List(403);
            await Decision(selected, 403);
            await Decision(selected, 403, decision);
        }
        await Denied(open, withdraw);
        await Prove(native);
        Check(JsonSerializer.Deserialize<JsonElement>(await Work("", 200)).GetProperty("items").GetArrayLength() == 0,
            "neither mandate returns");
        var fresh = await Request(unit);
        var replacement = fresh.Review() with { Checked = true };
        await Verify(replacement, await SignApproval(replacement), HttpStatusCode.NoContent, "new independent confirmation");
        await Decision(open, 409, withdraw);
        var renewed = await Select();
        var preserved = await Inspect(renewed);
        Check(preserved.Released && preserved.ViewId == current.ViewId && preserved.Revision != current.Revision,
            "new mandate, same release, new selection");
        await Decision(renewed, 204, withdraw with { Revision = preserved.Revision });
        var next = await Select();
        var available = await Inspect(next);
        Check(!available.Released, "withdrawn under replacement mandate");
        await Decision(next, 204, new(available.ViewId, available.Revision, true, true, false, false));
        var last = await Select();
        var released = await Inspect(last);
        Check(released.Released, "released under replacement mandate");
        await Prove(native);
        var list = JsonSerializer.Deserialize<JsonElement>(await Work("", 200));
        var active = list.GetProperty("items").EnumerateArray().Single().Deserialize<QualificationMandate>(JsonSerializerOptions.Web)!;
        Check(active == (fresh with { State = "active" }), "same mandate in WORK");
        await Change(new("revoke", active, true));
        await Denied(last, withdraw with { Revision = released.Revision });
        await Prove(personnel);
        await using var restore = db.Command("UPDATE secpal.tenant_role SET permissions = $1 WHERE id = $2",
            reads | (long)TenantPermission.ManageQualifications, readerId);
        Check(await restore.ExecuteNonQueryAsync() == 1, "restore intake right for independent role tests");
        Console.WriteLine("WORK mandate: endpoint status, minimal rights, delegation, membership, fresh approval and withdrawal passed.");
    }

    private static async Task CheckDelegationAsync(NpgsqlConnection db, UseWork work, QualificationMandate draft,
        Func<TenantPermission, Func<TenantWork, Task<IResult>>, Task<IResult>> manage, Func<Guid, Guid?, Task> assign)
    {
        const long management = (long)(TenantPermission.ManageRoles | TenantPermission.ManageAssignments);
        Check(StatusCode(await manage(TenantPermission.ManageRoles, w => w.DefineRoleAsync("Editor", management, 0))) == 204,
            "define management role");
        await using var find = db.Command("SELECT id FROM secpal.tenant_role WHERE tenant_id = $1 AND name = 'Editor'", draft.TenantId);
        await assign((Guid)(await find.ExecuteScalarAsync())!, null);
        // Existing definition only; nobody holds the bit through an assignment.
        await using var seed = db.Command("""
            INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES ($1,'Unassigned use',1::bigint << 62) RETURNING id
            """, draft.TenantId);
        var role = (Guid)(await seed.ExecuteScalarAsync())!;
        Task<IResult> Edit(TenantPermission permission, Func<TenantWork, Task<IResult>> action) =>
            work.Tenants.WorkAsync(work.Staff, work.Member, permission, true, action, default, work.Endpoint);
        var definition = await Edit(TenantPermission.ManageRoles,
            w => w.DefineRoleAsync("Forward", (long)TenantPermission.ManageQualificationUse, 0));
        var assignment = await Edit(TenantPermission.ManageAssignments,
            w => w.AssignAsync(new(draft.RequesterId, role, null, draft.ValidUntil, draft.EstablishmentId, null, null)));
        foreach (var result in new[] { definition, assignment })
            Check(StatusCode(result) == 403 && Value<TenantDenial>(result).Reason == "delegation",
                "active mandate cannot cover definition or assignment even in its own area and term");
    }
}
#endif
