// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static partial class PersonalDocumentFixture
{
    private static int? StatusCode(IResult result) => ((IStatusCodeHttpResult)result).StatusCode;
    private static T Value<T>(IResult result) => (T)((IValueHttpResult)result).Value!;

    private sealed record UseWork(TenantStore Tenants, PersonalDocuments Documents, ManagedSession Staff, Guid Endpoint,
        Guid Member, Guid Employee, Guid Qualification, Guid RequestId)
    {
        internal async Task<UseWork> ForAsync(NpgsqlConnection db, Guid id)
        {
            await using var find = db.Command("SELECT qualification_id FROM secpal.personal_document_request WHERE id = $1", id);
            return this with { RequestId = id, Qualification = (Guid)(await find.ExecuteScalarAsync())! };
        }

        internal Task<IResult> ReadAsync() => Documents.QualificationUseAsync(Tenants, Staff, Endpoint, Member, Employee, Qualification, RequestId, default);
        internal Task<IResult> ChangeAsync(QualificationUseDecision decision) =>
            Documents.ChangeQualificationUseAsync(Tenants, Staff, Endpoint, Member, Employee, Qualification, RequestId, decision, default);

        internal async Task GrantAsync(Guid view, bool pdf = true)
        {
            var option = Value<QualificationUseOption>(await ReadAsync());
            Check(!option.Released && option.ViewId == view && option.PageCount == 2, "exact accepted selection");
            Check(StatusCode(await ChangeAsync(new(view, option.Revision, true, true, pdf, false))) == 204,
                "explicit grant and PDF decision");
        }

        internal async Task RevokeAsync()
        {
            var option = Value<QualificationUseOption>(await ReadAsync());
            Check(option.Released && StatusCode(await ChangeAsync(new(option.ViewId, option.Revision, false, false, false, true))) == 204,
                "explicit withdrawal");
        }
    }

    // Synthetic identity, endpoint and initial delegation authority only. All
    // assignment, grant and withdrawal operations use the runtime connection.
    private static async Task<UseWork> PrepareUseAsync(WebApplication app, PersonalDocuments service, NpgsqlConnection db,
        Selection selection, Send post)
    {
        var tenants = app.Services.GetRequiredService<TenantStore>();
        var process = app.Services.GetRequiredService<IdentityProcess>();
        var runtime = app.Services.GetRequiredService<NpgsqlDataSource>();
        await using var find = db.Command("""
            SELECT r.tenant_id, r.employee_id, r.qualification_id, r.requested_by, m.account_id, p.session_hash,
                unit.id, other.id, other.account_id, login.hash
            FROM secpal.personal_document_request r JOIN secpal.tenant_membership m ON m.id = r.requested_by
            JOIN secpal.tenant_hardware_set h ON h.account_id = m.account_id
            JOIN secpal.tenant_hardware_proof p ON p.set_id = h.id
            JOIN secpal.establishment unit ON unit.tenant_id = r.tenant_id AND unit.is_default
            JOIN secpal.tenant_membership other ON other.tenant_id = r.tenant_id AND other.id NOT IN (m.id, r.membership_id)
            JOIN secpal.live_user_session login ON login.account_id = other.account_id
            WHERE r.id = $1
            """, selection.Id);
        var (tenant, employee, qualification, member, account, source, unit, adminId, adminAccount, login) =
            (await TenantStore.ReadAsync(find, r => (r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetGuid(3), r.GetGuid(4),
                r.GetFieldValue<byte[]>(5), r.GetGuid(6), r.GetGuid(7), r.GetGuid(8), r.GetFieldValue<byte[]>(9)), default)).Single();
        var admin = new ManagedSession(adminAccount, login);
        var personal = new ManagedSession(account, RandomNumberGenerator.GetBytes(32));
        var endpoint = Guid.NewGuid();
        var wrong = Guid.NewGuid();
        await using (var seed = db.Command("""
            WITH keys AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind, aaguid, metadata_serial)
                SELECT k, $1, k, 0, 'user', known_models[1], serial FROM secpal.fido_metadata, unnest(ARRAY[$2::bytea,$3::bytea]) k
                RETURNING id
            ), approved AS (
                INSERT INTO secpal.tenant_hardware_set (account_id, id, first_key, second_key)
                SELECT $1, gen_random_uuid(), $2, $3 WHERE (SELECT count(*) FROM keys) = 2 RETURNING id
            ), admin_proof AS (
                INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, expires_at, set_id)
                SELECT $4, $2, now() + interval '5 minutes', id FROM approved
            ), device AS (
                INSERT INTO secpal.work_endpoint (id, installation_id, public_key_hash, certificate_hash, application_signer,
                    application_version, boot_key, os_version, os_patch, vendor_patch, boot_patch, attestation_serials, evidence_expires_at,
                    application_id, attestation_security_level, keymint_security_level, key_origin, verified_boot_state, device_locked)
                SELECT $5, id, $2, $3, $12, 1, $13, 170000, 202611, 20261105, 20261105, ARRAY['a1','b2'], now() + interval '1 hour',
                    'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT', 'GENERATED', 'VERIFIED', true FROM secpal.installation
                RETURNING id
            ), live AS (
                INSERT INTO secpal.work_endpoint_live SELECT id FROM device
            ), approval AS (
                INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
                SELECT installation_id, tenant_id, id, $5, 'approved', $1 FROM secpal.tenant_membership WHERE id = $6
            ), copied AS (
                INSERT INTO secpal.identity_session (hash, credential_id, account_id, process_id, expires_at, generation)
                SELECT $7, credential_id, account_id, $11, expires_at, generation FROM secpal.identity_session WHERE hash = $8
                RETURNING hash
            ), proof AS (
                INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, expires_at, set_id)
                SELECT $7, credential_id, expires_at, set_id FROM secpal.tenant_hardware_proof WHERE session_hash = $8
            )
            INSERT INTO secpal.establishment (tenant_id, id, name) VALUES ($9,$10,'Other use area');
            """, adminAccount, RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), login, endpoint,
                member, personal.Hash, source, tenant, wrong, process.Id,
                Convert.FromHexString(IntakePolicy.AppSigner), Convert.FromHexString(IntakePolicy.Profile.BootKey)))
            await seed.ExecuteNonQueryAsync();
        using var http = new HttpClient();
        var endpoints = new WorkEndpointStore(runtime, process, IntakePolicy, new AndroidAttestationStatus(http));
        var staff = (await endpoints.RedeemAsync(Guid.NewGuid(), personal, endpoint, default))!;
        Check(await tenants.SelectAsync(admin, adminId, default) && await tenants.SelectAsync(personal, member, default) &&
            await tenants.SelectAsync(staff, member, default),
            "selected independent staff and role administrator");
        var work = new UseWork(tenants, service, staff, endpoint, member, employee, qualification, selection.Id);
        Task<IResult> Manage(Func<TenantWork, Task<IResult>> action) => tenants.WorkAsync(admin, adminId, null, true, action, default);
        async Task Bootstrap(string name, long mask, int actions)
        {
            await using var seed = db.Command("""
                WITH role AS (
                    INSERT INTO secpal.tenant_role (tenant_id, name, permissions, duty_actions) VALUES ($1,$2,$3,$4) RETURNING id
                )
                INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id,
                    identity_epoch, tenant_epoch, valid_from)
                SELECT $1, m.id, role.id, $1, u.authority_epoch, m.tenant_epoch, now()
                FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id, role WHERE m.id = $5
                """, tenant, name, mask, actions, adminId);
            Check(await seed.ExecuteNonQueryAsync() == 1, "synthetic covering assignment");
        }
#if SECPAL_ANDROID_WORK_QUALIFICATION
        await Bootstrap("Personnel", 65535, 0);
        await MandateCycleAsync(app, db, post, work, endpoints, admin, adminId, unit, wrong);
#endif
        await Bootstrap("Previous", (1L << 62) - 1, 63);
        var request = new DefineTenantRole("Use", 0, QualificationUse: true);
        Task<IResult> Define() => Manage(w => w.DefineRoleAsync(request.Name, request.Combined, request.Actions));
        Check(StatusCode(await Define()) == 403 && StatusCode(await work.ReadAsync()) == 403,
            "neither previous full role nor intake grants use authority");
        await Bootstrap("Delegation", (long)(TenantPermission.ManageRoles | TenantPermission.ManageAssignments |
            TenantPermission.ManageQualificationUse), 0);
        Check(StatusCode(await Define()) == 204, "role editor can define the separate permission");
        async Task<TenantAssignmentDirectory> DirectoryAsync() => Value<TenantAssignmentDirectory>(await Manage(w => w.ListAssignmentsAsync()));
        var directory = await DirectoryAsync();
        var role = directory.Roles.Single(r => r.Name == request.Name);
        var previous = directory.Roles.Single(r => r.Name == "Previous");
        Check(previous is { QualificationUse: false, DutyPermissions: 32767, Permissions: (1L << 53) - 1 } &&
            role is { QualificationUse: true, DutyPermissions: 0, Permissions: 0 } && role.Combined == request.Combined &&
            new DefineTenantRole("All", previous.Permissions, previous.DutyPermissions, true).Combined == long.MaxValue,
            "lossless masks and no duty action alias");
        Task<IResult> Assign(Guid recipient, Guid? establishment, Guid? site = null) =>
            Manage(w => w.AssignAsync(new(recipient, role.Id, null, null, establishment, null, site)));
        Check(StatusCode(await Assign(adminId, unit)) == 403 && StatusCode(await Assign(member, null, wrong)) == 403,
            "no self assignment or site scope");
        Check(StatusCode(await Assign(member, wrong)) == 204 && StatusCode(await work.ReadAsync()) == 403, "wrong unit");
        Check(StatusCode(await Assign(member, unit)) == 204, "scoped delegation");
#if SECPAL_ANDROID_WORK_QUALIFICATION
        // Only this independent grant can now withdraw the release that
        // survived the end of the mandate. RevokeAsync checks it still exists.
        await work.RevokeAsync();
#endif
        Check(StatusCode(await (work with { Staff = personal }).ReadAsync()) == 401 &&
            StatusCode(await (work with { Endpoint = Guid.NewGuid() }).ReadAsync()) == 401 &&
            StatusCode(await (work with { Member = adminId }).ReadAsync()) == 403,
            "no ordinary session, other endpoint or membership");
        await using var self = db.Command("""
            WITH person AS (
                INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
                VALUES ($1,'SELF','Synthetic','Personnel') RETURNING id, range_key
            ), placement AS (
                INSERT INTO secpal.employee_placement (tenant_id, employee_id, employee_key, establishment_id, starts_on)
                SELECT $1,id,range_key,$2,current_date - 1 FROM person
            )
            INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
            SELECT $1,id,$3,$4 FROM person RETURNING employee_id
            """, tenant, unit, member, adminId);
        var own = work with { Employee = (Guid)(await self.ExecuteScalarAsync())! };
        Check(StatusCode(await own.ReadAsync()) == 403, "staff cannot select own submissions");
        var option = Value<QualificationUseOption>(await work.ReadAsync());
        Check(option.RequestId == selection.Id && option.ViewId == selection.ViewId && !option.Released, "no implied release");
        var words = new QualificationUseDecision(option.ViewId, option.Revision, true, true, false, false);
#if SECPAL_ANDROID_WORK_QUALIFICATION
        var unverified = (await endpoints.RedeemAsync(Guid.NewGuid(), personal, endpoint, default))!;
        Check(await tenants.SelectAsync(unverified, member, default), "select approved device without second proof");
        await using var routes = new QualificationRoutes(tenants, service);
        await routes.SendAsync(unverified, endpoint, member, "qualification-use", 403);
        await routes.SendAsync(unverified, endpoint, member, "qualification-use", 403, words, employee, qualification, selection.Id);
#endif
        Check(StatusCode(await work.ChangeAsync(words with { SourceChecked = false })) == 400 &&
            StatusCode(await work.ChangeAsync(words with { Words = false, Pdf = true })) == 400 &&
            StatusCode(await work.ChangeAsync(words with { ViewId = Guid.NewGuid() })) == 409 &&
            StatusCode(await work.ChangeAsync(words with { Revision = "other" })) == 409, "no implicit or mismatched release");
        await using (var approval = db.Command("UPDATE secpal.work_endpoint_approval SET state = 'suspended' WHERE endpoint_id = $1", endpoint))
        {
            await approval.ExecuteNonQueryAsync();
            Check(StatusCode(await work.ChangeAsync(words)) == 403, "current device approval required");
#if SECPAL_ANDROID_WORK_QUALIFICATION
            await routes.SendAsync(staff, endpoint, member, "qualification-use", 403);
            await routes.SendAsync(staff, endpoint, member, "qualification-use", 403, words, employee, qualification, selection.Id);
#endif
            approval.CommandText = "UPDATE secpal.work_endpoint_approval SET state = 'approved' WHERE endpoint_id = $1";
            await approval.ExecuteNonQueryAsync();
        }
        Check(StatusCode(await own.ChangeAsync(words)) == 403, "no self grant via another revision");
        var concurrent = await Task.WhenAll(work.ChangeAsync(words), work.ChangeAsync(words));
        Check(concurrent.Select(StatusCode).Order().SequenceEqual(new int?[] { 204, 409 }) &&
            Value<QualificationUseOption>(await work.ReadAsync()) is { Released: true, Pdf: false }, "one words-only grant");
        var grant = (await DirectoryAsync()).Assignments.Single(a => a.RoleId == role.Id && a.EstablishmentId == unit);
        Check(StatusCode(await Manage(w => w.RevokeAssignmentAsync(grant.Id))) == 204 && StatusCode(await work.ReadAsync()) == 403,
            "revoked assignment, other unit still present");
        Check(StatusCode(await Assign(member, unit)) == 204, "fresh assignment");
        await using (var visibility = db.Command("""
            UPDATE secpal.employment_period SET personal_access = false, personal_access_months = NULL,
                personal_access_epoch = NULL WHERE id = $1
            """, option.PeriodId))
        {
            await visibility.ExecuteNonQueryAsync();
            await work.RevokeAsync();
            Check(StatusCode(await work.ReadAsync()) == 404, "cannot issue while visibility is suspended");
            visibility.CommandText = """
                UPDATE secpal.employment_period p SET personal_access = true, personal_access_months = 0,
                    personal_access_epoch = t.authority_epoch FROM secpal.tenant t WHERE p.tenant_id = t.id AND p.id = $1
                """;
            await visibility.ExecuteNonQueryAsync();
        }
        Check(StatusCode(await work.ChangeAsync(words)) == 409, "withdrawal also invalidates the first form");
        Console.WriteLine("Qualification use: scoped assignment, exact grant, withdrawal, concurrency and mask isolation passed.");
        return work;
    }
}
