// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;

internal static partial class PersonalDocumentFixture
{
    // Exercise the real scoped personnel actions with a synthetic WORK authority.
    // Return the new assignment to the ordinary USER HTTP submission tests.
    private static async Task<DocumentCase> PersonnelRequestAsync(TenantStore tenants, NpgsqlConnection db,
        IdentityProcess process, PersonalDocuments documents, ManagedSession user, DocumentCase target)
    {
        const long rights = (long)(TenantPermission.ReadPersonnel | TenantPermission.ReadEmployment |
            TenantPermission.ReadQualifications | TenantPermission.ManageQualifications);
        var hash = RandomNumberGenerator.GetBytes(32);
        await using var seed = db.Command("""
            WITH staff AS (
                SELECT l.tenant_id, l.employee_id, l.linked_by, m.account_id, m.tenant_epoch, u.authority_epoch, u.generation
                FROM secpal.employee_membership l JOIN secpal.tenant_membership m ON m.id = l.linked_by
                JOIN secpal.user_identity u ON u.account_id = m.account_id WHERE l.id = $1
            ), credential AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
                SELECT $2, account_id, $2, 0, 'user' FROM staff RETURNING id
            ), login AS (
                INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
                SELECT $3, account_id, $4, now() + interval '1 hour', credential.id, generation FROM staff, credential
                RETURNING hash
            ), placement AS (
                INSERT INTO secpal.employee_placement (tenant_id, employee_id, employee_key, establishment_id, starts_on)
                SELECT e.tenant_id, e.id, e.range_key, unit.id, current_date - 2 FROM staff s
                JOIN secpal.employee e ON (e.tenant_id,e.id) = (s.tenant_id,s.employee_id)
                JOIN secpal.establishment unit ON unit.tenant_id = s.tenant_id AND unit.is_default
                RETURNING establishment_id
            ), personnel AS (
                INSERT INTO secpal.tenant_role (tenant_id, name, permissions) SELECT tenant_id, 'Requests', $5 FROM staff
                RETURNING id
            ), grant_staff AS (
                INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id,
                    identity_epoch, tenant_epoch, valid_from, establishment_id)
                SELECT tenant_id, linked_by, personnel.id, tenant_id, authority_epoch, tenant_epoch, now(), establishment_id
                FROM staff, personnel, placement RETURNING id
            )
            SELECT employee_id, linked_by, account_id, establishment_id, grant_staff.id FROM staff, placement, grant_staff
            """, target.Link, RandomNumberGenerator.GetBytes(32), hash, process.Id, rights);
        var (employee, member, account, _, assignment) = (await TenantStore.ReadAsync(seed,
            r => (r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetGuid(3), r.GetGuid(4)), default)).Single();
        var staff = new ManagedSession(account, hash);
        Check(await tenants.SelectAsync(staff, member, default), "select employer");
        Task<IResult> Run(Func<TenantWork, Task<IResult>> action, bool write = true) =>
            tenants.WorkAsync(staff, member, null, write, action, default);
        static int? Code(IResult result) => ((IStatusCodeHttpResult)result).StatusCode;
        Task<IResult> Add() => Run(w => w.AddQualificationAsync(employee, new("First aid", "School", null, null, null)));
        Check(Code(await Add()) == 403, "hardware required");
        // Synthetic assurance state only in this freshly migrated integration DB.
        var model = Guid.NewGuid();
        await using (var hardware = db.Command("""
            WITH metadata AS (
                UPDATE secpal.fido_metadata SET serial = 1, signed_blob = 'synthetic', payload_digest = $1,
                    next_update = current_date + 1, checked_at = now(), known_models = ARRAY[$2::uuid],
                    database_oid = (SELECT oid FROM pg_database WHERE datname = current_database())
                WHERE serial IS NULL RETURNING serial
            ), keys AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind, aaguid, metadata_serial)
                SELECT k, $3, k, 0, 'user', $2, metadata.serial FROM metadata, unnest(ARRAY[$4::bytea,$5::bytea]) k
                RETURNING id
            ), approved AS (
                INSERT INTO secpal.tenant_hardware_set (account_id, id, first_key, second_key)
                SELECT $3, gen_random_uuid(), $4, $5 WHERE (SELECT count(*) FROM keys) = 2 RETURNING id
            )
            INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, expires_at, set_id)
            SELECT $6, $4, now() + interval '5 minutes', id FROM approved
            """, RandomNumberGenerator.GetBytes(32), model, account, RandomNumberGenerator.GetBytes(32),
            RandomNumberGenerator.GetBytes(32), hash))
            Check(await hardware.ExecuteNonQueryAsync() == 1, "synthetic staff hardware");
        Check(Code(await Add()) == 204, "record a claim without any evidence");
        async Task<QualificationSummary> Claim() =>
            ((EmployeeDetails)((IValueHttpResult)await Run(w => w.EmployeeAsync(employee), false)).Value!).Qualifications!
                .Single(q => q.Qualification.Issuer == "School");
        var claim = await Claim();
        var option = claim.Intake!;
        Check(option.PeriodId == target.Period && option.RequestId is null && claim.State == "claimed", "eligible period");
        Task<IResult> Request(string revision) =>
            Run(w => w.ChangeQualificationIntakeAsync(employee, claim.Id, revision, target.DeleteAt, null));
        Check(Code(await Run(w => w.ChangeQualificationIntakeAsync(employee, claim.Id, option.Revision,
            DateTimeOffset.UtcNow.AddMinutes(-1), null))) == 409 &&
            Code(await Run(w => w.ChangeQualificationIntakeAsync(employee, Guid.NewGuid(), option.Revision,
                target.DeleteAt, null))) == 409, "past deadline or other qualification");
        var results = await Task.WhenAll(Request(option.Revision), Request(option.Revision));
        Check(results.Select(Code).Order().SequenceEqual(new int?[] { 201, 409 }), "one concurrent issuance only");
        var issued = (await Claim()).Intake!;
        var first = (await documents.RequestsAsync(user, null, default)).Single();
        Check(issued.RequestId == first.Id && issued.DeleteAt == first.DeleteAt && first.Qualification == "First aid" &&
            (await documents.RequestsAsync(new(account, hash), null, default)).Length == 0, "assignment is not staff access");
        Check(Code(await Run(w => w.ChangeQualificationIntakeAsync(employee, claim.Id, issued.Revision, null, first.Id))) == 204 &&
            (await documents.RequestsAsync(user, null, default)).Length == 0 && Code(await Request(option.Revision)) == 409,
            "withdrawal removes access without reviving the original form");
        Check(Code(await Request(issued.Revision)) == 409, "an old active request is not a new order");
        var next = (await Claim()).Intake!;
        await using var permission = db.Command("UPDATE secpal.tenant_assignment SET revoked_at = now() WHERE id = $1", assignment);
        await permission.ExecuteNonQueryAsync();
        Check(Code(await Request(next.Revision)) == 403, "lost assignment");
        permission.CommandText = "UPDATE secpal.tenant_assignment SET revoked_at = NULL WHERE id = $1";
        await permission.ExecuteNonQueryAsync();
        Check(Code(await Request(next.Revision)) == 201, "fresh request");
        var replacement = (await documents.RequestsAsync(user, null, default)).Single();
        Check(replacement.Id != first.Id && replacement.Link == target.Link && replacement.Period == target.Period &&
            (await Claim()).State == "claimed", "new case, no recognition");
        // Change just the binding, retaining personal access to make sure that
        // neither another person nor even a later link to the same person inherits the case.
        async Task<Guid> Relink(Guid recipient)
        {
            await using var change = db.Command("""
                WITH old AS (
                    UPDATE secpal.employee_membership SET unlinked_at = now()
                    WHERE tenant_id = $1 AND employee_id = $2 AND unlinked_at IS NULL RETURNING *
                )
                INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
                SELECT tenant_id, employee_id, $3, linked_by FROM old RETURNING id
                """, target.Tenant, employee, recipient);
            return (Guid)(await change.ExecuteScalarAsync())!;
        }
        await using var recipient = db.Command("SELECT membership_id FROM secpal.employee_membership WHERE id = $1", target.Link);
        var original = (Guid)(await recipient.ExecuteScalarAsync())!;
        await Relink(member);
        Check((await Claim()).Intake is null && Code(await Request(next.Revision)) == 403 &&
            (await documents.RequestsAsync(staff, null, default)).Length == 0, "no self issue or inherited request");
        var newLink = await Relink(original);
        Check((await documents.RequestsAsync(user, null, default)).Length == 0 &&
            Code(await Request(next.Revision)) == 409, "no old request or old form after relinking");
        Check(Code(await Request((await Claim()).Intake!.Revision)) == 201 &&
            Code(await Run(w => w.AddQualificationEvidenceAsync(employee, claim.Id, "external evidence"))) == 204 &&
            (await Claim()).Intake is null && (await documents.RequestsAsync(user, null, default)).Length == 0,
            "a different evidence version closes the intake");
        Check(Code(await Run(w => w.AddQualificationAsync(employee, new("First aid", "Renewal", null, null, null)))) == 204,
            "new qualification");
        var renewal = ((EmployeeDetails)((IValueHttpResult)await Run(w => w.EmployeeAsync(employee), false)).Value!).Qualifications!
            .Single(q => q.Qualification.Issuer == "Renewal");
        Check(Code(await Run(w => w.ChangeQualificationIntakeAsync(employee, renewal.Id, renewal.Intake!.Revision,
            target.DeleteAt, null))) == 201, "issue renewal for USER submission");
        var result = (await documents.RequestsAsync(user, null, default)).Single();
        Check(result.Link == newLink && result.Period == target.Period && result.Account == user.AccountId,
            "only new link and current employment");
        Console.WriteLine("Scoped personnel issuance, concurrency, withdrawal, link and evidence changes passed.");
        return result;
    }
}
