// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;
using SecPal.Tenants;
using SecPal.Work;

internal static partial class PersonalDocumentFixture
{
    private static AndroidWorkPolicy IntakePolicy => new(Origin, "", new string('1', 64), 1,
        AndroidWorkProfile.Read("samsung-xcover7-tee")!, 170000, 202611, 20261105, 20261105);

    // Continue the personnel case in a disposable database. Synthetic enrollment and
    // source assertion; real code redemption, native session, selection and authority.
    private static async Task<DocumentCase> AndroidIntakeAsync(TenantStore tenants, NpgsqlDataSource runtime,
        NpgsqlConnection db, IdentityProcess process, PersonalDocuments documents, ManagedSession user, DocumentCase target)
    {
        using var http = new HttpClient();
        var endpoints = new WorkEndpointStore(runtime, process, IntakePolicy, new AndroidAttestationStatus(http));
        await using var seed = db.Command("""
            WITH device AS (
                INSERT INTO secpal.work_endpoint (installation_id, public_key_hash, certificate_hash, application_signer,
                    application_version, boot_key, os_version, os_patch, vendor_patch, boot_patch,
                    attestation_serials, evidence_expires_at)
                SELECT installation_id, $2, $2, $2, 1, $2, 170000, 202611, 20261105, 20261105,
                    ARRAY['1','2'], now() + interval '1 hour' FROM secpal.tenant WHERE id = $1
                RETURNING id, installation_id
            ), live AS (
                INSERT INTO secpal.work_endpoint_live SELECT id FROM device
            ), approval AS (
                INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
                SELECT device.installation_id, $1, r.requested_by, device.id, 'approved', $3
                FROM device, secpal.personal_document_request r WHERE r.id = $4
                RETURNING membership_id, endpoint_id
            )
            SELECT a.membership_id, a.endpoint_id, m.account_id, p.session_hash
            FROM approval a JOIN secpal.tenant_membership m ON m.id = a.membership_id
            JOIN secpal.identity_session s ON s.account_id = m.account_id
            JOIN secpal.tenant_hardware_proof p ON p.session_hash = s.hash
            """, target.Tenant, RandomNumberGenerator.GetBytes(32), user.AccountId, target.Id);
        var (member, endpoint, account, hash) = (await TenantStore.ReadAsync(seed,
            r => (r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetFieldValue<byte[]>(3)), default)).Single();
        var staff = new ManagedSession(account, hash);
        var native = (await endpoints.RedeemAsync(Guid.NewGuid(), staff, endpoint, default))!;
        Check(await tenants.SelectAsync(native, member, default), "native selection");
        Task<IResult> Run(ManagedSession session, Guid device, Func<TenantWork, Task<IResult>> operation) =>
            AndroidQualifications.RunAsync(tenants, session, device, member, operation, default);
        var keys = new EphemeralDataProtectionProvider();
        QualificationPage Page(string? cursor) => QualificationPage.Open(keys, native, endpoint, member, false, cursor)!;
        Task<IResult> List(TenantWork work) => work.AndroidIntakesAsync(Page(null));
        static int? Code(IResult result) => ((IStatusCodeHttpResult)result).StatusCode;
        // Earlier storage scenarios left multiple claims with the same title.
        // Follow every page and identify only the exact request, never its position.
        async Task<List<AndroidIntake>> Choices()
        {
            List<AndroidIntake> choices = [];
            string? cursor = null;
            while (true)
            {
                var response = await Run(native, endpoint, w => w.AndroidIntakesAsync(Page(cursor)));
                var page = (AndroidIntakes)((IValueHttpResult)response).Value!;
                Check(page.Choices.Length <= 25 && (page.Next is null || page.Choices.Length == 25), "bounded choices");
                choices.AddRange(page.Choices);
                if (page.Next is null) return choices;
                cursor = page.Next;
            }
        }
        var active = (await Choices()).Single(item => item.RequestId == target.Id);
        Check(active.Title == "First aid" && active.Reference == "DOC", "actionable request visible");
        var ordinary = (await endpoints.RedeemAsync(Guid.NewGuid(), staff, endpoint, default))!;
        Check(await tenants.SelectAsync(ordinary, member, default) &&
            !await endpoints.HasPersonalProofAsync(ordinary, default) &&
            await endpoints.HasPersonalProofAsync(native, default) &&
            Code(await Run(ordinary, endpoint, List)) == 403, "no personal proof from approved device or prior exchange");
        Task<IResult> Withdraw(TenantWork work) => work.ChangeQualificationIntakeAsync(active.EmployeeId,
            active.QualificationId, active.Revision, null, target.Id);
        Check(Code(await Run(native, Guid.NewGuid(), Withdraw)) == 401 &&
            Code(await Run(ordinary, endpoint, Withdraw)) == 403, "device binding and independent proof");
        Check(Code(await Run(staff, endpoint, List)) == 401, "ordinary session is not an Android session");

        async Task Update(string sql)
        {
            await using var command = db.Command(sql, endpoint);
            Check(await command.ExecuteNonQueryAsync() == 1, "change synthetic authority");
        }
        await Update("UPDATE secpal.work_endpoint_approval SET state = 'suspended' WHERE endpoint_id = $1");
        Check(await endpoints.IsActiveAsync(native, endpoint, default) && Code(await Run(native, endpoint, List)) == 403
            && Code(await Run(native, endpoint, Withdraw)) == 403, "withdrawn device approval with live session");
        await Update("UPDATE secpal.work_endpoint_approval SET state = 'approved' WHERE endpoint_id = $1");
        await using (var move = db.Command("""
            WITH other AS (INSERT INTO secpal.establishment (tenant_id, name) VALUES ($1, 'Other') RETURNING id)
            UPDATE secpal.tenant_assignment SET establishment_id = other.id FROM other
            WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL
            """, target.Tenant, member))
        {
            Check(await move.ExecuteNonQueryAsync() == 1, "move staff to another branch");
            Check(((AndroidIntakes)((IValueHttpResult)await Run(native, endpoint, List)).Value!).Choices.Length == 0
                && Code(await Run(native, endpoint, Withdraw)) == 403, "foreign branch");
            move.CommandText = """
                UPDATE secpal.tenant_assignment SET establishment_id =
                    (SELECT id FROM secpal.establishment WHERE tenant_id = $1 AND is_default)
                WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL
                """;
            Check(await move.ExecuteNonQueryAsync() == 1, "restore staff");
        }
#if SECPAL_ANDROID_WORK_QUALIFICATION
        await using var separate = new QualificationRoutes(tenants, null);
        const string requests = "qualification-requests";
        await separate.SendAsync(native, endpoint, member, "qualification-use", 503);
        await separate.SendAsync(native, endpoint, member, requests, 200);
        await separate.SendAsync(native, endpoint, member, requests, 204, new QualificationWithdrawal(active.Revision),
            active.EmployeeId, active.QualificationId, target.Id);
        Check((await documents.RequestsAsync(user, null, default)).Length == 0, "mapped withdrawal closes USER access");
        var fresh = (await Choices()).Single(item => item.QualificationId == active.QualificationId);
        Check(fresh.RequestId is null, "withdrawn");
        await separate.SendAsync(native, endpoint, member, requests, 201,
            new QualificationRequest(fresh.Revision, target.DeleteAt.UtcDateTime), fresh.EmployeeId, fresh.QualificationId);
#else
        Check(Code(await Run(native, endpoint, Withdraw)) == 204 &&
            (await documents.RequestsAsync(user, null, default)).Length == 0, "native withdrawal closes USER access");
        var fresh = (await Choices()).Single(item => item.QualificationId == active.QualificationId);
        Check(fresh.RequestId is null && Code(await Run(native, endpoint, work =>
            work.ChangeQualificationIntakeAsync(fresh.EmployeeId, fresh.QualificationId, fresh.Revision,
                target.DeleteAt, null))) == 201, "native issuance");
#endif
        var result = (await documents.RequestsAsync(user, null, default)).Single();
        Check(result.Id != target.Id && result.Period == target.Period && result.Link == target.Link, "new USER case");
        var current = (await Choices()).Single(item => item.RequestId == result.Id);
        Task<IResult> Cancel(TenantWork work) => work.ChangeQualificationIntakeAsync(current.EmployeeId,
            current.QualificationId, current.Revision, null, result.Id);
        await Update("UPDATE secpal.work_endpoint_approval SET state = 'revoked' WHERE endpoint_id = $1");
        Check(await endpoints.IsActiveAsync(native, endpoint, default) && Code(await Run(native, endpoint, List)) == 403
            && Code(await Run(native, endpoint, Cancel)) == 403, "revoked approval with live session");
        await Update("UPDATE secpal.work_endpoint_approval SET state = 'approved' WHERE endpoint_id = $1");
        await using var expire = db.Command("UPDATE secpal.tenant_hardware_proof SET expires_at = now() WHERE session_hash = $1", native.Hash);
        Check(await expire.ExecuteNonQueryAsync() == 1 && await endpoints.IsActiveAsync(native, endpoint, default)
            && Code(await Run(native, endpoint, List)) == 403 && Code(await Run(native, endpoint, Cancel)) == 403,
            "approved device is not personal hardware proof");
        // New synthetic assertion for the later independent personnel probes.
        await using var reverify = db.Command("""
            UPDATE secpal.tenant_hardware_proof SET session_hash = $2, expires_at = now() + interval '5 minutes'
            WHERE session_hash = $1
            """, native.Hash, hash);
        Check(await reverify.ExecuteNonQueryAsync() == 1, "new staff proof");
        Console.WriteLine("Android qualification issuance, withdrawal and independent scope, endpoint and proof checks passed.");
        return result;
    }
}
