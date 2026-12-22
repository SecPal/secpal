// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;

internal static class WorkBadgeFixture
{
    // Pair the runtime-role SQL probes with the actual application operations.
    // Seed a separate synthetic tenant and roll back the entire scenario.
    internal static async Task ExerciseAsync(NpgsqlDataSource database)
    {
        await using var db = await database.OpenConnectionAsync();
        await using var transaction = await db.BeginTransactionAsync();
        await using (var seed = db.Command(Seed)) await seed.ExecuteNonQueryAsync();

        Guid tenant, member, site, endpoint;
        ManagedSession session;
        await using (var scope = db.Command("""
            SELECT n.tenant_id, n.membership_id, n.site_id, s.endpoint_id, n.account_id, s.session_hash
            FROM secpal.work_nfc_session s
            CROSS JOIN LATERAL secpal.work_nfc_scope(current_setting('secpal.origin'), s.endpoint_id,
                s.session_hash, s.process_id) n
            WHERE n.tenant_id = secpal.tenant_context()
            """))
        await using (var row = await scope.ExecuteReaderAsync())
        {
            if (!await row.ReadAsync()) throw new InvalidOperationException("No scoped badge session");
            (tenant, member, site, endpoint) = (row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3));
            session = new ManagedSession(row.GetGuid(4), row.GetFieldValue<byte[]>(5));
        }

        async Task<TenantWork> Work()
        {
            var work = await TenantStore.ReadAuthorityAsync(db, session, tenant, member, default, staticNfc: true);
            work.WorkEndpoint = endpoint;
            work.StaticNfcSite = site;
            return work;
        }

        var work = await Work();
        var directory = Value<SiteDirectory>(await work.SitesAsync("", null, null, "active", 0));
        if (directory.Sites.Single().Id != site || Value<SiteDetails>(await work.SiteAsync(site)).Summary.Id != site)
            throw new InvalidOperationException("Badge site selection failed");
        var setup = Value<GuardSetup>(await work.GuardSetupAsync(site));
        if (setup.Permissions != 50593792 || setup.CriticalHardwareVerified || setup.CanReadConfidential)
            throw new InvalidOperationException("Unexpected badge authority");
        var template = setup.Templates.Single();
        var record = new GuardRecord(Guid.CreateVersion7(), setup.Books.Single().Id, template.CategoryId, template.Version,
            GuardInput.Instant(DateTime.UtcNow), null, new GuardContent("Synthetic visit", null, JsonSerializer.SerializeToElement(new { })),
            false, null, null, false, null);
        var receipt = Value<GuardReceipt>(await work.RecordGuardEntryAsync(site, record));
        var change = new GuardChange(Guid.CreateVersion7(), receipt.Version, "corrected", "Synthetic correction",
            record.Content with { Title = "Corrected visit" }, null);
        Denied(await work.ChangeGuardEntryAsync(site, receipt.EntryId, change));
        Denied(await work.GuardHistoryAsync(site, receipt.EntryId, null, false));
        Denied(await work.RecordGuardEntryAsync(site, record with { RequestId = Guid.CreateVersion7(), Confidential = true }));

        await using (var grant = db.Command("""
            UPDATE secpal.tenant_role SET permissions = permissions | $2 WHERE tenant_id = $1
            """, tenant, (long)(TenantPermission.CorrectOwnGuardEntry | TenantPermission.ReadGuardHistory
                | TenantPermission.ReadConfidentialGuardEntry | TenantPermission.ManageGuardBooks | TenantPermission.ExportGuardEvidence)))
            await grant.ExecuteNonQueryAsync();
        work = await Work();
        var revised = Value<GuardSetup>(await work.GuardSetupAsync(site));
        if (!revised.CanReadConfidential || (revised.Permissions & (long)TenantPermission.ManageGuardBooks) != 0)
            throw new InvalidOperationException("Direct recipient and management rights were not separated");
        _ = Value<GuardReceipt>(await work.ChangeGuardEntryAsync(site, receipt.EntryId, change));
        var history = Value<GuardHistoryPage>(await work.GuardHistoryAsync(site, receipt.EntryId, null, false));
        if (history.Changes.Length != 2) throw new InvalidOperationException("Missing original or correction");
        Denied(await work.GuardHistoryAsync(site, receipt.EntryId, null, true));
        await transaction.RollbackAsync();
    }

    private static T Value<T>(IResult result) where T : class =>
        (result as IValueHttpResult)?.Value as T ?? throw new InvalidOperationException($"Expected {typeof(T).Name}");

    private static void Denied(IResult result)
    {
        if (result is not IStatusCodeHttpResult { StatusCode: 404 })
            throw new InvalidOperationException("Unexpected access to protected operation");
    }

    private const string Seed = """
        DO $$
        DECLARE
            installation uuid;
            company uuid;
            epoch uuid;
            guard uuid := gen_random_uuid();
            guard_epoch uuid;
            member uuid;
            employee uuid;
            employee_key bigint;
            customer uuid;
            site uuid;
            alternate uuid;
            role_id uuid;
            category uuid := gen_random_uuid();
            template uuid := gen_random_uuid();
            endpoint uuid;
            badge_grant record;
            native_process uuid := gen_random_uuid();
            native_session bytea := sha256(gen_random_uuid()::text::bytea);
            origin text := 'https://work-badge.synthetic.invalid';
            day date := secpal.business_date('Europe/Berlin', statement_timestamp());
            key_digest bytea := sha256(gen_random_uuid()::text::bytea);
        BEGIN
            UPDATE secpal.installation SET identity_setup_required = false RETURNING id INTO installation;
            INSERT INTO secpal.installation_identity_continuity (installation_id, origin, database_oid)
            VALUES (installation, origin, (SELECT oid FROM pg_database WHERE datname = current_database()))
            ON CONFLICT (installation_id) DO UPDATE SET origin = excluded.origin, database_oid = excluded.database_oid;

            INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
            VALUES (installation, 'Synthetic badge tenant', 'GmbH', 'Teststraße 1', '10115', 'Berlin', 'DE')
            RETURNING id, authority_epoch INTO company, epoch;
            INSERT INTO secpal.tenant_continuity (tenant_id) VALUES (company);
            INSERT INTO secpal.guard_logbook_admission (tenant_id, authority) VALUES (company, gen_random_uuid());

            INSERT INTO secpal.identity_account (id, kind, activated_at)
            VALUES (guard, 'user', statement_timestamp());
            INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
            VALUES (guard, installation, 'Synthetic guard', 'active') RETURNING authority_epoch INTO guard_epoch;
            INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
            VALUES (installation, company, guard, epoch) RETURNING id INTO member;
            INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
            VALUES (company, 'OFFLINE', 'Synthetic', 'Guard') RETURNING id, range_key INTO employee, employee_key;
            INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
            VALUES (company, employee, member, member);
            INSERT INTO secpal.employment_period (tenant_id, employee_id, employee_key, starts_on, ends_before)
            VALUES (company, employee, employee_key, day - 1, day + 1);
            INSERT INTO secpal.customer (tenant_id, reference, legal_name, street, postal_code, city, country)
            VALUES (company, 'OFFLINE', 'Synthetic customer', 'Teststraße 1', '10115', 'Berlin', 'DE') RETURNING id INTO customer;
            INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, street, postal_code, city, country)
            VALUES (company, customer, 'APPROVED', 'Synthetic site', 'Teststraße 1', '10115', 'Berlin', 'DE') RETURNING id INTO site;
            INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, street, postal_code, city, country)
            VALUES (company, customer, 'FOREIGN', 'Other site', 'Teststraße 1', '10115', 'Berlin', 'DE') RETURNING id INTO alternate;
            INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
            VALUES (company, 'Synthetic ordinary guard', 50593792) RETURNING id INTO role_id;
            INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch,
                tenant_epoch, site_id, valid_from, valid_until)
            SELECT company, m.id, role_id, company, u.authority_epoch,
                epoch, site, statement_timestamp() - interval '1 minute', statement_timestamp() + interval '1 hour'
            FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id WHERE m.tenant_id = company;
            INSERT INTO secpal.guard_book (tenant_id, site_id, name, general)
            VALUES (company, site, 'Authorized site book', true), (company, alternate, 'Other site book', true);
            INSERT INTO secpal.guard_category (tenant_id, id) VALUES (company, category);
            INSERT INTO secpal.guard_template (tenant_id, category_id, version, configuration, enabled, confidential_default)
            VALUES (company, category, template, '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}', true, false);

            endpoint := secpal.register_work_endpoint(installation, origin, key_digest, key_digest, key_digest, 1, key_digest,
                170000, 202612, 20261201, 20261201, ARRAY['1','2','3'], statement_timestamp() + interval '2 days',
                'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT', 'GENERATED', 'VERIFIED', true);
            IF endpoint IS NULL OR EXISTS (SELECT FROM secpal.work_offline_site(origin, key_digest)) THEN
                RAISE EXCEPTION 'A qualified device gained offline authority before site approval';
            END IF;
            INSERT INTO secpal.guard_retention_policy (tenant_id, days) VALUES (company, 30);
            INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
            VALUES (installation, company, member, endpoint, 'approved', guard);
            INSERT INTO secpal.work_nfc_policy (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, enabled, decided_by)
            VALUES (endpoint, installation, company, epoch, site, true, member);
            INSERT INTO secpal.work_nfc_credential
                (tenant_id, membership_id, identity_epoch, tenant_epoch, assignment, lookup, protected_identifier, assigned_by)
            SELECT company, member, guard_epoch, epoch, link.id, key_digest, 'synthetic', member
            FROM secpal.employee_membership link WHERE link.membership_id = member;
            SELECT * INTO STRICT badge_grant FROM secpal.work_nfc_people(origin, endpoint, statement_timestamp(),
                statement_timestamp() + interval '15 minutes');
            IF NOT secpal.work_nfc_start_session(origin, endpoint, company, badge_grant.credential_id, member, guard,
                badge_grant.credential_authority, badge_grant.policy_authority, badge_grant.authority_revision,
                native_process, native_session, key_digest)
            THEN RAISE EXCEPTION 'Missing badge session'; END IF;
            PERFORM set_config('secpal.static_nfc_endpoint', replace(endpoint::text, '-', ''), true);
            PERFORM set_config('secpal.tenant', company::text, true);
            PERFORM set_config('secpal.session', encode(native_session, 'hex'), true);
            PERFORM set_config('secpal.process', replace(native_process::text, '-', ''), true);
            PERFORM set_config('secpal.origin', origin, true);
            IF secpal.tenant_context() IS DISTINCT FROM company THEN
                RAISE EXCEPTION 'The authorized badge session could not activate its tenant context';
            END IF;
        END;
        $$;
        """;
}
