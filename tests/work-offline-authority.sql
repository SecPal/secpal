-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Run only against the disposable migrated integration database.
BEGIN;
SET LOCAL ROLE secpal_migration;

DO $$
DECLARE
    installation uuid;
    company uuid;
    epoch uuid;
    guard uuid := gen_random_uuid();
    guard_epoch uuid;
    member uuid;
    no_employment uuid := gen_random_uuid();
    other_epoch uuid;
    employee uuid;
    employee_key bigint;
    customer uuid;
    site uuid;
    alternate uuid;
    role_id uuid;
    membership_manager_role uuid;
    site_manager_role uuid;
    authority_set uuid := gen_random_uuid();
    hardware_model uuid := gen_random_uuid();
    hardware_first bytea := sha256('synthetic tenant hardware first'::bytea);
    hardware_second bytea := sha256('synthetic tenant hardware second'::bytea);
    category uuid := gen_random_uuid();
    template uuid := gen_random_uuid();
    endpoint uuid;
    badge uuid;
    badge_lookup bytea := sha256('synthetic badge lookup'::bytea);
    badge_grant record;
    other_company uuid;
    other_member uuid;
    other_site uuid;
    browser_session bytea := sha256('synthetic badge operator session'::bytea);
    other_session bytea := sha256('synthetic other operator session'::bytea);
    native_process uuid := gen_random_uuid();
    native_session bytea := sha256('synthetic native session'::bytea);
    native_code bytea := sha256('synthetic native code'::bytea);
    policy uuid := gen_random_uuid();
    admission uuid := gen_random_uuid();
    zone text := 'Europe/Berlin';
    origin text := 'https://work-offline.synthetic.invalid';
    day date := secpal.business_date(zone, statement_timestamp());
    key_digest bytea := sha256('synthetic endpoint'::bytea);
    credential bytea := sha256('synthetic employee key'::bytea);
    other_credential bytea := sha256('synthetic other key'::bytea);
    expires timestamptz := statement_timestamp() + interval '13 hours';
BEGIN
    UPDATE secpal.installation SET identity_setup_required = false RETURNING id INTO installation;
    INSERT INTO secpal.installation_identity_continuity (installation_id, origin, database_oid)
    VALUES (installation, origin, (SELECT oid FROM pg_database WHERE datname = current_database()))
    ON CONFLICT (installation_id) DO UPDATE SET origin = excluded.origin, database_oid = excluded.database_oid;

    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
    VALUES (installation, 'Synthetic offline tenant', 'GmbH', 'Teststraße 1', '10115', 'Berlin', 'DE')
    RETURNING id, authority_epoch INTO company, epoch;
    INSERT INTO secpal.tenant_continuity (tenant_id) VALUES (company);
    INSERT INTO secpal.guard_logbook_admission (tenant_id, authority) VALUES (company, admission);

    INSERT INTO secpal.identity_account (id, kind, activated_at)
    VALUES (guard, 'user', statement_timestamp()), (no_employment, 'user', statement_timestamp());
    INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
    VALUES (guard, installation, 'Synthetic guard', 'active') RETURNING authority_epoch INTO guard_epoch;
    INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
    VALUES (no_employment, installation, 'Synthetic unlinked user', 'active') RETURNING authority_epoch INTO other_epoch;
    INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
    VALUES (credential, guard, credential, 0, 'user'), (other_credential, no_employment, other_credential, 0, 'user');
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    VALUES (installation, company, guard, epoch) RETURNING id INTO member;
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    VALUES (installation, company, no_employment, epoch);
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
        epoch, site, statement_timestamp() - interval '1 minute', expires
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
    INSERT INTO secpal.work_offline_site_approval
        (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, policy_id, method, seconds, decided_by)
    VALUES (endpoint, installation, company, epoch, site, policy, 'fido2-uv', 86400, member);

    IF (SELECT count(*) FROM secpal.work_offline_people(origin, key_digest)) <> 1
        OR NOT EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest) p
            WHERE p.membership_id = member AND p.credential_id = credential AND p.permissions = 50593792
                AND p.expires_at = least(expires, (day + 1)::timestamp AT TIME ZONE zone))
        OR EXISTS (SELECT FROM secpal.work_offline_people('https://other.invalid', key_digest))
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin, other_credential))
    THEN RAISE EXCEPTION 'Employment, credential, scope or known expiry was not enforced'; END IF;

    -- The runtime must not write an assignment outside the issuer's tenant.
    SET LOCAL ROLE secpal_runtime;
    BEGIN
        INSERT INTO secpal.work_nfc_identifier_key VALUES (company, 'synthetic wrapped key');
        RAISE EXCEPTION 'Badge lookup key created without a tenant context';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    SET LOCAL ROLE secpal_migration;

    IF EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest))
    THEN RAISE EXCEPTION 'Static NFC was available before explicit employer authorization'; END IF;

    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
    VALUES (installation, 'Synthetic second tenant', 'GmbH', 'Teststraße 1', '10115', 'Berlin', 'DE')
    RETURNING id INTO other_company;
    INSERT INTO secpal.tenant_continuity VALUES (other_company);
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    SELECT installation, t.id, no_employment, t.authority_epoch FROM secpal.tenant t WHERE t.id = other_company
    RETURNING id INTO other_member;
    INSERT INTO secpal.customer (tenant_id, reference, legal_name, street, postal_code, city, country)
    VALUES (other_company, 'OTHER', 'Synthetic second customer', 'Teststraße 1', '10115', 'Berlin', 'DE') RETURNING id INTO customer;
    INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, street, postal_code, city, country)
    VALUES (other_company, customer, 'OTHER', 'Synthetic second tenant site', 'Teststraße 1', '10115', 'Berlin', 'DE') RETURNING id INTO other_site;
    INSERT INTO secpal.identity_session (credential_id, hash, account_id, process_id, expires_at, generation)
    SELECT c.id, CASE WHEN u.account_id = guard THEN browser_session ELSE other_session END, u.account_id,
        native_process, statement_timestamp() + interval '10 minutes', u.generation
    FROM secpal.user_identity u JOIN secpal.identity_credential c ON c.account_id = u.account_id
    WHERE u.account_id IN (guard, no_employment);
    INSERT INTO secpal.tenant_selection (session_hash, tenant_id, membership_id)
    VALUES (browser_session, company, member), (other_session, other_company, other_member);
    PERFORM set_config('secpal.process', replace(native_process::text, '-', ''), true);
    PERFORM set_config('secpal.origin', origin, true);

    INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
    VALUES (installation, company, member, endpoint, 'approved', guard);
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (company, 'Synthetic membership management', 4)
    RETURNING id INTO membership_manager_role;
    INSERT INTO secpal.tenant_assignment
        (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    VALUES (company, member, membership_manager_role, company, guard_epoch, epoch, statement_timestamp());
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (company, 'Synthetic site management', 524288)
    RETURNING id INTO site_manager_role;
    INSERT INTO secpal.tenant_assignment
        (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    VALUES (company, member, site_manager_role, company, guard_epoch, epoch, site, statement_timestamp());

    PERFORM set_config('secpal.tenant', other_company::text, true);
    PERFORM set_config('secpal.session', encode(other_session, 'hex'), true);
    SET LOCAL ROLE secpal_runtime;
    IF secpal.tenant_context() IS DISTINCT FROM other_company
        OR secpal.work_nfc_enable_policy(other_session, native_process, origin, endpoint, other_site, other_member)
    THEN RAISE EXCEPTION 'Another tenant approval allowed the first policy claim'; END IF;
    BEGIN
        INSERT INTO secpal.work_nfc_identifier_key VALUES (company, 'synthetic wrapped key');
        RAISE EXCEPTION 'Badge lookup key created under a different tenant';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    PERFORM set_config('secpal.tenant', company::text, true);
    PERFORM set_config('secpal.session', encode(browser_session, 'hex'), true);
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'NFC policy activation bypassed the tenant hardware proof'; END IF;
    SET LOCAL ROLE secpal_migration;
    UPDATE secpal.fido_metadata SET serial = 1, signed_blob = 'synthetic fixture',
        payload_digest = sha256('synthetic fixture'::bytea), next_update = current_date + 1,
        checked_at = statement_timestamp(), database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()),
        known_models = ARRAY[hardware_model], outcome = 'accepted';
    INSERT INTO secpal.identity_credential
        (id, account_id, public_key, signature_counter, account_kind, aaguid, metadata_serial, attested_at)
    VALUES (hardware_first, guard, hardware_first, 0, 'user', hardware_model, 1, statement_timestamp()),
        (hardware_second, guard, hardware_second, 0, 'user', hardware_model, 1, statement_timestamp());
    INSERT INTO secpal.tenant_hardware_set (account_id, id, first_key, second_key)
    VALUES (guard, authority_set, hardware_first, hardware_second);
    INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, set_id, expires_at)
    VALUES (browser_session, hardware_first, authority_set, statement_timestamp() + interval '5 minutes');
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, alternate, member)
    THEN RAISE EXCEPTION 'NFC policy activation bypassed site management authority'; END IF;
    SET LOCAL ROLE secpal_migration;
    UPDATE secpal.tenant_hardware_proof SET expires_at = statement_timestamp() - interval '1 second'
        WHERE session_hash = browser_session;
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'Expired hardware proof enabled NFC'; END IF;
    SET LOCAL ROLE secpal_migration;
    UPDATE secpal.tenant_hardware_proof SET expires_at = statement_timestamp() + interval '5 minutes'
        WHERE session_hash = browser_session;
    UPDATE secpal.tenant_role SET permissions = 1 WHERE id = membership_manager_role AND tenant_id = company;
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'Revoked management authority enabled NFC'; END IF;
    SET LOCAL ROLE secpal_migration;
    UPDATE secpal.tenant_role SET permissions = 4 WHERE id = membership_manager_role AND tenant_id = company;
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, other_site, member)
        OR NOT secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'The policy enable failed to enforce the approved tenant and site'; END IF;
    -- Exercise the same FORCE RLS writes as the two-step assignment, including
    -- the one-use enrollment and the assigned event, with no migration grants.
    INSERT INTO secpal.work_nfc_enrollment (endpoint_id, tenant_id, policy_authority, membership_id,
        identity_epoch, assignment, issued_by, issued_session, issued_process, expires_at)
    SELECT endpoint, company, p.authority, member, guard_epoch, link.id, member,
        browser_session, native_process, statement_timestamp() + interval '2 minutes'
    FROM secpal.work_nfc_policy p JOIN secpal.employee_membership link ON link.tenant_id = p.tenant_id
    WHERE p.endpoint_id = endpoint AND link.membership_id = member;
    IF NOT EXISTS (SELECT FROM secpal.work_nfc_pending(origin, endpoint))
    THEN RAISE EXCEPTION 'The authorized enrollment was not ready'; END IF;
    INSERT INTO secpal.work_nfc_identifier_key VALUES (company, 'synthetic wrapped key');
    INSERT INTO secpal.work_nfc_credential
        (tenant_id, membership_id, identity_epoch, tenant_epoch, assignment, lookup, protected_identifier, assigned_by)
    SELECT n.tenant_id, n.membership_id, n.identity_epoch, p.tenant_epoch, n.assignment,
        badge_lookup, 'synthetic encrypted badge', n.issued_by
    FROM secpal.work_nfc_enrollment n JOIN secpal.work_nfc_policy p ON (p.endpoint_id,p.tenant_id,p.authority)
        = (n.endpoint_id,n.tenant_id,n.policy_authority)
    WHERE n.endpoint_id = endpoint AND n.expires_at > statement_timestamp() AND p.enabled
    RETURNING id INTO STRICT badge;
    INSERT INTO secpal.work_nfc_credential_event (tenant_id, credential_id, actor, action)
        VALUES (company, badge, member, 'assigned');
    DELETE FROM secpal.work_nfc_enrollment WHERE endpoint_id = endpoint;
    IF NOT FOUND OR EXISTS (SELECT FROM secpal.work_nfc_pending(origin, endpoint))
        OR NOT EXISTS (SELECT FROM secpal.work_nfc_credential_event WHERE credential_id = badge AND action = 'assigned')
    THEN RAISE EXCEPTION 'Assignment failed to consume the enrollment or retain the event'; END IF;
    BEGIN
        UPDATE secpal.work_nfc_policy SET site_id = alternate WHERE endpoint_id = endpoint;
        RAISE EXCEPTION 'Runtime could rebind the enabled policy directly';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE secpal.work_nfc_policy SET enabled = true WHERE endpoint_id = endpoint;
        RAISE EXCEPTION 'Runtime could write an enabled policy without the checked function';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    SET LOCAL ROLE secpal_migration;
    INSERT INTO secpal.tenant_assignment
        (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    VALUES (company, member, site_manager_role, company, guard_epoch, epoch, alternate, statement_timestamp());
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, alternate, member)
        OR NOT EXISTS (SELECT FROM secpal.work_nfc_active_policy(origin, endpoint) p WHERE p.site_id = site)
    THEN RAISE EXCEPTION 'An issued badge carried over to a different endpoint site'; END IF;
    SET LOCAL ROLE secpal_migration;

    UPDATE secpal.work_endpoint_approval SET state = 'suspended'
    WHERE (tenant_id, membership_id, endpoint_id) = (company, member, endpoint);
    SET LOCAL ROLE secpal_runtime;
    IF EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest))
    THEN RAISE EXCEPTION 'Static NFC bypassed the personal endpoint approval'; END IF;
    UPDATE secpal.work_nfc_policy SET enabled = false WHERE tenant_id = secpal.tenant_context() AND endpoint_id = endpoint;
    IF NOT FOUND OR secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'Suspension prevented withdrawal or allowed re-enabling the policy'; END IF;
    SET LOCAL ROLE secpal_migration;

    INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
    VALUES (installation, other_company, other_member, endpoint, 'approved', no_employment);
    PERFORM set_config('secpal.tenant', other_company::text, true);
    PERFORM set_config('secpal.session', encode(other_session, 'hex'), true);
    SET LOCAL ROLE secpal_runtime;
    IF secpal.work_nfc_enable_policy(other_session, native_process, origin, endpoint, other_site, other_member)
    THEN RAISE EXCEPTION 'A second tenant took ownership of a disabled policy'; END IF;
    SET LOCAL ROLE secpal_migration;
    IF NOT EXISTS (SELECT FROM secpal.work_nfc_policy p WHERE (p.endpoint_id, p.tenant_id, p.site_id) = (endpoint, company, site)
        AND NOT p.enabled)
    THEN RAISE EXCEPTION 'The rejected change modified the original policy'; END IF;

    UPDATE secpal.work_endpoint_approval SET state = 'approved'
    WHERE (tenant_id, membership_id, endpoint_id) = (company, member, endpoint);
    PERFORM set_config('secpal.tenant', company::text, true);
    PERFORM set_config('secpal.session', encode(browser_session, 'hex'), true);
    SET LOCAL ROLE secpal_runtime;
    IF NOT secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'The policy owner could not re-enable after restoring approval'; END IF;
    SET LOCAL ROLE secpal_migration;
    PERFORM set_config('secpal.tenant', '', true);
    PERFORM set_config('secpal.session', '', true);
    PERFORM set_config('secpal.process', '', true);
    PERFORM set_config('secpal.origin', '', true);
    DELETE FROM secpal.identity_session WHERE hash IN (browser_session, other_session);

    SELECT * INTO STRICT badge_grant FROM secpal.work_nfc_people(origin, endpoint, statement_timestamp(),
        statement_timestamp() + interval '15 minutes');
    IF badge_grant.account_id <> guard OR badge_grant.credential_id <> badge OR badge_grant.permissions <> 50593792
        OR NOT EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest) p
            WHERE p.credential_id = badge AND p.membership_id = member AND p.permissions = badge_grant.permissions)
        OR NOT EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest) p WHERE p.credential_id = credential)
        OR EXISTS (SELECT FROM secpal.work_offline_nfc_people('https://other.invalid', key_digest))
    THEN RAISE EXCEPTION 'Static NFC changed ordinary permissions, mixed credentials or origin isolation'; END IF;
    IF EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest, true) p
            WHERE p.credential_id = uuid_send(badge) AND (p.permissions & 2147483648) <> 0)
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest, false, true) p
            WHERE p.credential_id = uuid_send(badge) AND (p.permissions & 1006632960) <> 0)
    THEN RAISE EXCEPTION 'The ordinary badge acquired correction or private rights'; END IF;
    -- The same site role, not the method, supplies the specific capabilities.
    UPDATE secpal.tenant_role SET permissions = 50593792 | 67108864 | 2147483648 | 4294967296 | 34359738368
        WHERE tenant_id = company AND id = role_id;
    IF (SELECT count(*) FROM secpal.work_offline_people(origin, key_digest, false, true) p
            WHERE p.membership_id = member AND (p.permissions & 67108864) <> 0 AND (p.permissions & 134217728) = 0) <> 2
        OR (SELECT count(*) FROM secpal.work_offline_people(origin, key_digest, true) p
            WHERE p.membership_id = member AND (p.permissions & 2147483648) <> 0) <> 2
        OR (SELECT count(*) FROM secpal.work_offline_people(origin, key_digest, true, true) p
            WHERE p.membership_id = member AND (p.permissions & 4294967296) <> 0) <> 2
    THEN RAISE EXCEPTION 'Named private and correction grants differ between FIDO2 and badge'; END IF;
    UPDATE secpal.tenant_role SET permissions = 50593792 WHERE tenant_id = company AND id = role_id;

    IF NOT secpal.work_nfc_start_session(origin, endpoint, company, badge, member, guard, badge_grant.credential_authority,
        badge_grant.policy_authority, badge_grant.authority_revision, native_process, native_session, native_code)
    THEN RAISE EXCEPTION 'The authorized static badge did not establish a native session'; END IF;
    IF NOT EXISTS (SELECT FROM secpal.work_nfc_scope(origin, endpoint, native_session, native_process) s
            WHERE (s.account_id, s.tenant_id, s.membership_id, s.site_id) = (guard, company, member, site))
        OR EXISTS (SELECT FROM secpal.work_nfc_scope(origin, endpoint, native_session, gen_random_uuid()))
        OR EXISTS (SELECT FROM secpal.selected_tenant(native_session, native_process, origin))
        OR secpal.active_tenant_session(native_session, native_process, origin) IS NOT NULL
    THEN RAISE EXCEPTION 'The native session lost its site/process boundary or acquired USER authority'; END IF;
    PERFORM set_config('secpal.static_nfc_endpoint', replace(endpoint::text, '-', ''), true);
    PERFORM set_config('secpal.tenant', company::text, true);
    PERFORM set_config('secpal.session', encode(native_session, 'hex'), true);
    PERFORM set_config('secpal.process', replace(native_process::text, '-', ''), true);
    PERFORM set_config('secpal.origin', origin, true);
    IF secpal.tenant_context() IS DISTINCT FROM company THEN
        RAISE EXCEPTION 'The authorized badge session could not activate its tenant context';
    END IF;
    SET LOCAL ROLE secpal_runtime;
    DECLARE
        selected_book uuid;
        entry_id uuid := gen_random_uuid();
        event_id uuid := gen_random_uuid();
    BEGIN
        SELECT b.id INTO STRICT selected_book FROM secpal.guard_book b
        JOIN secpal.work_nfc_scope(origin, endpoint, native_session, native_process) n
            ON (n.tenant_id, n.site_id) = (b.tenant_id, b.site_id)
        WHERE b.site_id = site AND n.membership_id = member;
        INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version,
            creator_membership, occurred_at, last_event, last_change, last_received)
        VALUES (company, site, entry_id, selected_book, category, template, member,
            statement_timestamp(), event_id, event_id, statement_timestamp());
        IF NOT EXISTS (SELECT FROM secpal.guard_entry WHERE id = entry_id AND creator_membership = member)
        THEN RAISE EXCEPTION 'The scoped native author could not read the ordinary entry'; END IF;
        -- Roll back this write probe; it is not a complete evidence chain.
        RAISE SQLSTATE 'Z0064';
    EXCEPTION WHEN SQLSTATE 'Z0064' THEN NULL;
    END;
    SET LOCAL ROLE secpal_migration;
    PERFORM set_config('secpal.static_nfc_endpoint', replace(gen_random_uuid()::text, '-', ''), true);
    IF secpal.tenant_context() IS NOT NULL THEN
        RAISE EXCEPTION 'The tenant context survived an endpoint change';
    END IF;
    PERFORM set_config('secpal.static_nfc_endpoint', '', true);
    PERFORM set_config('secpal.tenant', '', true);
    PERFORM set_config('secpal.session', '', true);
    PERFORM set_config('secpal.process', '', true);
    PERFORM set_config('secpal.origin', '', true);
    IF secpal.work_nfc_start_session(origin, endpoint, company, badge, member, guard, badge_grant.credential_authority,
        badge_grant.policy_authority, badge_grant.authority_revision, native_process, native_session, native_code)
    THEN RAISE EXCEPTION 'The same OAuth code established a second native session'; END IF;

    -- Personal enrollment remains pending. Badge authority does not depend on
    -- issuance of a FIDO2 credential, and cannot activate personal access.
    UPDATE secpal.user_identity SET state = 'pending', generation = gen_random_uuid() WHERE account_id = guard;
    UPDATE secpal.identity_account SET activated_at = NULL WHERE id = guard;
    DELETE FROM secpal.identity_credential WHERE id = credential;
    IF NOT EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest) p WHERE p.credential_id = badge)
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest) p WHERE p.public_key IS NOT NULL)
        OR EXISTS (SELECT FROM secpal.live_user_session WHERE account_id = guard)
    THEN RAISE EXCEPTION 'Badge-only authority depended on or activated personal sign-in'; END IF;
    UPDATE secpal.user_identity SET state = 'active', generation = gen_random_uuid() WHERE account_id = guard;
    UPDATE secpal.identity_account SET activated_at = statement_timestamp() WHERE id = guard;
    INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
    VALUES (credential, guard, credential, 0, 'user');

    UPDATE secpal.work_nfc_credential SET suspended_at = statement_timestamp(), authority = gen_random_uuid()
    WHERE (tenant_id, id) = (company, badge);
    IF EXISTS (SELECT FROM secpal.work_nfc_scope(origin, endpoint, native_session, native_process))
        OR EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest))
    THEN RAISE EXCEPTION 'Suspension left static NFC authority active'; END IF;
    BEGIN
        INSERT INTO secpal.work_nfc_credential
            (tenant_id, membership_id, identity_epoch, tenant_epoch, assignment, lookup, protected_identifier, assigned_by)
        SELECT tenant_id, membership_id, identity_epoch, tenant_epoch, assignment, lookup, protected_identifier, assigned_by
        FROM secpal.work_nfc_credential WHERE (tenant_id, id) = (company, badge);
        RAISE EXCEPTION 'A suspended badge allowed a duplicate assignment';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    UPDATE secpal.work_nfc_credential SET suspended_at = NULL, authority = gen_random_uuid()
    WHERE (tenant_id, id) = (company, badge);
    IF EXISTS (SELECT FROM secpal.work_nfc_scope(origin, endpoint, native_session, native_process))
        OR NOT EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest) p
            WHERE p.credential_authority <> badge_grant.credential_authority)
    THEN RAISE EXCEPTION 'Resuming a badge restored earlier authority'; END IF;
    UPDATE secpal.work_nfc_credential SET revoked_at = statement_timestamp(), authority = gen_random_uuid(),
        protected_identifier = NULL, lookup = NULL WHERE (tenant_id, id) = (company, badge);
    IF EXISTS (SELECT FROM secpal.work_offline_nfc_people(origin, key_digest))
        OR secpal.work_offline_nfc_author(origin, company, member, badge) IS DISTINCT FROM guard
    THEN RAISE EXCEPTION 'Revocation lost original authorship or left admission active'; END IF;

    PERFORM set_config('secpal.offline_origin', origin, true);
    PERFORM set_config('secpal.offline_certificate', encode(key_digest, 'hex'), true);
    PERFORM set_config('secpal.offline_policy', policy::text, true);
    PERFORM set_config('secpal.offline_member', '', true);
    PERFORM set_config('secpal.test_member', member::text, true);
    PERFORM set_config('secpal.test_site', site::text, true);
    PERFORM set_config('secpal.test_guard', guard::text, true);
    PERFORM set_config('secpal.test_tenant', company::text, true);
    PERFORM set_config('secpal.test_category', category::text, true);
    PERFORM set_config('secpal.test_template', template::text, true);
    PERFORM set_config('secpal.test_endpoint', endpoint::text, true);
    PERFORM set_config('secpal.test_revision',
        (SELECT p.authority_revision FROM secpal.work_offline_people(origin, key_digest) p), true);
END;
$$;

SAVEPOINT personal_history;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
    proof bytea := sha256('original'::bytea);
    original uuid := gen_random_uuid();
    stock uuid := gen_random_uuid();
BEGIN
    INSERT INTO secpal.duty_event(tenant_id,site_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document)
    VALUES(org,site,original,member,original,now(),'accepted',1,proof,proof,proof,proof,'{"brief":{"site":"East"}}'),
          (org,site,stock,member,stock,now(),'refused',2,proof,proof,proof,proof,'{"brief":{"stock":{}}}');
    UPDATE secpal.tenant_role SET permissions=permissions | (1::bigint << 53) WHERE tenant_id=org;
    IF NOT EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,false,false,'history') WHERE permissions=1)
        OR EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,false,false,'amend'))
        THEN RAISE EXCEPTION 'Reading duty is independent of amendments'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | (1::bigint << 57) WHERE tenant_id=org;
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
    proof bytea := sha256('amendment'::bytea);
    fingerprint text;
    source record;
    digest text;
    amended uuid := gen_random_uuid();
BEGIN
    SELECT encode(sha256(credential_id),'hex') INTO STRICT fingerprint
        FROM secpal.work_offline_duty_people(origin,cert,false,false,false,'amend')
        WHERE membership_id=member AND permissions=17;
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert))
        OR EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,true,false,'amend'))
        OR EXISTS (SELECT FROM secpal.offline_duty_history('unassigned'))
        THEN RAISE EXCEPTION 'Amendment scope'; END IF;
    SELECT * INTO STRICT source FROM secpal.offline_duty_history(fingerprint);
    IF source.cancelled OR source.document::jsonb#>>'{brief,site}' IS DISTINCT FROM 'East'
        THEN RAISE EXCEPTION 'Private history scope'; END IF;
    digest := upper(encode(sha256(convert_to(source.document,'UTF8')),'hex'));
    PERFORM set_config('secpal.offline_member',member::text,true),
        set_config('secpal.offline_custody_site',location::text,true),
        set_config('secpal.offline_custodian_author',member::text,true),
        set_config('secpal.offline_custody_recovery','',true);
    IF EXISTS (SELECT FROM secpal.offline_duty_history(fingerprint))
        OR secpal.offline_duty_change_source(NULL,source.head,source.head,digest,false) IS DISTINCT FROM source.document
        OR secpal.offline_duty_change_source(gen_random_uuid(),source.head,source.head,digest,false) IS NOT NULL
        THEN RAISE EXCEPTION 'Private change source'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document,target)
    VALUES(org,location,amended,member,amended,now(),'corrected',3,proof,proof,proof,proof,
        jsonb_build_object('brief',source.document::jsonb->'brief','statement',jsonb_build_object('target',source.head),
            'capture',jsonb_build_object('change',jsonb_build_object('head',source.head,'digest',digest,'stock',false)))::text,
        source.head) ON CONFLICT DO NOTHING;
    IF secpal.offline_duty_change_source(NULL,source.head,source.head,digest,false) IS NOT NULL
        OR secpal.offline_duty_change_source(NULL,source.head,amended,digest,false) IS DISTINCT FROM source.document
        THEN RAISE EXCEPTION 'Intervening amendment not detected'; END IF;
END;
$$;
ROLLBACK TO personal_history;

SAVEPOINT duty;
-- A withheld entry, a cancelled entry and a late delivery of
-- an older event must not displace the ordinary event in a prepared area.
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    actor uuid := current_setting('secpal.test_member')::uuid;
    book uuid;
    entry uuid;
    version uuid;
    occurred timestamptz;
    proof bytea := sha256('fixture'::bytea);
BEGIN
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE tenant_id=org AND site_id=site;
    FOR n IN 1..4 LOOP
        entry := gen_random_uuid();
        version := gen_random_uuid();
        occurred := now() - n * interval '1 minute';
        INSERT INTO secpal.guard_entry(tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
            offline_review,occurred_at,last_event,last_change,last_received,cancelled)
        VALUES (org,site,entry,book,current_setting('secpal.test_category')::uuid,current_setting('secpal.test_template')::uuid,
            actor,CASE WHEN n=1 THEN 'withheld' END,occurred,version,version,now(),n=2);
        INSERT INTO secpal.guard_evidence(tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,
            document,nonce,leaf,root,predecessor,checkpoint)
        VALUES (org,site,entry,version,null,1,now(),'recorded',
            jsonb_build_array('secpal-guard-evidence-v3',org,site,book,entry,version,'1','recorded',
                null,actor,null,'browser',occurred,null,now(),current_setting('secpal.test_category'),
                current_setting('secpal.test_template'),null,null,null,null,
                jsonb_build_object('title',CASE WHEN n=3 THEN 'Visible' ELSE 'Other' END,
                    'notes','Do not project'),
                '{"label":{"original":"Patrol"},"fields":[]}'::jsonb,gen_random_uuid(),
                CASE WHEN n=1 THEN '{"withholdingReason":"authority-changed"}'::jsonb END),
            proof,proof,proof,decode(repeat('00',32),'hex'),proof);
    END LOOP;
END;
$$;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert))
        OR EXISTS (SELECT FROM secpal.offline_duty_brief())
        OR EXISTS (SELECT FROM secpal.offline_duty_links())
        THEN RAISE EXCEPTION 'Ordinary logbook access granted duty'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | (1::bigint << 53) WHERE tenant_id=org;
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert))
        THEN RAISE EXCEPTION 'Read-only duty role can declare offline'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | (4::bigint << 53) WHERE tenant_id=org;
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert))
        OR NOT EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,false,true) WHERE permissions=5)
        OR NOT EXISTS (SELECT FROM secpal.offline_duty_brief())
        THEN RAISE EXCEPTION 'Notice and declaration grants not separate'; END IF;
    UPDATE secpal.tenant_role SET permissions=(permissions & ~(4::bigint << 53)) | (2::bigint << 53) WHERE tenant_id=org;
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,true))
        OR EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,false,true))
        THEN RAISE EXCEPTION 'Declaration disclosed observations without notice rights'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | (4::bigint << 53) WHERE tenant_id=org;
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert,false,true))
        THEN RAISE EXCEPTION 'Duty declaration granted inventory'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | (1::bigint << 41) WHERE tenant_id=org;
    INSERT INTO secpal.duty_plan(tenant_id,site_id,book_id,version,ordinal,membership_id,effective,inherit,points)
    SELECT org,site_id,id,gen_random_uuid(),1,current_setting('secpal.test_member')::uuid,now(),false,'[]'::jsonb
    FROM secpal.guard_book WHERE tenant_id=org
    UNION ALL SELECT org,NULL,NULL,gen_random_uuid(),1,current_setting('secpal.test_member')::uuid,now(),false,'[]'::jsonb;
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
    member uuid := current_setting('secpal.test_member')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    org uuid := current_setting('secpal.test_tenant')::uuid;
    request uuid := gen_random_uuid();
    digest bytea := sha256('verified synthetic original'::bytea);
    area uuid;
    notice uuid := gen_random_uuid();
    older uuid := gen_random_uuid();
    replacement uuid := gen_random_uuid();
    withdrawn uuid := gen_random_uuid();
BEGIN
    IF (SELECT count(*) FROM secpal.work_offline_duty_people(origin,cert) p WHERE p.permissions=3 AND p.membership_id=member)<>1
        OR (SELECT count(*) FROM secpal.work_offline_duty_people(origin,cert,true) p WHERE p.permissions=7 AND p.membership_id=member)<>1
        OR EXISTS (SELECT FROM secpal.work_offline_duty_people('https://other.invalid',cert))
        OR (SELECT count(*) FROM secpal.offline_duty_brief())<>1
        OR EXISTS (SELECT FROM secpal.offline_duty_links())
        OR (SELECT count(*) FROM secpal.work_offline_duty_people(origin,cert,false,true) p WHERE p.permissions=3 AND p.membership_id=member)<>1
        OR (SELECT count(*) FROM secpal.duty_plan)<>2
        OR EXISTS (SELECT FROM secpal.duty_plan WHERE site_id<>location)
        OR has_table_privilege('secpal.duty_plan','UPDATE,DELETE')
        OR NOT EXISTS (SELECT FROM secpal.offline_duty_brief() WHERE label='Authorized site book' AND notices='[]'
            AND jsonb_array_length(sources)=1 AND sources->0->>'title'='Visible'
            AND sources->0->'category'->>'original'='Patrol' AND sources->0->>'standalone'='true'
            AND sources::text NOT LIKE '%Do not project%')
        OR EXISTS (SELECT FROM secpal.offline_duty_receipt(request))
        THEN RAISE EXCEPTION 'Wrong offline duty scope'; END IF;
    SELECT book INTO STRICT area FROM secpal.offline_duty_brief();
    PERFORM set_config('secpal.offline_member',member::text,true),
        set_config('secpal.offline_custody_site',location::text,true),
        set_config('secpal.offline_custodian_author',member::text,true),
        set_config('secpal.offline_custody_recovery','',true);
    IF EXISTS (SELECT FROM secpal.offline_duty_brief())
        OR EXISTS (SELECT FROM secpal.duty_plan)
        OR NOT EXISTS (SELECT FROM secpal.offline_duty_receipt(request) r WHERE r.ordinal=0 AND r.digest IS NULL)
        THEN RAISE EXCEPTION 'Wrong offline duty custody'; END IF;
    IF NOT secpal.offline_notice_current(area,NULL) OR secpal.offline_notice_current(NULL,NULL) OR secpal.offline_notice_current(gen_random_uuid(),NULL)
        THEN RAISE EXCEPTION 'Notice requires current area'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document)
        VALUES(org,location,area,notice,member,notice,statement_timestamp(),'notice',1,digest,digest,digest,digest,
            '{"statement":{"note":"East gate"}}');
    IF NOT secpal.offline_notice_current(area,notice) OR secpal.offline_notice_current(NULL,notice)
        THEN RAISE EXCEPTION 'Wrong notice source'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document,target)
        VALUES(org,location,area,withdrawn,member,withdrawn,statement_timestamp(),'withdrawn',2,digest,digest,digest,digest,
            jsonb_build_object('capture',jsonb_build_object('prepared',statement_timestamp(),'latest',statement_timestamp()),
                'statement',jsonb_build_object('decision','withdrawn'))::text,notice);
    IF secpal.offline_notice_current(area,notice) OR EXISTS (SELECT FROM secpal.duty_event)
        THEN RAISE EXCEPTION 'Replaced notice became current again'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document)
        VALUES(org,location,area,older,member,older,statement_timestamp()-interval '12 minutes','notice',3,digest,digest,digest,digest,
            '{"statement":{"note":"Original","minutes":"3"}}');
    IF secpal.offline_notice_current(area,older) OR NOT secpal.offline_notice_source(area,older,
            statement_timestamp()-interval '11 minutes',statement_timestamp()-interval '10 minutes')
        OR secpal.offline_notice_source(area,older,statement_timestamp()-interval '11 minutes',statement_timestamp()-interval '9 minutes')
        OR secpal.offline_notice_source(area,older,statement_timestamp()-interval '13 minutes',statement_timestamp()-interval '10 minutes')
        OR secpal.offline_notice_source(area,older,statement_timestamp()-interval '10 minutes',statement_timestamp()-interval '11 minutes')
        OR secpal.offline_notice_source(NULL,older,statement_timestamp()-interval '11 minutes',statement_timestamp()-interval '10 minutes')
        THEN RAISE EXCEPTION 'Notice eligibility must cover the prepared and captured interval'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,book_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document,target)
        VALUES(org,location,area,replacement,member,replacement,statement_timestamp(),'notice',4,digest,digest,digest,digest,
            jsonb_build_object('capture',jsonb_build_object('earliest',statement_timestamp()-interval '10 minutes',
                'prepared',statement_timestamp()-interval '11 minutes','latest',statement_timestamp()-interval '599 seconds'),
                'statement',jsonb_build_object('note','Replacement','reason','Private reason','minutes','1'))::text,older);
    IF secpal.offline_notice_source(area,older,statement_timestamp()-interval '11 minutes',statement_timestamp()-interval '10 minutes')
        THEN RAISE EXCEPTION 'A competing change must enter review'; END IF;
    IF secpal.offline_notice_current(area,older) OR secpal.offline_notice_current(area,replacement)
        THEN RAISE EXCEPTION 'Expired replacement revived the previous notice'; END IF;
    PERFORM set_config('secpal.offline_member','',true);
    IF NOT EXISTS (SELECT FROM secpal.offline_duty_brief() WHERE book=area AND notices='[]')
        THEN RAISE EXCEPTION 'Expired or withdrawn notice disclosed'; END IF;
    PERFORM set_config('secpal.offline_member',member::text,true);
    IF secpal.duty_notice_until('{"capture":{"earliest":"2026-10-25T00:25:00Z"},"statement":{"minutes":"60"}}',
        '2026-10-26T00:25:00Z') IS DISTINCT FROM '2026-10-25T01:25:00Z'::timestamptz
        THEN RAISE EXCEPTION 'Delivery renewed offline validity'; END IF;
    INSERT INTO secpal.duty_capture VALUES(org,location,member,current_setting('secpal.test_endpoint')::uuid,
        request,statement_timestamp(),digest,'{}',NULL);
    INSERT INTO secpal.duty_photo(tenant_id,site_id,membership_id,id,held_request,original,wrapped_key,ciphertext)
        VALUES(org,location,member,gen_random_uuid(),request,'{}',digest,digest);
    IF EXISTS (SELECT FROM secpal.duty_photo) OR has_table_privilege('secpal.duty_photo','UPDATE,DELETE')
        THEN RAISE EXCEPTION 'Held observation photo disclosed or mutable'; END IF;
    IF NOT EXISTS (SELECT FROM secpal.offline_duty_receipt(request) r WHERE NOT r.accepted AND r.digest=sha256('verified synthetic original'::bytea))
        OR EXISTS (SELECT FROM secpal.duty_capture) OR has_table_privilege('secpal.duty_capture','UPDATE,DELETE')
        THEN RAISE EXCEPTION 'Unprotected or missing duty original'; END IF;
END;
$$;
-- Terminal cleanup requires the exact approval and one-way reference.
-- A retired retry retains its withheld receipt and cannot become accepted.
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    endpoint uuid := current_setting('secpal.test_endpoint')::uuid;
    request uuid := gen_random_uuid();
    ref bytea := sha256(uuid_send(member)||uuid_send(endpoint)||uuid_send(request));
    other bytea := sha256(uuid_send(gen_random_uuid()));
BEGIN
    PERFORM set_config('secpal.test_retired',request::text,true),set_config('secpal.test_other_ref',encode(other,'hex'),true);
    INSERT INTO secpal.duty_custody_gap VALUES
        (org,location,ref,sha256('expired withheld'::bytea),sha256(uuid_send(endpoint)||ref)),
        (org,location,other,sha256('other binding'::bytea),sha256(uuid_send(gen_random_uuid())||other));
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    request uuid := current_setting('secpal.test_retired')::uuid;
    ref bytea := sha256(uuid_send(current_setting('secpal.test_member')::uuid)||
        uuid_send(current_setting('secpal.test_endpoint')::uuid)||uuid_send(request));
    other bytea := decode(current_setting('secpal.test_other_ref'),'hex');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.offline_duty_receipt(request) r WHERE NOT r.accepted AND r.digest=sha256('expired withheld'::bytea))
        OR has_table_privilege('secpal.duty_custody_gap','SELECT,INSERT,UPDATE,DELETE')
        OR EXISTS (SELECT FROM secpal.duty_custody_cleared('https://other.invalid',cert,ARRAY[ref]))
        OR (SELECT array_agg(v) FROM secpal.duty_custody_cleared(origin,cert,ARRAY[ref,other]) v) IS DISTINCT FROM ARRAY[ref]
        THEN RAISE EXCEPTION 'Retired custody receipt or device scope changed'; END IF;
END;
$$;
ROLLBACK TO duty;

-- Exercise stock with the same qualified endpoint, synthetic personnel and site.
SAVEPOINT equipment;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    other_site uuid;
    container uuid := gen_random_uuid();
    radio uuid := gen_random_uuid();
    key_id uuid := gen_random_uuid();
    marker uuid := gen_random_uuid();
    request uuid := gen_random_uuid();
    stamp timestamptz := statement_timestamp();
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    origin text := current_setting('secpal.offline_origin');
    test_digest bytea := sha256('synthetic'::bytea);
BEGIN
    SELECT id INTO STRICT other_site FROM secpal.customer_site WHERE tenant_id=org AND id<>current_setting('secpal.test_site')::uuid;
    IF EXISTS (SELECT FROM secpal.work_offline_people(origin,cert,false,false,false,true))
        THEN RAISE EXCEPTION 'Logbook role granted equipment access'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | 32985349095424::bigint WHERE tenant_id=org;
    IF (SELECT count(*) FROM secpal.work_offline_people(origin,cert,false,false,false,true)
        WHERE permissions=32985349095424::bigint AND membership_id=member)<>1
        THEN RAISE EXCEPTION 'Wrong operational roster'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | 844424930131968::bigint WHERE tenant_id=org;
    IF NOT EXISTS (SELECT FROM secpal.work_offline_people(origin,cert,false,false,false,true,true)
        WHERE permissions=877410279227392::bigint AND membership_id=member)
        OR NOT EXISTS (SELECT FROM secpal.work_offline_people(origin,cert,false,false,false,true,false)
        WHERE permissions=32985349095424::bigint AND membership_id=member)
        THEN RAISE EXCEPTION 'Lost stock rights or changed legacy roster'; END IF;
    INSERT INTO secpal.equipment_place VALUES (org,location,container,'A','partial'),(org,other_site,gen_random_uuid(),'B','shared');
    BEGIN
        INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
            VALUES (org,other_site,radio,container,'{}',gen_random_uuid(),'{}','{}');
        RAISE EXCEPTION 'Foreign storage location';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
        VALUES (org,location,key_id,container,'{"kind":"key"}',gen_random_uuid(),'{}',jsonb_build_object('loan',request)),
               (org,location,radio,container,'{"kind":"radio"}',gen_random_uuid(),'{}','{}');
    INSERT INTO secpal.equipment_label(tenant_id,site_id,item_id,id,kind,digest,starts,registration)
        VALUES (org,location,key_id,marker,'qr',encode(test_digest,'hex'),1,test_digest);
    BEGIN
        INSERT INTO secpal.equipment_label(tenant_id,site_id,item_id,id,kind,digest,starts,registration)
            VALUES (org,location,radio,gen_random_uuid(),'qr',encode(test_digest,'hex'),2,test_digest);
        RAISE EXCEPTION 'Duplicate active label';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint,label_id)
            VALUES (org,location,radio,request,'accepted',test_digest,test_digest,'{}',test_digest,marker);
        RAISE EXCEPTION 'Label moved to another item';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint,received,label_id)
        VALUES (org,location,key_id,request,'accepted',test_digest,test_digest,'{}',test_digest,stamp-interval '2 days',marker);
    BEGIN
        INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint)
            VALUES (org,location,radio,gen_random_uuid(),'accepted',test_digest,test_digest,
                jsonb_build_object('sourcePlace',container,'targetPlace',
                    (SELECT id FROM secpal.equipment_place WHERE tenant_id=org AND site_id=other_site LIMIT 1)),test_digest);
        RAISE EXCEPTION 'Foreign destination accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    UPDATE secpal.equipment_label SET ends=2,retirement=test_digest,expires=stamp-interval '1 day' WHERE id=marker;
    INSERT INTO secpal.equipment_label(tenant_id,site_id,item_id,id,kind,digest,starts,registration)
        VALUES (org,location,radio,gen_random_uuid(),'qr',encode(test_digest,'hex'),86400003,test_digest);
    BEGIN
        INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint)
            VALUES (org,location,radio,request,'accepted',test_digest,test_digest,'{}',test_digest);
        RAISE EXCEPTION 'Request accepted twice';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    INSERT INTO secpal.equipment_part VALUES (org,location,request,'person',test_digest,stamp-interval '1 day'),
        (org,location,request,'signature',test_digest,stamp-interval '1 day');
    INSERT INTO secpal.equipment_hold(tenant_id,site_id,event_id,member_id,reason,until_at)
        VALUES (org,location,request,member,'Test hold',stamp+interval '1 day');
    PERFORM secpal.expire_equipment(org,location);
    IF (SELECT count(*) FROM secpal.equipment_label WHERE tenant_id=org)<>2 THEN RAISE EXCEPTION 'Held label lost'; END IF;
    IF (SELECT count(*) FROM secpal.equipment_part WHERE tenant_id=org)<>2 THEN RAISE EXCEPTION 'Hold lost'; END IF;
    INSERT INTO secpal.equipment_hold(tenant_id,site_id,event_id,member_id,reason,created,until_at)
        VALUES (org,location,request,member,'Test release',stamp+interval '1 millisecond',stamp);
    PERFORM secpal.expire_equipment(org,location);
    IF (SELECT count(*) FROM secpal.equipment_part WHERE tenant_id=org)<>1
       OR NOT EXISTS (SELECT FROM secpal.equipment_part WHERE tenant_id=org AND kind='person')
        THEN RAISE EXCEPTION 'Open custody or signature expiry failed'; END IF;
    UPDATE secpal.equipment_item SET projection='{"status":"stored"}' WHERE tenant_id=org AND id=key_id;
    PERFORM secpal.expire_equipment(org,location);
    IF EXISTS (SELECT FROM secpal.equipment_event WHERE tenant_id=org)
       OR EXISTS (SELECT FROM secpal.equipment_label WHERE id=marker)
       OR NOT EXISTS (SELECT FROM secpal.equipment_spent WHERE token=sha256(uuid_send(request)))
       OR NOT EXISTS (SELECT FROM secpal.equipment_item WHERE id=key_id AND projection->>'status'='stored')
        THEN RAISE EXCEPTION 'Expiry lost projection or replay exclusion'; END IF;
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
BEGIN
    IF has_table_privilege('secpal_runtime','secpal.equipment_event','DELETE,UPDATE,TRUNCATE')
        OR has_table_privilege('secpal_runtime','secpal.equipment_label','DELETE,TRUNCATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_label','item_id','UPDATE')
        OR has_any_column_privilege('secpal_runtime','secpal.equipment_event','UPDATE')
        OR has_function_privilege('secpal_runtime','secpal.expire_equipment(uuid,uuid)','EXECUTE')
    THEN RAISE EXCEPTION 'Mutable originals or unauthorized purge'; END IF;
    IF EXISTS (SELECT FROM secpal.equipment_item) OR EXISTS (SELECT FROM secpal.equipment_label) THEN RAISE EXCEPTION 'Unscoped stock'; END IF;
    PERFORM set_config('secpal.equipment_tenant',org::text,true);
    PERFORM set_config('secpal.equipment_site',location::text,true);
    IF (SELECT count(*) FROM secpal.equipment_label)<>1 OR (SELECT count(*) FROM secpal.equipment_place)<>1 OR (SELECT count(*) FROM secpal.equipment_item)<>2
        THEN RAISE EXCEPTION 'Stock not restricted to the approved site'; END IF;
END;
$$;
-- A key can belong to exactly one current composition, even when a
-- different site uses the same item and composition identifiers.
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    first_set uuid := gen_random_uuid();
    second_set uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    replacement uuid := gen_random_uuid();
    movement uuid := gen_random_uuid();
    seal uuid := gen_random_uuid();
    foreign_key_id uuid := gen_random_uuid();
    local_key uuid;
    container uuid;
    proof bytea := sha256('synthetic composition'::bytea);
BEGIN
    SELECT id,home INTO STRICT local_key,container FROM secpal.equipment_item
        WHERE tenant_id=org AND site_id=location AND details->>'kind'='key';
    INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
        SELECT org,site_id,k,id,'{"kind":"keyset"}',gen_random_uuid(),'{}','{}'
        FROM secpal.equipment_place CROSS JOIN unnest(ARRAY[first_set,second_set]) k WHERE tenant_id=org;
    INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
        SELECT org,site_id,foreign_key_id,id,'{"kind":"key"}',gen_random_uuid(),'{}','{}'
        FROM secpal.equipment_place WHERE tenant_id=org AND site_id<>location;
    BEGIN
        INSERT INTO secpal.equipment_composition(tenant_id,site_id,item_id,id,place_id,starts,registration,forget_after)
            SELECT org,site_id,first_set,original,container,1,proof,now()
            FROM secpal.equipment_place WHERE tenant_id=org AND site_id<>location;
        RAISE EXCEPTION 'Composition accepted another site storage location';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO secpal.equipment_composition(tenant_id,site_id,item_id,id,place_id,starts,registration,operator_proof,forget_after)
        SELECT org,site_id,first_set,original,id,1,proof,proof,now()-interval '1 day'
        FROM secpal.equipment_place WHERE tenant_id=org;
    INSERT INTO secpal.equipment_composition(tenant_id,site_id,item_id,id,place_id,starts,registration,forget_after)
        VALUES (org,location,second_set,replacement,container,1,proof,now());
    BEGIN
        INSERT INTO secpal.equipment_component VALUES (org,location,first_set,original,foreign_key_id,true);
        RAISE EXCEPTION 'Foreign key entered a local set';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.equipment_component VALUES (org,location,second_set,original,local_key,true);
        RAISE EXCEPTION 'Component entered the wrong composition';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.equipment_component VALUES (org,location,first_set,original,first_set,true);
        RAISE EXCEPTION 'Self membership accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO secpal.equipment_component
        SELECT org,site_id,first_set,original,CASE WHEN site_id=location THEN local_key ELSE foreign_key_id END,true
        FROM secpal.equipment_place WHERE tenant_id=org;
    BEGIN
        INSERT INTO secpal.equipment_component VALUES (org,location,second_set,replacement,local_key,true);
        RAISE EXCEPTION 'A key was active in two sets';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    -- Identical identifiers at another site do not share assignment history.
    INSERT INTO secpal.equipment_seal(tenant_id,site_id,item_id,id,starts,proof,kind,digest)
        SELECT org,site_id,first_set,seal,1,proof,'nfc',encode(proof,'hex') FROM secpal.equipment_place WHERE tenant_id=org;
    BEGIN
        INSERT INTO secpal.equipment_seal(tenant_id,site_id,item_id,id,starts,proof)
            VALUES (org,location,first_set,gen_random_uuid(),2,proof);
        RAISE EXCEPTION 'Two seals current on one set';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.equipment_seal(tenant_id,site_id,item_id,id,starts,proof,kind,digest)
            VALUES (org,location,second_set,gen_random_uuid(),2,proof,'nfc',encode(proof,'hex'));
        RAISE EXCEPTION 'One seal identifier assigned to two sets';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint,seal_id)
            VALUES (org,location,second_set,movement,'accepted',proof,proof,jsonb_build_object('sealId',seal),proof,seal);
        RAISE EXCEPTION 'Inspection moved to a different set';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    -- Isolate operator identity from the historical membership and seal
    -- assignment needed by an event on hold.
    INSERT INTO secpal.equipment_event (tenant_id,site_id,item_id,id,state,nonce,fingerprint,document,checkpoint,received,composition_id,seal_id)
        VALUES (org,location,first_set,movement,'accepted',proof,proof,jsonb_build_object('composition',original,'sealId',seal),
            proof,now()-interval '2 days',original,seal);
    INSERT INTO secpal.equipment_part VALUES (org,location,movement,'movement',proof,now()-interval '1 day');
    INSERT INTO secpal.equipment_hold(tenant_id,site_id,event_id,member_id,reason,until_at)
        VALUES (org,location,movement,current_setting('secpal.test_member')::uuid,'Retain movement',now()+interval '1 day');
    PERFORM set_config('secpal.test_seal',seal::text,true);
    PERFORM set_config('secpal.test_movement',movement::text,true);
    PERFORM set_config('secpal.test_composition',original::text,true);
    PERFORM set_config('secpal.test_replacement',replacement::text,true);
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    original uuid := current_setting('secpal.test_composition')::uuid;
    replacement uuid := current_setting('secpal.test_replacement')::uuid;
BEGIN
    IF has_table_privilege('secpal_runtime','secpal.equipment_seal','DELETE,TRUNCATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_seal','item_id','UPDATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_seal','starts','UPDATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_seal','digest','UPDATE')
        OR has_function_privilege('secpal_guard_retention','secpal.expire_equipment_sets(uuid,uuid)','EXECUTE')
    THEN RAISE EXCEPTION 'Mutable seal identity or retention bypass'; END IF;
    IF (SELECT count(*) FROM secpal.equipment_seal)<>1 THEN RAISE EXCEPTION 'Wrong seal scope'; END IF;
    IF has_table_privilege('secpal_runtime','secpal.equipment_composition','DELETE,TRUNCATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_composition','registration','UPDATE')
        OR has_column_privilege('secpal_runtime','secpal.equipment_composition','operator_proof','UPDATE')
        OR has_table_privilege('secpal_runtime','secpal.equipment_component','DELETE,TRUNCATE')
        OR has_any_column_privilege('secpal_runtime','secpal.equipment_component','UPDATE')
        OR has_function_privilege('secpal_guard_retention','secpal.expire_equipment_labels(uuid,uuid)','EXECUTE')
    THEN RAISE EXCEPTION 'Composition history can be rewritten or retention bypassed'; END IF;
    IF (SELECT count(*) FROM secpal.equipment_composition)<>2 OR (SELECT count(*) FROM secpal.equipment_component)<>1
        THEN RAISE EXCEPTION 'Wrong composition scope'; END IF;
    PERFORM set_config('secpal.equipment_tenant',gen_random_uuid()::text,true);
    IF EXISTS (SELECT FROM secpal.equipment_composition) OR EXISTS (SELECT FROM secpal.equipment_component)
        THEN RAISE EXCEPTION 'Composition crossed tenants'; END IF;
    IF EXISTS (SELECT FROM secpal.equipment_seal) THEN RAISE EXCEPTION 'Seal crossed tenants'; END IF;
    PERFORM set_config('secpal.equipment_tenant',org::text,true);
    UPDATE secpal.equipment_seal SET ends=2,expires=now()-interval '1 day' WHERE id=current_setting('secpal.test_seal')::uuid;
    UPDATE secpal.equipment_seal SET proof='changed' WHERE id=current_setting('secpal.test_seal')::uuid;
    IF FOUND THEN RAISE EXCEPTION 'Closed seal assignment was editable'; END IF;
    INSERT INTO secpal.equipment_seal(tenant_id,site_id,item_id,id,starts,proof)
        SELECT tenant_id,site_id,item_id,gen_random_uuid(),2,proof FROM secpal.equipment_seal WHERE ends=2;
    UPDATE secpal.equipment_composition SET active=false,ends=2,retirement=registration,expires=now()-interval '1 day'
        WHERE id=original;
    IF NOT EXISTS (SELECT FROM secpal.equipment_component WHERE composition_id=original AND NOT active)
        THEN RAISE EXCEPTION 'Retiring a set left active members'; END IF;
    INSERT INTO secpal.equipment_component
        SELECT org,location,c.item_id,c.id,k.key_id,true FROM secpal.equipment_composition c
        CROSS JOIN secpal.equipment_component k WHERE c.id=replacement AND k.composition_id=original;
END;
$$;
SET LOCAL ROLE secpal_guard_retention;
SELECT secpal.expire_equipment(current_setting('secpal.test_tenant')::uuid,current_setting('secpal.test_site')::uuid);
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.equipment_seal WHERE id=current_setting('secpal.test_seal')::uuid AND ends=2)
        THEN RAISE EXCEPTION 'Held inspection lost its seal'; END IF;
    IF NOT EXISTS (SELECT FROM secpal.equipment_composition c JOIN secpal.equipment_component k
        ON (k.tenant_id,k.site_id,k.composition_id)=(c.tenant_id,c.site_id,c.id)
        WHERE c.id=current_setting('secpal.test_composition')::uuid AND NOT k.active AND c.operator_proof IS NULL)
    THEN RAISE EXCEPTION 'Held movement lost its set or extended operator identity retention'; END IF;
    INSERT INTO secpal.equipment_hold(tenant_id,site_id,event_id,member_id,reason,until_at)
        VALUES (current_setting('secpal.test_tenant')::uuid,current_setting('secpal.test_site')::uuid,
            current_setting('secpal.test_movement')::uuid,current_setting('secpal.test_member')::uuid,'Release',now());
END;
$$;
SET LOCAL ROLE secpal_guard_retention;
SELECT secpal.expire_equipment(current_setting('secpal.test_tenant')::uuid,current_setting('secpal.test_site')::uuid);
SET LOCAL ROLE secpal_backup;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
BEGIN
    IF (SELECT count(*) FROM secpal.equipment_seal WHERE tenant_id=org AND ends IS NULL)<>2
        OR EXISTS (SELECT FROM secpal.equipment_seal WHERE tenant_id=org AND ends IS NOT NULL)
        THEN RAISE EXCEPTION 'Seal expiry lost live assignments or retained the released one'; END IF;
    IF (SELECT count(*) FROM secpal.equipment_composition WHERE tenant_id=org)<>2
        OR (SELECT count(*) FROM secpal.equipment_component WHERE tenant_id=org AND active)<>2
        OR EXISTS (SELECT FROM secpal.equipment_component WHERE tenant_id=org AND NOT active)
        OR NOT EXISTS (SELECT FROM secpal.equipment_composition WHERE tenant_id=org AND site_id<>location AND operator_proof IS NOT NULL)
    THEN RAISE EXCEPTION 'Expiry damaged active or other-site composition history'; END IF;
END;
$$;
ROLLBACK TO equipment;

-- Construct the verified transaction input in this rollback-only fixture.
CREATE FUNCTION secpal.test_elapsed_capture(member uuid, named boolean, expiry timestamptz, editing boolean DEFAULT false)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    stamp timestamptz := statement_timestamp();
    site record;
    actor record;
    manager record;
    sender record;
BEGIN
    SELECT * INTO STRICT site FROM secpal.work_offline_site(origin,cert);
    SELECT * INTO STRICT actor FROM secpal.work_offline_people(origin,cert) p WHERE p.membership_id=member;
    SELECT * INTO STRICT manager FROM secpal.work_offline_people(origin,cert,named,editing,NOT editing) p WHERE p.membership_id=member;
    SELECT * INTO STRICT sender FROM secpal.work_offline_people(origin,cert,true) p WHERE p.membership_id=member;
    RETURN jsonb_build_object(
        'installation',site.installation_id,'endpoint',site.endpoint_id,'tenant',site.tenant_id,'site',site.site_id,
        'admission',site.admission_id,'policy',site.policy_id,'membership',member,'account',actor.account_id,
        'identityEpoch',actor.identity_epoch,'credentialFingerprint',encode(sha256(actor.credential_id),'hex'),
        'issued',stamp,'earliest',stamp+interval '1 millisecond','latest',stamp+interval '2 milliseconds',
        'deadline',expiry,'authorityRevision',actor.authority_revision,'changeRevision',manager.authority_revision,
        'authorRevision',sender.authority_revision,'request',gen_random_uuid(),'grant',gen_random_uuid(),'digest','synthetic');
END;
$$;

-- A correction uses its own stream even when the root has advanced.
-- Reuse both completed chains and their elapsed grant under runtime RLS.
CREATE FUNCTION secpal.test_matter_change(matter uuid, named boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    claim jsonb := current_setting('secpal.test_edit')::jsonb;
    org uuid := (claim->>'tenant')::uuid;
    site uuid := (claim->>'site')::uuid;
    actor uuid := (claim->>'membership')::uuid;
    recipient uuid := CASE WHEN named THEN actor END;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    grant_id uuid := (claim->>'grant')::uuid;
    proof bytea := sha256('synthetic amendment'::bytea);
    stamp timestamptz := statement_timestamp();
    target record;
    a record;
    action text;
    event uuid;
    request uuid;
    attachment uuid;
    doc jsonb;
    tested integer := 0;
BEGIN
    PERFORM set_config('secpal.matter_after','',true);
    FOR target IN
        SELECT x.entry,x.version,x.creator_account,x.content,x.state,x.creator
            FROM secpal.guard_private_matters(org,site,recipient) x WHERE named AND x.root=matter
        UNION ALL
        SELECT x.entry,x.version,x.creator_account,x.content,x.state,actor
            FROM secpal.guard_offline_matters(org,site) x WHERE NOT named AND x.root=matter
    LOOP
        SET CONSTRAINTS ALL DEFERRED;
        action := CASE WHEN target.entry=matter THEN 'corrected' ELSE 'supplemented' END;
        IF (target.creator_account::text=claim->>'account') IS DISTINCT FROM (NOT named OR target.entry<>matter)
            OR target.creator IS DISTINCT FROM (CASE WHEN named AND target.entry=matter
                THEN current_setting('secpal.test_member')::uuid ELSE actor END)
        THEN RAISE EXCEPTION 'Matter authorship mismatch'; END IF;
        event := gen_random_uuid();
        request := gen_random_uuid();
        attachment := gen_random_uuid();
        PERFORM set_config('secpal.offline_member',actor::text,true),
            set_config('secpal.offline_capture',(claim || jsonb_build_object('request',request))::text,true),
            set_config('secpal.amend_kind',action,true),set_config('secpal.amend_entry',target.entry::text,true),
            set_config('secpal.amend_base',target.version::text,true),set_config('secpal.amend_creator',target.creator::text,true),
            set_config('secpal.amend_matter','',true);
        IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Unbound change'; END IF;
        PERFORM set_config('secpal.amend_matter',gen_random_uuid()::text,true);
        IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Wrong matter'; END IF;
        PERFORM set_config('secpal.amend_matter',matter::text,true);
        SELECT * INTO STRICT a FROM secpal.guard_amendable();
        SELECT jsonb_build_array('secpal-guard-evidence-v3',org,site,v.document->3,a.entry,event,(v.position+1)::text,
            action,claim->>'account',actor,a.endpoint,'android-work-offline',v.document->12,stamp,stamp,
            v.document->15,v.document->16,recipient,matter,target.state,'Checked',
            CASE WHEN action='corrected' THEN target.content || '{"title":"Corrected"}' ELSE target.content END,
            v.document->22,request,jsonb_strip_nulls(jsonb_build_object(
                'amendment',jsonb_build_object('kind',action,'entryId',a.entry,'expectedVersion',a.base,'matterId',matter,'reason','Checked'),
                'originalMember',CASE WHEN named THEN target.creator END,
                'confidentialRoute',CASE WHEN named THEN jsonb_build_object('recipient',recipient,'route','entry','revision',a.base) END,
                'grant',grant_id,'endpointPayloadDigest','synthetic','endpointSignature','signature')))
        INTO STRICT doc FROM secpal.guard_evidence v WHERE v.entry_id=a.entry AND v.id=a.base;
        IF action='supplemented' THEN
            doc := jsonb_set(doc,'{0}','"secpal-guard-evidence-v4"') ||
                jsonb_build_array(jsonb_build_array(jsonb_build_object('id',attachment,'length','32')));
        END IF;
        INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,
            document,nonce,leaf,root,predecessor,checkpoint)
        SELECT org,site,a.entry,event,recipient,v.position+1,stamp,action,doc,proof,proof,proof,v.checkpoint,proof
        FROM secpal.guard_evidence v WHERE v.entry_id=a.entry AND v.id=a.base;
        INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
        VALUES (org,actor,request,site,a.entry,event,proof,proof);
        IF action='supplemented' THEN
            INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
            VALUES (org,site,a.entry,event,attachment,proof,60,proof);
        END IF;
        IF NOT secpal.guard_finish_amendment(event)
        THEN RAISE EXCEPTION 'Matter amendment failed'; END IF;
        SET CONSTRAINTS ALL IMMEDIATE;
        IF EXISTS (SELECT FROM secpal.guard_amendable()) OR secpal.guard_finish_amendment(event) THEN RAISE EXCEPTION 'Applied twice'; END IF;
        PERFORM set_config('secpal.offline_capture','',true),set_config('secpal.offline_member','',true);
        IF named THEN
            IF NOT EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,site,a.endpoint,actor,recipient,request,grant_id,
                'synthetic','signature',false,target.creator) x WHERE x.state='accepted')
                OR NOT EXISTS (SELECT FROM secpal.guard_private_matters(org,site,recipient) x
                    WHERE x.entry=a.entry AND x.root=matter AND x.version=event AND x.state IS NOT DISTINCT FROM target.state
                    AND x.creator=target.creator AND x.content=doc->21)
            THEN RAISE EXCEPTION 'Private amendment lost recipient, state or receipt'; END IF;
        ELSIF secpal.guard_amendment_receipt(origin,cert,org,site,a.endpoint,actor,request,grant_id,'synthetic','signature')
            IS DISTINCT FROM 'accepted' OR NOT EXISTS (SELECT FROM secpal.guard_offline_matters(org,site) x
                WHERE x.entry=a.entry AND x.root=matter AND x.version=event AND x.state IS NOT DISTINCT FROM target.state
                AND x.content=doc->21)
        THEN RAISE EXCEPTION 'Shared amendment lost state or receipt'; END IF;
        tested := tested+1;
    END LOOP;
    IF tested<>2 THEN RAISE EXCEPTION 'Missing matter targets'; END IF;
END;
$$;
GRANT EXECUTE ON FUNCTION secpal.test_matter_change(uuid,boolean) TO secpal_runtime;

-- A planned membership suspension after the assignment ended permits
-- historical submission alone. A revoked membership does not.
SAVEPOINT elapsed_duty;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    member uuid := current_setting('secpal.test_member')::uuid;
    expiry timestamptz := statement_timestamp() + interval '50 milliseconds';
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    revision text;
BEGIN
    UPDATE secpal.tenant_role SET permissions=permissions | 1073741824 | 2147483648 | (3::bigint << 53)
        WHERE tenant_id=current_setting('secpal.test_tenant')::uuid;
    UPDATE secpal.tenant_assignment SET valid_until=expiry WHERE membership_id=member;
    SELECT authority_revision INTO STRICT revision FROM secpal.work_offline_duty_people(origin,cert) WHERE membership_id=member;
    PERFORM set_config('secpal.test_duty',jsonb_set(secpal.test_elapsed_capture(member,false,expiry),
        '{authorityRevision}',to_jsonb(revision))::text,true);
    PERFORM pg_sleep_until(expiry);
END;
$$;
UPDATE secpal.tenant_membership SET state='suspended' WHERE id=current_setting('secpal.test_member')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    original jsonb := current_setting('secpal.test_duty')::jsonb;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    member uuid := current_setting('secpal.test_member')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    org uuid := current_setting('secpal.test_tenant')::uuid;
    id uuid := (original->>'request')::uuid;
    proof bytea := sha256('verified synthetic statement'::bytea);
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert))
        OR EXISTS (SELECT FROM secpal.offline_duty_brief()) THEN RAISE EXCEPTION 'Renewed suspended user'; END IF;
    PERFORM set_config('secpal.offline_member',member::text,true),
        set_config('secpal.offline_custody_site',site::text,true),
        set_config('secpal.offline_custodian_author',member::text,true),
        set_config('secpal.offline_custody_recovery','',true),
        set_config('secpal.duty_capture',original::text,true);
    IF NOT EXISTS (SELECT FROM secpal.work_offline_duty_people(origin,cert) p WHERE p.membership_id=member)
        OR EXISTS (SELECT FROM secpal.work_offline_context()) THEN RAISE EXCEPTION 'Wrong historical duty authority'; END IF;
    INSERT INTO secpal.duty_event(tenant_id,site_id,id,membership_id,request_id,received,kind,
        position,nonce,fingerprint,predecessor,checkpoint,document)
        VALUES(org,site,id,member,id,statement_timestamp(),'accepted',1,proof,proof,proof,proof,'{}')
        ON CONFLICT DO NOTHING;
    INSERT INTO secpal.duty_capture VALUES(org,site,member,current_setting('secpal.test_endpoint')::uuid,
        id,statement_timestamp(),proof,'{}',id);
    FOR attempt IN 1..2 LOOP
        IF NOT EXISTS (SELECT FROM secpal.offline_duty_receipt(id) r WHERE r.accepted AND r.digest=proof AND r.ordinal=1)
            OR EXISTS (SELECT FROM secpal.duty_event) THEN RAISE EXCEPTION 'Unstable or overbroad receipt'; END IF;
    END LOOP;
END;
$$;
SET LOCAL ROLE secpal_migration;
-- An accepted original can be retried after its opening was erased. The
-- continuity record grants no access to the old declaration or its contents.
INSERT INTO secpal.duty_gap(tenant_id,site_id,position,leaf,predecessor,checkpoint,retry,digest)
SELECT tenant_id,site_id,1,payload_digest,payload_digest,payload_digest,
    sha256(uuid_send(membership_id)||uuid_send(endpoint_id)||uuid_send(request_id)),payload_digest
FROM secpal.duty_capture WHERE request_id=(current_setting('secpal.test_duty')::jsonb->>'request')::uuid;
DELETE FROM secpal.duty_capture WHERE request_id=(current_setting('secpal.test_duty')::jsonb->>'request')::uuid;
DELETE FROM secpal.duty_event WHERE id=(current_setting('secpal.test_duty')::jsonb->>'request')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    id uuid := (current_setting('secpal.test_duty')::jsonb->>'request')::uuid;
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.offline_duty_receipt(id) r WHERE r.accepted AND r.ordinal=1
            AND r.digest=sha256('verified synthetic statement'::bytea))
        OR EXISTS (SELECT FROM secpal.offline_duty_receipt(gen_random_uuid()) r WHERE r.accepted OR r.digest IS NOT NULL)
        OR EXISTS (SELECT FROM secpal.duty_event)
        OR EXISTS (SELECT FROM secpal.duty_capture)
        THEN RAISE EXCEPTION 'Lost or overbroad closed receipt'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_membership SET state='revoked' WHERE id=current_setting('secpal.test_member')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'),'hex'))) THEN RAISE EXCEPTION 'Revoked duty authority'; END IF;
END;
$$;
ROLLBACK TO elapsed_duty;

-- The original assignment ends normally between issuance and ingestion.
-- Neither the grant nor an old session is a current transport credential.
SAVEPOINT elapsed_assignment;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    member uuid := current_setting('secpal.test_member')::uuid;
    expiry timestamptz := statement_timestamp() + interval '30 milliseconds';
BEGIN
    UPDATE secpal.tenant_role SET permissions=permissions | 1073741824 | 2147483648
        WHERE tenant_id=current_setting('secpal.test_tenant')::uuid;
    UPDATE secpal.tenant_assignment SET valid_until=expiry WHERE membership_id=member;
    PERFORM set_config('secpal.test_capture',secpal.test_elapsed_capture(member,false,expiry)::text,true);
    PERFORM pg_sleep_until(expiry);
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    binding jsonb := current_setting('secpal.test_capture')::jsonb;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    field text;
    book uuid;
    entry uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    received timestamptz := statement_timestamp();
    proof bytea := sha256('late entry'::bytea);
    org uuid := (binding->>'tenant')::uuid;
    site uuid := (binding->>'site')::uuid;
    member uuid := (binding->>'membership')::uuid;
    request uuid := (binding->>'request')::uuid;
BEGIN
    PERFORM set_config('secpal.offline_member',member::text,true),
        set_config('secpal.offline_custody_site',site::text,true),
        set_config('secpal.offline_custodian_author',member::text,true),
        set_config('secpal.offline_custody_recovery','',true);
    IF EXISTS (SELECT FROM secpal.work_offline_people(origin,cert)) OR EXISTS (SELECT FROM secpal.work_offline_context())
    THEN RAISE EXCEPTION 'Expired assignment still operational'; END IF;
    FOREACH field IN ARRAY ARRAY['policy','admission','membership','identityEpoch','credentialFingerprint','authorityRevision'] LOOP
        PERFORM set_config('secpal.offline_capture',jsonb_set(binding,ARRAY[field],to_jsonb(gen_random_uuid()))::text,true);
        IF EXISTS (SELECT FROM secpal.work_offline_people(origin,cert))
        THEN RAISE EXCEPTION 'Historical binding mismatch %',field; END IF;
    END LOOP;
    PERFORM set_config('secpal.offline_capture',jsonb_set(binding,'{latest}',binding->'deadline')::text,true);
    IF EXISTS (SELECT FROM secpal.work_offline_people(origin,cert))
    THEN RAISE EXCEPTION 'Capture interval crossed deadline'; END IF;
    PERFORM set_config('secpal.offline_capture',binding::text,true);
    IF NOT EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.membership_id=member AND NOT c.can_snapshot)
        OR NOT EXISTS (SELECT FROM secpal.guard_matter_actor() a WHERE a.author=member)
        OR NOT EXISTS (SELECT FROM secpal.work_offline_people(origin,cert,true) p WHERE p.membership_id=member)
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin,cert) p WHERE p.expires_at>received)
        OR secpal.tenant_context() IS NOT NULL
    THEN RAISE EXCEPTION 'Missing or overbroad historical scope'; END IF;
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE tenant_id=org AND site_id=site;
    INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
        occurred_at,last_event,last_change,last_received)
    VALUES (org,site,entry,book,current_setting('secpal.test_category')::uuid,current_setting('secpal.test_template')::uuid,
        member,received,event,event,received);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,position,received_at,kind,document,
        nonce,leaf,root,predecessor,checkpoint)
    VALUES (org,site,entry,event,1,received,'recorded',
        jsonb_build_array('secpal-guard-evidence-v3',org,site,book,entry,event,'1','recorded',
            binding->>'account',member,binding->>'endpoint','android-work-offline',received,binding->>'latest',received,
            current_setting('secpal.test_category'),current_setting('secpal.test_template'),null,null,null,null,
            '{"title":"Late original","answers":{}}'::jsonb,'{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb,
            request,jsonb_build_object('grant',binding->>'grant','endpointPayloadDigest','synthetic')),
        proof,proof,proof,decode(repeat('00',32),'hex'),proof);
    INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
    VALUES (org,member,request,site,entry,event,proof,proof);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF NOT EXISTS (SELECT FROM secpal.guard_offline_receipt(request) r WHERE r.entry_id=entry AND r.review IS NULL)
        OR EXISTS (SELECT FROM secpal.guard_entry) THEN RAISE EXCEPTION 'Late original receipt or visibility failed'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE membership_id=current_setting('secpal.test_member')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_context()) OR EXISTS (SELECT FROM secpal.guard_matter_actor())
    THEN RAISE EXCEPTION 'Revocation accepted as expiry'; END IF;
END;
$$;
ROLLBACK TO elapsed_assignment;

SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    member uuid := current_setting('secpal.test_member')::uuid;
    company uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    book uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    endpoint uuid := current_setting('secpal.test_endpoint')::uuid;
    entry uuid := gen_random_uuid();
    version uuid := gen_random_uuid();
    request uuid := gen_random_uuid();
    withheld uuid := gen_random_uuid();
    withheld_version uuid := gen_random_uuid();
    withheld_request uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    received timestamptz := statement_timestamp();
    checkpoint bytea := sha256('synthetic checkpoint'::bytea);
    genesis bytea := decode(repeat('00', 32), 'hex');
BEGIN
    IF secpal.tenant_context() IS NOT NULL OR secpal.guard_tenant() IS NOT NULL
        OR (SELECT count(*) FROM secpal.guard_book) <> 1
        OR (SELECT name FROM secpal.guard_book) IS DISTINCT FROM 'Authorized site book'
        OR NOT EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.can_snapshot AND c.membership_id IS NULL)
    THEN RAISE EXCEPTION 'The snapshot exceeded its site or became a general tenant session'; END IF;

    PERFORM set_config('secpal.offline_member', gen_random_uuid()::text, true);
    IF EXISTS (SELECT FROM secpal.work_offline_context()) OR EXISTS (SELECT FROM secpal.guard_book) THEN
        RAISE EXCEPTION 'Unknown offline author gained a site context';
    END IF;

    PERFORM set_config('secpal.offline_member', current_setting('secpal.test_member'), true);
    IF NOT EXISTS (SELECT FROM secpal.work_offline_context() c
        WHERE NOT c.can_snapshot AND c.membership_id::text = current_setting('secpal.test_member'))
    THEN RAISE EXCEPTION 'The authorized offline author could not establish a write context'; END IF;

    SELECT id INTO STRICT book FROM secpal.guard_book;
    BEGIN
        INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
            recipient_membership, occurred_at, last_event, last_change, last_received)
        VALUES (company, site, entry, book, category, template, member, member, received, version, version, received);
        RAISE EXCEPTION 'Offline admission could create a confidential entry';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
        occurred_at, last_event, last_change, last_received)
    VALUES (company, site, entry, book, category, template, member, received, version, version, received);
    INSERT INTO secpal.guard_evidence (tenant_id, site_id, entry_id, id, position, received_at, kind, document,
        nonce, leaf, root, predecessor, checkpoint)
    VALUES (company, site, entry, version, 1, received, 'recorded',
        jsonb_build_array('secpal-guard-evidence-v3', company, site, book, entry, version, '1', 'recorded',
            current_setting('secpal.test_guard'), member, endpoint, 'android-work-offline', received, received, received,
            category, template, null, null, null, null, '{"title":"Synthetic evidence","answers":{}}'::jsonb,
            '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb, request, '{}'::jsonb),
        checkpoint, checkpoint, checkpoint, genesis, checkpoint);
    INSERT INTO secpal.guard_request (tenant_id, membership_id, request_id, site_id, entry_id, event_id, nonce, fingerprint)
    VALUES (company, member, request, site, entry, version, checkpoint, checkpoint);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF EXISTS (SELECT FROM secpal.guard_evidence) OR EXISTS (SELECT FROM secpal.guard_entry)
        OR NOT EXISTS (SELECT FROM secpal.guard_request r WHERE r.request_id = request AND r.event_id = version)
    THEN RAISE EXCEPTION 'Offline write context leaked history or lost the original request receipt'; END IF;

    PERFORM set_config('secpal.offline_member', '', true);
    IF (SELECT count(*) FROM secpal.guard_evidence) <> 1
        OR NOT EXISTS (SELECT FROM secpal.guard_evidence e WHERE e.document->>11 = 'android-work-offline')
        OR EXISTS (SELECT FROM secpal.guard_request)
    THEN RAISE EXCEPTION 'Snapshot leaked private receipt data or hid an authorized ordinary entry'; END IF;
    SET CONSTRAINTS ALL DEFERRED;
    PERFORM set_config('secpal.offline_member', gen_random_uuid()::text, true);
    PERFORM set_config('secpal.offline_custodian_author', member::text, true);
    PERFORM set_config('secpal.offline_custody_site', gen_random_uuid()::text, true);
    IF EXISTS (SELECT FROM secpal.work_offline_custody()) THEN
        RAISE EXCEPTION 'Custody could establish a different site';
    END IF;
    PERFORM set_config('secpal.offline_custody_site', site::text, true);
    IF NOT EXISTS (SELECT FROM secpal.work_offline_custody()) OR EXISTS (SELECT FROM secpal.work_offline_context()) THEN
        RAISE EXCEPTION 'Custody failed or became ordinary WORK authority';
    END IF;
    BEGIN
        INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
            occurred_at, last_event, last_change, last_received, offline_review)
        VALUES (company, site, withheld, book, category, template, member, received, withheld_version, withheld_version, received, 'accepted');
        RAISE EXCEPTION 'Custody could directly publish withheld evidence';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
        occurred_at, last_event, last_change, last_received, offline_review)
    VALUES (company, site, withheld, book, category, template, member, received, withheld_version, withheld_version, received, 'withheld');
    INSERT INTO secpal.guard_evidence (tenant_id, site_id, entry_id, id, position, received_at, kind, document,
        nonce, leaf, root, predecessor, checkpoint)
    VALUES (company, site, withheld, withheld_version, 1, received, 'recorded',
        jsonb_build_array('secpal-guard-evidence-v4', company, site, book, withheld, withheld_version, '1', 'recorded',
            current_setting('secpal.test_guard'), member, endpoint, 'android-work-offline', received, received, received,
            category, template, null, null, null, null, '{"title":"Synthetic withheld evidence","answers":{}}'::jsonb,
            '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb, withheld_request,
            '{"withholdingReason":"authority-changed"}'::jsonb,
            jsonb_build_array(jsonb_build_object('id', original, 'length', '32'))),
        checkpoint, checkpoint, checkpoint, genesis, checkpoint);
    BEGIN
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'An offline entry could commit without its original';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.guard_attachment (tenant_id, site_id, entry_id, event_id, id, wrapped_key, ciphertext_length, ciphertext_digest)
        VALUES (company, site, withheld, withheld_version, gen_random_uuid(), checkpoint, 60, checkpoint);
        RAISE EXCEPTION 'Offline custody appended a file outside the manifest';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        INSERT INTO secpal.guard_attachment (tenant_id, site_id, entry_id, event_id, id, wrapped_key, ciphertext_length, ciphertext_digest)
        VALUES (company, site, withheld, withheld_version, original, checkpoint, 61, checkpoint);
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'An offline entry accepted an inconsistent original length';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO secpal.guard_attachment (tenant_id, site_id, entry_id, event_id, id, wrapped_key, ciphertext_length, ciphertext_digest)
    VALUES (company, site, withheld, withheld_version, original, checkpoint, 60, checkpoint);
    INSERT INTO secpal.guard_request (tenant_id, membership_id, request_id, site_id, entry_id, event_id, nonce, fingerprint)
    VALUES (company, member, withheld_request, site, withheld, withheld_version, checkpoint, checkpoint);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF NOT EXISTS (SELECT FROM secpal.guard_offline_receipt(withheld_request) r
            WHERE r.entry_id = withheld AND r.event_id = withheld_version AND r.review = 'withheld')
        OR EXISTS (SELECT FROM secpal.guard_entry) OR EXISTS (SELECT FROM secpal.guard_evidence)
        OR EXISTS (SELECT FROM secpal.guard_request) OR EXISTS (SELECT FROM secpal.guard_attachment)
    THEN RAISE EXCEPTION 'Custody leaked evidence or failed to acknowledge the original'; END IF;
    PERFORM set_config('secpal.offline_member', '', true);
    PERFORM set_config('secpal.offline_custodian_author', '', true);
    IF EXISTS (SELECT FROM secpal.guard_offline_receipt(withheld_request))
        OR (SELECT count(*) FROM secpal.guard_entry) <> 1
        OR (SELECT count(*) FROM secpal.guard_evidence) <> 1 OR EXISTS (SELECT FROM secpal.guard_attachment)
    THEN RAISE EXCEPTION 'A subsequent offline reader saw withheld evidence or lost ordinary site content'; END IF;
    PERFORM set_config('secpal.offline_member', member::text, true);
END;
$$;

SAVEPOINT offline_matters;
SET CONSTRAINTS ALL DEFERRED;
SET LOCAL ROLE secpal_migration;
INSERT INTO secpal.guard_retention_policy (tenant_id,days) VALUES (current_setting('secpal.test_tenant')::uuid,30);
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    PERFORM set_config('secpal.offline_custody_site',current_setting('secpal.test_site'),true);
    PERFORM set_config('secpal.offline_custodian_author',current_setting('secpal.test_member'),true);
    PERFORM set_config('secpal.offline_custody_recovery','',true);
    IF EXISTS (SELECT FROM secpal.guard_matter_actor()) THEN RAISE EXCEPTION 'Creation implied matter management'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_role SET permissions=permissions | 1073741824 | 67108864 WHERE tenant_id=current_setting('secpal.test_tenant')::uuid;
-- Reconcile the chain after the short grant expires, under runtime RLS.
DO $$
DECLARE
    expiry timestamptz := statement_timestamp() + interval '30 milliseconds';
BEGIN
    PERFORM set_config('secpal.test_capture',secpal.test_elapsed_capture(
        current_setting('secpal.test_member')::uuid,false,expiry)::text,true);
    PERFORM set_config('secpal.test_edit',secpal.test_elapsed_capture(
        current_setting('secpal.test_member')::uuid,false,expiry,true)::text,true);
    PERFORM pg_sleep_until(expiry);
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    a record;
    book uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    grant_id uuid := gen_random_uuid();
    matter uuid := gen_random_uuid();
    entry uuid;
    event uuid;
    attachment uuid := gen_random_uuid();
    after_id uuid;
    base uuid := matter;
    stamp timestamptz := statement_timestamp();
    proof bytea := sha256('synthetic matter'::bytea);
    genesis bytea := decode(repeat('00',32),'hex');
    action text;
    state text;
    seq integer := 1;
    doc jsonb;
BEGIN
    SELECT * INTO STRICT a FROM secpal.guard_matter_actor();
    IF NOT EXISTS (SELECT FROM secpal.work_offline_people(origin,cert) p WHERE p.permissions=50593792)
    THEN RAISE EXCEPTION 'Matter authority changed unrelated grants'; END IF;
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE tenant_id=a.org AND site_id=a.location;
    PERFORM set_config('secpal.amend_private','false',true),set_config('secpal.matter_grant',grant_id::text,true);
    PERFORM set_config('secpal.amend_entry',matter::text,true);
    FOREACH action IN ARRAY ARRAY['opened','linked','closed','reopened'] LOOP
        SET CONSTRAINTS ALL DEFERRED;
        event := CASE WHEN action='opened' THEN matter ELSE gen_random_uuid() END;
        entry := CASE WHEN action='linked' THEN gen_random_uuid() ELSE matter END;
        state := CASE action WHEN 'closed' THEN 'closed' WHEN 'linked' THEN NULL ELSE 'open' END;
        PERFORM set_config('secpal.amend_kind',action,true),set_config('secpal.amend_base',base::text,true);
        PERFORM set_config('secpal.offline_member',a.author::text,true);
        PERFORM set_config('secpal.offline_capture',(current_setting('secpal.test_capture')::jsonb
            || jsonb_build_object('request',event,'grant',grant_id,'digest','digest'))::text,true);
        PERFORM set_config('secpal.matter_after',gen_random_uuid()::text,true);
        IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Missing predecessor accepted'; END IF;
        PERFORM set_config('secpal.matter_after',coalesce(after_id::text,''),true);
        IF action<>'opened' THEN
            IF NOT EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Failed causal step %',action; END IF;
            PERFORM set_config('secpal.amend_base',gen_random_uuid()::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Competing root version accepted'; END IF;
            PERFORM set_config('secpal.amend_base',base::text,true),set_config('secpal.matter_grant',gen_random_uuid()::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Unrelated grant predecessor'; END IF;
            PERFORM set_config('secpal.matter_grant',grant_id::text,true);
        END IF;
        IF action IN ('opened','linked') THEN
            INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
                occurred_at,last_event,last_change,last_received,matter_id,matter_state)
            VALUES (a.org,a.location,entry,book,category,template,a.author,stamp,event,event,stamp,matter,state);
        ELSE
            seq := seq+1;
        END IF;
        doc := jsonb_build_array('secpal-guard-evidence-v3',a.org,a.location,book,entry,event,seq::text,
            CASE WHEN seq=1 THEN 'recorded' ELSE action END,current_setting('secpal.test_guard'),a.author,a.endpoint,
            'android-work-offline',stamp,stamp,stamp,category,template,null,matter,state,null,
            CASE WHEN seq=1 THEN '{"title":"Missing barrier key","answers":{}}'::jsonb END,
            '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb,event,
            jsonb_strip_nulls(jsonb_build_object('amendment',jsonb_build_object('entryId',matter,'expectedVersion',base,'kind',action),
                'grant',grant_id,'matterAfter',after_id,'endpointPayloadDigest','digest','endpointSignature','signature')));
        IF action='linked' THEN
            doc := jsonb_set(doc,'{0}','"secpal-guard-evidence-v4"') ||
                jsonb_build_array(jsonb_build_array(jsonb_build_object('id',attachment,'length','32')));
        END IF;
        INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,position,received_at,kind,document,
            nonce,leaf,root,predecessor,checkpoint)
        VALUES (a.org,a.location,entry,event,seq,stamp,doc->>7,doc,proof,proof,proof,CASE WHEN seq=1 THEN genesis ELSE proof END,proof);
        INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
        VALUES (a.org,a.author,event,a.location,entry,event,proof,proof);
        IF action='linked' THEN
            INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
            VALUES (a.org,a.location,entry,event,attachment,proof,60,proof);
        ELSIF seq>1 THEN
            IF NOT secpal.guard_finish_amendment(event) THEN RAISE EXCEPTION 'Matter update refused %',action; END IF;
            IF EXISTS (SELECT FROM secpal.guard_amendable())
            THEN RAISE EXCEPTION 'Matter version did not advance exactly once'; END IF;
            base := event;
        END IF;
        SET CONSTRAINTS ALL IMMEDIATE;
        IF secpal.guard_amendment_receipt(origin,cert,a.org,a.location,a.endpoint,a.author,event,grant_id,'digest','signature')
            IS DISTINCT FROM 'accepted' OR secpal.guard_amendment_receipt(origin,cert,a.org,a.location,a.endpoint,a.author,event,
                grant_id,'different','signature') IS NOT NULL THEN RAISE EXCEPTION 'Invalid matter receipt %',action; END IF;
        after_id := event;
        PERFORM set_config('secpal.offline_capture','',true);
    END LOOP;
    PERFORM set_config('secpal.offline_member','',true);
    IF (SELECT count(*) FROM secpal.guard_offline_matters(a.org,a.location))<>2
        OR NOT EXISTS (SELECT FROM secpal.guard_offline_matters(a.org,a.location) x WHERE x.entry=matter AND x.state='open' AND x.version=base)
        OR EXISTS (SELECT FROM secpal.guard_offline_matters(a.org,gen_random_uuid()))
        OR EXISTS (SELECT FROM secpal.guard_offline_targets(a.org,a.location) t WHERE t.entry=matter)
    THEN RAISE EXCEPTION 'Shared matter projection or site boundary failed'; END IF;
    PERFORM secpal.test_matter_change(matter,false);
    PERFORM set_config('secpal.offline_custody_recovery',gen_random_uuid()::text,true);
    IF EXISTS (SELECT FROM secpal.guard_matter_actor()) THEN RAISE EXCEPTION 'Historical custody implied management'; END IF;
END;
$$;
ROLLBACK TO offline_matters;

SAVEPOINT offline_changes;
SET CONSTRAINTS ALL DEFERRED;
SET LOCAL ROLE secpal_migration;
INSERT INTO secpal.guard_retention_policy (tenant_id,days) VALUES (current_setting('secpal.test_tenant')::uuid,30);
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    base record;
BEGIN
    PERFORM set_config('secpal.offline_member','',true);
    SELECT * INTO STRICT base FROM secpal.guard_offline_targets(current_setting('secpal.test_tenant')::uuid,
        current_setting('secpal.test_site')::uuid);
    IF base.creator_account::text<>current_setting('secpal.test_guard') OR base.content->>'title'<>'Synthetic evidence'
        OR EXISTS (SELECT FROM secpal.guard_offline_targets(gen_random_uuid(),current_setting('secpal.test_site')::uuid))
    THEN RAISE EXCEPTION 'Amendment snapshot exceeded ordinary visibility'; END IF;
    PERFORM set_config('secpal.offline_custody_recovery','',true);
    PERFORM set_config('secpal.offline_custodian_author',current_setting('secpal.test_member'),true);
    PERFORM set_config('secpal.amend_entry',base.entry::text,true);
    PERFORM set_config('secpal.amend_base',base.version::text,true);
    PERFORM set_config('secpal.amend_kind','supplemented',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Create implied amendment'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
-- An earlier membership and an unrelated account each authored an original.
-- Keep both historical memberships in the first events while the returning
-- worker uses only the current assignment.
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    worker uuid := current_setting('secpal.test_guard')::uuid;
    author record;
    entry uuid;
    event uuid;
    book uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    stamp timestamptz := statement_timestamp() - interval '100 days';
    proof bytea := sha256('historical fixture'::bytea);
BEGIN
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE tenant_id=org AND site_id=site;
    INSERT INTO secpal.tenant_membership (installation_id,tenant_id,account_id,tenant_epoch,state)
    SELECT installation_id,tenant_id,account_id,tenant_epoch,'revoked' FROM secpal.tenant_membership
    WHERE tenant_id=org AND id::text=current_setting('secpal.test_member');
    FOR author IN SELECT id,account_id FROM secpal.tenant_membership
        WHERE tenant_id=org AND id::text<>current_setting('secpal.test_member')
    LOOP
        entry := gen_random_uuid();
        event := gen_random_uuid();
        PERFORM set_config(CASE WHEN author.account_id=worker THEN 'secpal.test_own' ELSE 'secpal.test_other' END,entry::text,true);
        INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
            occurred_at,last_event,last_change,last_received)
        VALUES (org,site,entry,book,category,template,author.id,stamp,event,event,stamp);
        INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,position,received_at,kind,document,
            nonce,leaf,root,predecessor,checkpoint)
        VALUES (org,site,entry,event,1,stamp,'recorded',
            jsonb_build_array('secpal-guard-evidence-v1',org,site,book,entry,event,'1','recorded',
                author.account_id,author.id,null,'synthetic-browser-work',stamp,null,stamp,category,template,
                null,null,null,null,'{"title":"Historical entry","answers":{}}'::jsonb,
                '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb,gen_random_uuid()),
            proof,proof,proof,decode(repeat('00',32),'hex'),proof);
    END LOOP;
END;
$$;
UPDATE secpal.tenant_role SET permissions=permissions | 134217728 | 536870912
    WHERE tenant_id::text=current_setting('secpal.test_tenant') AND name='Synthetic ordinary guard';
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    target record;
    own boolean;
BEGIN
    FOR target IN SELECT * FROM secpal.guard_offline_targets(current_setting('secpal.test_tenant')::uuid,
            current_setting('secpal.test_site')::uuid)
        WHERE entry::text IN (current_setting('secpal.test_own'),current_setting('secpal.test_other'))
    LOOP
        own := target.entry::text=current_setting('secpal.test_own');
        PERFORM set_config('secpal.amend_entry',target.entry::text,true);
        PERFORM set_config('secpal.amend_base',target.version::text,true);
        PERFORM set_config('secpal.amend_kind','corrected',true);
        IF (target.creator_account::text=current_setting('secpal.test_guard')) IS DISTINCT FROM own
            OR EXISTS (SELECT FROM secpal.guard_amendable()) = own
        THEN RAISE EXCEPTION 'Other-only correction crossed the original account boundary'; END IF;
        PERFORM set_config('secpal.amend_kind','flagged',true);
        IF EXISTS (SELECT FROM secpal.guard_amendable()) = own
        THEN RAISE EXCEPTION 'Flagging compared membership instead of account'; END IF;
    END LOOP;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_role SET permissions=(permissions & ~134217728) | 67108864
    WHERE tenant_id::text=current_setting('secpal.test_tenant') AND name='Synthetic ordinary guard';
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    a record;
    received timestamptz := statement_timestamp();
    request uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    grant_id uuid := gen_random_uuid();
    test_hash bytea := sha256('supplement'::bytea);
    cert bytea := sha256('synthetic endpoint'::bytea);
    origin text := current_setting('secpal.offline_origin');
BEGIN
    PERFORM set_config('secpal.amend_kind','corrected',true);
    PERFORM set_config('secpal.amend_entry',entry::text,true), set_config('secpal.amend_base',version::text,true)
        FROM secpal.guard_offline_targets(current_setting('secpal.test_tenant')::uuid,current_setting('secpal.test_site')::uuid)
        WHERE entry::text=current_setting('secpal.test_other');
    IF NOT FOUND OR EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Own permitted foreign correction'; END IF;
    PERFORM set_config('secpal.amend_entry',entry::text,true), set_config('secpal.amend_base',version::text,true)
        FROM secpal.guard_offline_targets(current_setting('secpal.test_tenant')::uuid,current_setting('secpal.test_site')::uuid)
        WHERE entry::text=current_setting('secpal.test_own');
    SELECT * INTO STRICT a FROM secpal.guard_amendable();
    PERFORM set_config('secpal.amend_kind','flagged',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Employee flagged own entry'; END IF;
    PERFORM set_config('secpal.amend_kind','cancelled',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Correction implied cancellation'; END IF;
    PERFORM set_config('secpal.amend_kind','supplemented',true);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,position,received_at,kind,document,
        nonce,leaf,root,predecessor,checkpoint)
    SELECT a.org,a.location,a.entry,event,2,received,'supplemented',
        jsonb_build_array('secpal-guard-evidence-v4',a.org,a.location,v.document->3,a.entry,event,'2','supplemented',
            current_setting('secpal.test_guard'),a.author,a.endpoint,'android-work-offline',v.document->12,received,received,
            v.document->15,v.document->16,null,null,null,null,v.document->21,v.document->22,request,
            jsonb_build_object('amendment',jsonb_build_object('kind','supplemented','entryId',a.entry,'expectedVersion',a.base),
                'grant',grant_id,'endpointPayloadDigest','digest','endpointSignature','signature'),
            jsonb_build_array(jsonb_build_object('id',original,'length','32'))),
        test_hash,test_hash,test_hash,v.checkpoint,test_hash FROM secpal.guard_evidence v WHERE v.id=a.base;
    INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
    VALUES (a.org,a.author,request,a.location,a.entry,event,test_hash,test_hash);
    BEGIN
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'Supplement could commit without its original';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
    VALUES (a.org,a.location,a.entry,event,original,test_hash,60,test_hash);
    IF NOT secpal.guard_finish_amendment(event) THEN RAISE EXCEPTION 'Current supplement refused'; END IF;
    SET CONSTRAINTS ALL IMMEDIATE;
    IF EXISTS (SELECT FROM secpal.guard_amendable()) OR secpal.guard_finish_amendment(event)
        OR NOT EXISTS (SELECT FROM secpal.guard_offline_targets(a.org,a.location) t WHERE t.version=event
            AND t.creator_account::text=current_setting('secpal.test_guard'))
        OR secpal.guard_amendment_receipt(origin,cert,a.org,a.location,a.endpoint,a.author,request,
            grant_id,'digest','signature') IS DISTINCT FROM 'accepted'
        OR secpal.guard_amendment_receipt(origin,cert,a.org,a.location,a.endpoint,a.author,request,
            grant_id,'changed','signature') IS NOT NULL
    THEN RAISE EXCEPTION 'Stale base, changed bytes or receipt mismatch'; END IF;
END;
$$;
ROLLBACK TO offline_changes;

SAVEPOINT confidential_reports;
SET CONSTRAINTS ALL DEFERRED;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    author uuid := current_setting('secpal.test_member')::uuid;
    company uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    primary_member uuid;
    alternate_member uuid;
    alternate_account uuid := gen_random_uuid();
    recipient_role uuid;
    revision uuid;
BEGIN
    SELECT id INTO STRICT primary_member FROM secpal.tenant_membership WHERE tenant_id = company AND id <> author;
    INSERT INTO secpal.identity_account (id, kind, activated_at) VALUES (alternate_account, 'user', statement_timestamp());
    INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
    SELECT alternate_account, installation_id, 'Synthetic alternate', 'active' FROM secpal.tenant WHERE id = company;
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    SELECT installation_id, company, alternate_account, authority_epoch FROM secpal.tenant WHERE id = company
    RETURNING id INTO alternate_member;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
    VALUES (company, 'Synthetic named confidential recipient', 4295229440) RETURNING id INTO recipient_role;
    INSERT INTO secpal.tenant_assignment
        (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    SELECT company, m.id, recipient_role, company, u.authority_epoch, m.tenant_epoch, site, statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id
    WHERE m.id IN (primary_member, alternate_member);
    INSERT INTO secpal.guard_route (tenant_id, site_id, primary_membership, alternate_membership)
    VALUES (company, site, primary_member, alternate_member) RETURNING guard_route.revision INTO revision;
    PERFORM set_config('secpal.offline_custodian_author', author::text, true);
    PERFORM set_config('secpal.test_primary', primary_member::text, true);
    PERFORM set_config('secpal.test_alternate', alternate_member::text, true);
    PERFORM set_config('secpal.offline_route_revision', revision::text, true);
    PERFORM set_config('secpal.offline_route', 'alternate', true);
END;
$$;

SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_confidential_routes()) THEN
        RAISE EXCEPTION 'Ordinary capture authority exposed confidential routing';
    END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_role SET permissions = permissions | 2147483648
WHERE tenant_id::text = current_setting('secpal.test_tenant') AND name = 'Synthetic ordinary guard';

SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    author uuid := current_setting('secpal.test_member')::uuid;
    company uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    primary_member uuid := current_setting('secpal.test_primary')::uuid;
    recipient uuid := current_setting('secpal.test_alternate')::uuid;
    endpoint uuid := current_setting('secpal.test_endpoint')::uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    book uuid;
    entry uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    request uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    received timestamptz := statement_timestamp();
    checkpoint bytea := sha256('confidential test checkpoint'::bytea);
    genesis bytea := decode(repeat('00', 32), 'hex');
BEGIN
    IF (SELECT count(*) FROM secpal.work_offline_confidential_routes()) <> 2
        OR secpal.work_offline_confidential_target(company, site, author::text, primary_member)
        OR secpal.work_offline_confidential_target(company, gen_random_uuid(), author::text, recipient)
        OR secpal.work_offline_confidential_target(gen_random_uuid(), site, author::text, recipient)
        OR NOT secpal.work_offline_confidential_target(company, site, author::text, recipient)
    THEN RAISE EXCEPTION 'Offline confidential route escaped its selected author, recipient or scope'; END IF;
    SELECT id INTO STRICT book FROM secpal.guard_book;
    BEGIN
        INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
            recipient_membership, occurred_at, last_event, last_change, last_received, offline_review)
        VALUES (company, site, entry, book, category, template, author, recipient, received, event, event, received, 'withheld');
        RAISE EXCEPTION 'A confidential report entered the ordinary review queue';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version, creator_membership,
        recipient_membership, occurred_at, last_event, last_change, last_received)
    VALUES (company, site, entry, book, category, template, author, recipient, received, event, event, received);
    INSERT INTO secpal.guard_evidence (tenant_id, site_id, entry_id, id, recipient_membership, position, received_at, kind, document,
        nonce, leaf, root, predecessor, checkpoint)
    VALUES (company, site, entry, event, recipient, 1, received, 'recorded',
        jsonb_build_array('secpal-guard-evidence-v4', company, site, book, entry, event, '1', 'recorded',
            current_setting('secpal.test_guard'), author, endpoint, 'android-work-offline', received, received, received,
            category, template, recipient, null, null, null, '{"title":"Synthetic misconduct observation","answers":{}}'::jsonb,
            '{"label":{"original":"Synthetic ordinary entry"},"fields":[]}'::jsonb, request,
            jsonb_build_object('grant',request,'endpointPayloadDigest','digest','endpointSignature','signature',
                'confidentialRoute', jsonb_build_object('route', 'alternate', 'recipient', recipient,
                'revision', current_setting('secpal.offline_route_revision'))),
            jsonb_build_array(jsonb_build_object('id', original, 'length', '32'))),
        checkpoint, checkpoint, checkpoint, genesis, checkpoint);
    BEGIN
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'A confidential report could commit without its original';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO secpal.guard_attachment (tenant_id, site_id, entry_id, event_id, id, wrapped_key, ciphertext_length, ciphertext_digest)
    VALUES (company, site, entry, event, original, checkpoint, 60, checkpoint);
    INSERT INTO secpal.guard_request (tenant_id, membership_id, request_id, site_id, entry_id, event_id, nonce, fingerprint)
    VALUES (company, author, request, site, entry, event, checkpoint, checkpoint);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF NOT EXISTS (SELECT FROM secpal.guard_offline_receipt(request) r WHERE r.entry_id = entry AND r.event_id = event AND r.review IS NULL)
        OR EXISTS (SELECT FROM secpal.guard_entry WHERE id = entry)
        OR EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id = entry)
        OR EXISTS (SELECT FROM secpal.guard_attachment WHERE entry_id = entry)
    THEN RAISE EXCEPTION 'Confidential submission could not acknowledge the same request or leaked content to the offline author'; END IF;

    PERFORM set_config('secpal.offline_member', '', true);
    IF EXISTS (SELECT FROM secpal.guard_offline_receipt(request))
        OR EXISTS (SELECT FROM secpal.guard_entry WHERE id = entry)
        OR EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id = entry)
        OR EXISTS (SELECT FROM secpal.guard_attachment WHERE entry_id = entry)
    THEN RAISE EXCEPTION 'Confidential evidence entered the shared offline snapshot'; END IF;
    PERFORM set_config('secpal.offline_member', author::text, true);
    PERFORM set_config('secpal.test_confidential_request', request::text, true);
END;
$$;

-- An addressed employee needs no ordinary journal or new-report permission.
SAVEPOINT private_amendments;
SET CONSTRAINTS ALL DEFERRED;
SET LOCAL ROLE secpal_migration;
INSERT INTO secpal.guard_retention_policy (tenant_id,days) VALUES (current_setting('secpal.test_tenant')::uuid,30);
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    editor uuid := current_setting('secpal.test_alternate')::uuid;
    employee uuid;
    employee_key bigint;
BEGIN
    INSERT INTO secpal.employee (tenant_id,reference,given_name,family_name)
    VALUES (org,'RECIPIENT','Synthetic','Recipient') RETURNING id,range_key INTO employee,employee_key;
    INSERT INTO secpal.employee_membership (tenant_id,employee_id,membership_id,linked_by)
    VALUES (org,employee,editor,current_setting('secpal.test_member')::uuid);
    INSERT INTO secpal.employment_period (tenant_id,employee_id,employee_key,starts_on)
    VALUES (org,employee,employee_key,current_date-2);
    INSERT INTO secpal.identity_credential (id,account_id,public_key,signature_counter,account_kind)
    SELECT sha256('recipient'::bytea),account_id,sha256('recipient'::bytea),0,'user'
    FROM secpal.tenant_membership WHERE tenant_id=org AND id=editor;
    UPDATE secpal.tenant_role SET permissions=permissions | 134217728
    WHERE tenant_id=org AND name='Synthetic named confidential recipient';
END;
$$;

SAVEPOINT named_matter;
UPDATE secpal.tenant_role SET permissions=permissions | 1073741824 | 2147483648 | 33554432 | 67108864
WHERE tenant_id::text=current_setting('secpal.test_tenant')
    AND name IN ('Synthetic ordinary guard','Synthetic named confidential recipient');
-- Reconcile the chain after the short grant expires, under runtime RLS.
DO $$
DECLARE
    expiry timestamptz := statement_timestamp() + interval '30 milliseconds';
BEGIN
    PERFORM set_config('secpal.test_capture',secpal.test_elapsed_capture(
        current_setting('secpal.test_member')::uuid,false,expiry)::text,true);
    PERFORM set_config('secpal.test_named',secpal.test_elapsed_capture(
        current_setting('secpal.test_alternate')::uuid,true,expiry)::text,true);
    PERFORM set_config('secpal.test_edit',secpal.test_elapsed_capture(
        current_setting('secpal.test_alternate')::uuid,true,expiry,true)::text,true);
    PERFORM pg_sleep_until(expiry);
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    creator uuid := current_setting('secpal.test_member')::uuid;
    recipient uuid := current_setting('secpal.test_alternate')::uuid;
    endpoint uuid := current_setting('secpal.test_endpoint')::uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    book uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    grant_id uuid := gen_random_uuid();
    matter uuid := gen_random_uuid();
    actor uuid;
    account uuid;
    entry uuid;
    event uuid;
    attachment uuid := gen_random_uuid();
    previous uuid;
    base uuid := matter;
    stamp timestamptz := statement_timestamp();
    proof bytea := sha256('synthetic private matter'::bytea);
    genesis bytea := decode(repeat('00',32),'hex');
    action text;
    state text;
    seq integer := 1;
    doc jsonb;
BEGIN
    SELECT id INTO STRICT book FROM secpal.guard_book;
    PERFORM set_config('secpal.offline_custody_site',site::text,true),set_config('secpal.offline_custody_recovery','',true);
    PERFORM set_config('secpal.amend_private','true',true),set_config('secpal.matter_grant',grant_id::text,true);
    PERFORM set_config('secpal.amend_entry',matter::text,true),set_config('secpal.amend_creator',creator::text,true);
    FOREACH action IN ARRAY ARRAY['opened','linked','closed','reopened'] LOOP
        SET CONSTRAINTS ALL DEFERRED;
        actor := CASE WHEN action='opened' THEN creator ELSE recipient END;
        event := CASE WHEN action='opened' THEN matter ELSE gen_random_uuid() END;
        entry := CASE WHEN action='linked' THEN gen_random_uuid() ELSE matter END;
        state := CASE action WHEN 'closed' THEN 'closed' WHEN 'linked' THEN NULL ELSE 'open' END;
        SELECT p.account_id INTO STRICT account FROM secpal.work_offline_people(origin,cert) p WHERE p.membership_id=actor;
        PERFORM set_config('secpal.amend_kind',action,true),set_config('secpal.amend_base',base::text,true);
        PERFORM set_config('secpal.offline_member',actor::text,true);
        PERFORM set_config('secpal.offline_capture',(current_setting(CASE WHEN action='opened' THEN 'secpal.test_capture' ELSE 'secpal.test_named' END)::jsonb
            || jsonb_build_object('request',event,'grant',grant_id,'digest','digest'))::text,true);
        PERFORM set_config('secpal.offline_custodian_author',creator::text,true),set_config('secpal.matter_after',coalesce(previous::text,''),true);
        IF action<>'opened' THEN
            PERFORM set_config('secpal.offline_route','matter',true),set_config('secpal.offline_route_revision',base::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Creator accessed named matter'; END IF;
            PERFORM set_config('secpal.offline_custodian_author',actor::text,true),set_config('secpal.amend_private','false',true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Ordinary scope reached named matter'; END IF;
            PERFORM set_config('secpal.amend_private','true',true),set_config('secpal.matter_after',gen_random_uuid()::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Missing confidential predecessor'; END IF;
            PERFORM set_config('secpal.matter_after',previous::text,true),set_config('secpal.amend_base',gen_random_uuid()::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Stale confidential matter'; END IF;
            PERFORM set_config('secpal.amend_base',base::text,true),set_config('secpal.amend_creator',actor::text,true);
            IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Historical membership changed'; END IF;
            PERFORM set_config('secpal.amend_creator',creator::text,true);
            IF NOT EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Recipient refused %',action; END IF;
        END IF;
        IF action IN ('opened','linked') THEN
            INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
                recipient_membership,occurred_at,last_event,last_change,last_received,matter_id,matter_state)
            VALUES (org,site,entry,book,category,template,actor,recipient,stamp,event,event,stamp,matter,state);
        ELSE
            seq := seq+1;
        END IF;
        doc := jsonb_build_array('secpal-guard-evidence-v3',org,site,book,entry,event,seq::text,
            CASE WHEN seq=1 THEN 'recorded' ELSE action END,account,actor,endpoint,
            'android-work-offline',stamp,stamp,stamp,category,template,recipient,matter,state,null,
            CASE WHEN seq=1 THEN '{"title":"Recurring equipment failure","answers":{}}'::jsonb END,
            '{"label":{"original":"Synthetic confidential entry"},"fields":[]}'::jsonb,event,
            jsonb_strip_nulls(jsonb_build_object('amendment',jsonb_build_object('entryId',matter,'expectedVersion',base,'kind',action),
                'confidentialRoute',jsonb_build_object('revision',current_setting('secpal.offline_route_revision'),
                    'route',current_setting('secpal.offline_route'),'recipient',recipient),
                'originalMember',CASE WHEN action<>'opened' THEN creator END,
                'grant',grant_id,'matterAfter',previous,'endpointPayloadDigest','digest','endpointSignature','signature')));
        IF action='linked' THEN
            doc := jsonb_set(doc,'{0}','"secpal-guard-evidence-v4"') ||
                jsonb_build_array(jsonb_build_array(jsonb_build_object('id',attachment,'length','32')));
        END IF;
        INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,document,
            nonce,leaf,root,predecessor,checkpoint)
        VALUES (org,site,entry,event,recipient,seq,stamp,doc->>7,doc,proof,proof,proof,CASE WHEN seq=1 THEN genesis ELSE proof END,proof);
        INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
        VALUES (org,actor,event,site,entry,event,proof,proof);
        IF action='linked' THEN
            BEGIN
                SET CONSTRAINTS ALL IMMEDIATE;
                RAISE EXCEPTION 'Private link lost its original';
            EXCEPTION WHEN check_violation THEN NULL;
            END;
            INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
            VALUES (org,site,entry,event,attachment,proof,60,proof);
        ELSIF seq>1 THEN
            IF NOT secpal.guard_finish_amendment(event) THEN RAISE EXCEPTION 'Private state refused %',action; END IF;
            base := event;
        END IF;
        SET CONSTRAINTS ALL IMMEDIATE;
        IF NOT EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,site,endpoint,actor,recipient,event,grant_id,
                'digest','signature',false,CASE WHEN action<>'opened' THEN creator END) x WHERE x.state='accepted')
            OR secpal.guard_amendment_receipt(origin,cert,org,site,endpoint,actor,event,grant_id,'digest','signature') IS NOT NULL
            THEN RAISE EXCEPTION 'Wrong channel or missing private matter receipt %',action; END IF;
        previous := event;
        PERFORM set_config('secpal.offline_capture','',true);
    END LOOP;
    PERFORM set_config('secpal.offline_member','',true);
    IF (SELECT count(*) FROM secpal.guard_private_matters(org,site,recipient))<>2
        OR NOT EXISTS (SELECT FROM secpal.guard_private_matters(org,site,recipient) x WHERE x.entry=matter AND x.state='open' AND x.version=base)
        OR EXISTS (SELECT FROM secpal.guard_private_matters(org,site,creator))
        OR EXISTS (SELECT FROM secpal.guard_private_matters(org,gen_random_uuid(),recipient))
        OR EXISTS (SELECT FROM secpal.guard_offline_matters(org,site) x WHERE x.root=matter)
        OR EXISTS (SELECT FROM secpal.guard_private_targets(org,site) x WHERE x.entry=matter)
        OR EXISTS (SELECT FROM secpal.guard_entry WHERE matter_id=matter)
    THEN RAISE EXCEPTION 'Named matter visibility failed'; END IF;
    PERFORM secpal.test_matter_change(matter,true);
END;
$$;
SET LOCAL ROLE secpal_migration;
DELETE FROM secpal.guard_route WHERE tenant_id::text=current_setting('secpal.test_tenant');
UPDATE secpal.tenant_role SET permissions=4295229440 WHERE name='Synthetic named confidential recipient'
    AND tenant_id::text=current_setting('secpal.test_tenant');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF (SELECT count(*) FROM secpal.guard_private_matters(current_setting('secpal.test_tenant')::uuid,
        current_setting('secpal.test_site')::uuid,current_setting('secpal.test_alternate')::uuid))<>2
    THEN RAISE EXCEPTION 'Changed new-report route removed historical recipient'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_role SET permissions=262144 WHERE name='Synthetic named confidential recipient'
    AND tenant_id::text=current_setting('secpal.test_tenant');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_private_matters(current_setting('secpal.test_tenant')::uuid,
        current_setting('secpal.test_site')::uuid,current_setting('secpal.test_alternate')::uuid))
    THEN RAISE EXCEPTION 'Withdrawn named recipient still sees matters'; END IF;
END;
$$;
ROLLBACK TO named_matter;
-- A new-report route change does not replace a historical addressee.
DELETE FROM secpal.guard_route
WHERE tenant_id::text=current_setting('secpal.test_tenant') AND site_id::text=current_setting('secpal.test_site');
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org_id uuid := current_setting('secpal.test_tenant')::uuid;
    location_id uuid := current_setting('secpal.test_site')::uuid;
    editor uuid := current_setting('secpal.test_alternate')::uuid;
    creator uuid := current_setting('secpal.test_member')::uuid;
    t record;
    a record;
    request uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    grant_id uuid := gen_random_uuid();
    test_hash bytea := sha256('private supplement'::bytea);
    cert bytea := sha256('synthetic endpoint'::bytea);
    origin text := current_setting('secpal.offline_origin');
    received timestamptz := statement_timestamp();
    editor_account uuid;
BEGIN
    PERFORM set_config('secpal.offline_member','',true);
    SELECT * INTO STRICT t FROM secpal.guard_private_targets(org_id,location_id);
    SELECT p.account_id INTO STRICT editor_account FROM secpal.work_offline_people(origin,cert,true,true) p
    WHERE p.membership_id=editor;
    IF t.recipient<>editor OR t.original_member<>creator
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin,cert) p WHERE p.membership_id=editor)
        OR EXISTS (SELECT FROM secpal.guard_private_targets(org_id,gen_random_uuid()))
        OR EXISTS (SELECT FROM secpal.guard_offline_targets(org_id,location_id) o WHERE o.entry=t.entry)
        OR EXISTS (SELECT FROM secpal.guard_offline_matters(org_id,location_id) o WHERE o.entry=t.entry OR o.root=t.entry)
    THEN RAISE EXCEPTION 'Named edit authority escaped its scope'; END IF;
    PERFORM set_config('secpal.offline_custody_recovery','',true);
    PERFORM set_config('secpal.amend_kind','corrected',true);
    PERFORM set_config('secpal.amend_entry',t.entry::text,true);
    PERFORM set_config('secpal.amend_base',t.version::text,true);
    PERFORM set_config('secpal.amend_creator',creator::text,true);
    PERFORM set_config('secpal.amend_private','true',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) OR EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id=t.entry)
    THEN RAISE EXCEPTION 'Authorship opened confidential history'; END IF;
    PERFORM set_config('secpal.offline_custodian_author',editor::text,true);
    SELECT * INTO STRICT a FROM secpal.guard_amendable();
    PERFORM set_config('secpal.amend_private','false',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Ordinary edit reached private stream'; END IF;
    PERFORM set_config('secpal.amend_private','true',true);
    PERFORM set_config('secpal.amend_kind','cancelled',true);
    IF EXISTS (SELECT FROM secpal.guard_amendable()) THEN RAISE EXCEPTION 'Edit allowed cancellation'; END IF;
    PERFORM set_config('secpal.amend_kind','supplemented',true);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,
        document,nonce,leaf,root,predecessor,checkpoint)
    SELECT a.org,a.location,a.entry,event,editor,2,received,'supplemented',
        jsonb_build_array('secpal-guard-evidence-v4',a.org,a.location,v.document->3,a.entry,event,'2','supplemented',
            editor_account,editor,a.endpoint,'android-work-offline',v.document->12,received,received,
            v.document->15,v.document->16,editor,null,null,null,v.document->21,v.document->22,request,
            jsonb_build_object('amendment',jsonb_build_object('kind','supplemented','entryId',a.entry,'expectedVersion',a.base),
                'originalMember',creator,'confidentialRoute',jsonb_build_object('recipient',editor,'route','entry','revision',a.base),
                'grant',grant_id,'endpointPayloadDigest','digest','endpointSignature','signature'),
            jsonb_build_array(jsonb_build_object('id',original,'length','32'))),
        test_hash,test_hash,test_hash,v.checkpoint,test_hash FROM secpal.guard_evidence v WHERE v.id=a.base;
    IF NOT FOUND THEN RAISE EXCEPTION 'No authorized base'; END IF;
    INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
    VALUES (a.org,editor,request,a.location,a.entry,event,test_hash,test_hash);
    BEGIN
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'Private supplement committed without original';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
    VALUES (a.org,a.location,a.entry,event,original,test_hash,60,test_hash);
    IF NOT secpal.guard_finish_amendment(event) THEN RAISE EXCEPTION 'Private supplement refused'; END IF;
    SET CONSTRAINTS ALL IMMEDIATE;
    IF EXISTS (SELECT FROM secpal.guard_amendable()) OR secpal.guard_finish_amendment(event)
        OR EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id=t.entry)
        OR secpal.guard_amendment_receipt(origin,cert,a.org,a.location,a.endpoint,editor,request,
            grant_id,'digest','signature') IS NOT NULL
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,cert,a.org,a.location,a.endpoint,editor,editor,request,
            grant_id,'altered','signature',false,creator))
    THEN RAISE EXCEPTION 'Stale private base, wrong channel or mismatched proof accepted'; END IF;
    PERFORM set_config('secpal.test_private_request',request::text,true);
    PERFORM set_config('secpal.test_private_grant',grant_id::text,true);
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp()
WHERE membership_id::text=current_setting('secpal.test_alternate');
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    editor uuid := current_setting('secpal.test_alternate')::uuid;
    creator uuid := current_setting('secpal.test_member')::uuid;
    device uuid;
BEGIN
    SELECT endpoint_id INTO STRICT device FROM secpal.work_offline_custody();
    IF EXISTS (SELECT FROM secpal.guard_private_targets(org,site)) OR
        (SELECT state FROM secpal.private_receipt(current_setting('secpal.offline_origin'),sha256('synthetic endpoint'::bytea),
            org,site,device,editor,editor,current_setting('secpal.test_private_request')::uuid,
            current_setting('secpal.test_private_grant')::uuid,'digest','signature',true,creator)) IS DISTINCT FROM 'accepted'
    THEN RAISE EXCEPTION 'Receipt after withdrawal lost or recipient access restored'; END IF;
END;
$$;
ROLLBACK TO private_amendments;

SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_assignment SET revoked_at = statement_timestamp()
WHERE membership_id::text = current_setting('secpal.test_alternate');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_confidential_routes() WHERE route = 'alternate')
        OR EXISTS (SELECT FROM secpal.guard_offline_receipt(current_setting('secpal.test_confidential_request')::uuid))
    THEN RAISE EXCEPTION 'A withdrawn recipient still qualified for offline acceptance'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.guard_route SET (primary_membership, alternate_membership) = (alternate_membership, primary_membership)
WHERE site_id::text = current_setting('secpal.test_site');
UPDATE secpal.guard_route SET (primary_membership, alternate_membership) = (alternate_membership, primary_membership)
WHERE site_id::text = current_setting('secpal.test_site');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.work_offline_confidential_routes()
            WHERE route = 'primary' AND revision::text <> current_setting('secpal.offline_route_revision'))
    THEN RAISE EXCEPTION 'Restoring the same route revived a prior revision'; END IF;
END;
$$;
-- An exact receipt is recoverable after withdrawal, with no route restoration.
SET CONSTRAINTS ALL DEFERRED;
SET LOCAL ROLE secpal_migration;
INSERT INTO secpal.guard_retention_policy (tenant_id,days) VALUES (current_setting('secpal.test_tenant')::uuid,30);
UPDATE secpal.work_endpoint SET revoked_at=statement_timestamp(),revoked_by=current_setting('secpal.test_guard')::uuid
WHERE id=current_setting('secpal.test_endpoint')::uuid;
UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp()
WHERE membership_id=current_setting('secpal.test_member')::uuid AND revoked_at IS NULL;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    device uuid := current_setting('secpal.test_endpoint')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    target uuid := current_setting('secpal.test_alternate')::uuid;
    request uuid := current_setting('secpal.test_confidential_request')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_context()) OR
        (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'digest','signature',true))
            IS DISTINCT FROM 'accepted'
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'wrong','signature',false))
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'digest','wrong',false))
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,location,device,member,gen_random_uuid(),request,request,'digest','signature',false))
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,sha256(cert),org,location,device,member,target,request,request,'digest','signature',false))
    THEN RAISE EXCEPTION 'Lost-response recovery failed or escaped the original'; END IF;
    request := gen_random_uuid();
    PERFORM set_config('secpal.test_archive',request::text,true);
    IF (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',true))
        IS DISTINCT FROM 'unconfirmed' OR EXISTS (SELECT FROM secpal.private_cases(location))
        OR secpal.guard_recovery_endpoint(origin,cert) IS NOT NULL
        OR secpal.authorize_private_archive(location,request,'unauthorized')
    THEN RAISE EXCEPTION 'Offline endpoint could authorize private disposition'; END IF;
END;
$$;

-- Test the transfer side independently of the browser hardware ceremony.
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_role SET permissions=permissions | 1099511627776
WHERE tenant_id::text=current_setting('secpal.test_tenant') AND name='Synthetic named confidential recipient';
SAVEPOINT returning_party;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    author uuid := current_setting('secpal.test_member')::uuid;
    recipient uuid := current_setting('secpal.test_alternate')::uuid;
    party uuid;
    replacement uuid;
BEGIN
    FOREACH party IN ARRAY ARRAY[author,recipient] LOOP
        UPDATE secpal.tenant_membership SET state='revoked' WHERE tenant_id=org AND id=party;
        INSERT INTO secpal.tenant_membership (installation_id,tenant_id,account_id,tenant_epoch)
        SELECT installation_id,tenant_id,account_id,tenant_epoch FROM secpal.tenant_membership
        WHERE tenant_id=org AND id=party RETURNING id INTO STRICT replacement;
        IF secpal.private_independent(org,replacement,author,recipient)
            OR secpal.private_independent(org,party,author,recipient)
            OR secpal.private_independent(org,gen_random_uuid(),author,recipient)
            OR NOT secpal.private_independent(org,current_setting('secpal.test_primary')::uuid,author,recipient)
        THEN RAISE EXCEPTION 'Archive officer independence lost across membership changes'; END IF;
    END LOOP;
END;
$$;
ROLLBACK TO SAVEPOINT returning_party;

UPDATE secpal.guard_private_transfer SET reviewer=current_setting('secpal.test_primary')::uuid,
    approved=statement_timestamp(),reason='Synthetic route withdrawn',
    revision=secpal.private_revision(tenant_id,site_id,current_setting('secpal.test_primary')::uuid)
WHERE request_id=current_setting('secpal.test_archive')::uuid;

SAVEPOINT withdraw_archive_officer;
UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp()
WHERE membership_id=current_setting('secpal.test_primary')::uuid AND revoked_at IS NULL;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    request uuid := current_setting('secpal.test_archive')::uuid;
BEGIN
    IF (SELECT state FROM secpal.private_receipt(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'),'hex'), current_setting('secpal.test_tenant')::uuid,
        current_setting('secpal.test_site')::uuid, current_setting('secpal.test_endpoint')::uuid,
        current_setting('secpal.test_member')::uuid, current_setting('secpal.test_alternate')::uuid,
        request, request, 'other', 'proof', true)) IS DISTINCT FROM 'unconfirmed'
        OR secpal.guard_recovery_endpoint(current_setting('secpal.offline_origin'),
            decode(current_setting('secpal.offline_certificate'),'hex')) IS NOT NULL
    THEN RAISE EXCEPTION 'A withdrawn officer still authorized sealed transfer'; END IF;
END;
$$;
ROLLBACK TO SAVEPOINT withdraw_archive_officer;

-- A separate sealed amendment after endpoint withdrawal has the editor
-- as recipient. Neither the editor nor the original reporter can authorize it.
SAVEPOINT sealed_change;
SET LOCAL ROLE secpal_migration;
DELETE FROM secpal.guard_private_transfer WHERE request_id=current_setting('secpal.test_archive')::uuid;
SELECT set_config('secpal.test_editor_account',account_id::text,true)
FROM secpal.tenant_membership WHERE id=current_setting('secpal.test_alternate')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    device uuid := current_setting('secpal.test_endpoint')::uuid;
    creator uuid := current_setting('secpal.test_member')::uuid;
    editor uuid := current_setting('secpal.test_alternate')::uuid;
    request uuid := current_setting('secpal.test_archive')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
BEGIN
    IF EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,location,device,editor,editor,request,request,'other','proof',true))
        OR (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,editor,editor,request,request,
                'other','proof',true,creator)) IS DISTINCT FROM 'unconfirmed'
    THEN RAISE EXCEPTION 'Private amendment registration did not require historical author'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.guard_private_transfer SET reviewer=current_setting('secpal.test_primary')::uuid,
    approved=statement_timestamp(),reason='Synthetic superseded change',
    revision=secpal.private_revision(tenant_id,site_id,current_setting('secpal.test_primary')::uuid)
WHERE request_id=current_setting('secpal.test_archive')::uuid;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    device uuid := current_setting('secpal.test_endpoint')::uuid;
    creator uuid := current_setting('secpal.test_member')::uuid;
    member uuid := current_setting('secpal.test_alternate')::uuid;
    base uuid := gen_random_uuid();
    target uuid := current_setting('secpal.test_alternate')::uuid;
    request uuid := current_setting('secpal.test_archive')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    choice record;
    entry uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    book uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    received timestamptz := statement_timestamp();
    checkpoint bytea := sha256('sealed'::bytea);
BEGIN
    SELECT * INTO STRICT choice FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',false,creator);
    IF choice.state<>'authorized' OR EXISTS (SELECT FROM secpal.private_upload())
        OR secpal.guard_recovery_endpoint(origin,cert) IS DISTINCT FROM device
        OR secpal.guard_recovery_endpoint('https://unrelated.invalid',cert) IS NOT NULL
        OR secpal.guard_recovery_endpoint(origin,sha256(cert)) IS NOT NULL
        OR has_function_privilege('secpal_runtime','secpal.eligible_private_uploads(bytea)','EXECUTE')
    THEN RAISE EXCEPTION 'Missing approval binding'; END IF;
    PERFORM set_config('secpal.private_approval',choice.approval::text,true);
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE site_id=location;
    INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
        recipient_membership,occurred_at,last_event,last_change,last_received)
    VALUES (org,location,entry,book,category,template,member,target,received,event,event,received);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,
        document,nonce,leaf,root,predecessor,checkpoint)
    VALUES (org,location,entry,event,target,1,received,'recorded',
        jsonb_build_array('secpal-guard-evidence-v4',org,location,book,entry,event,'1','recorded',
            current_setting('secpal.test_editor_account'),member,device,'android-work-offline',received,received,received,
            category,template,target,null,null,null,'{}'::jsonb,'{}'::jsonb,request,
            jsonb_build_object('grant',request,'endpointPayloadDigest','other','endpointSignature','proof',
                'sealedArchive',jsonb_build_object('approval',choice.approval,'reviewer',choice.reviewer_id,
                    'reason',choice.rationale,'approvedAt',choice.decided),
                'originalMember',creator,'amendment',jsonb_build_object('entryId',gen_random_uuid(),
                    'expectedVersion',base,'kind','supplemented'),
                'confidentialRoute',jsonb_build_object('recipient',target,'route','entry','revision',base)),
            jsonb_build_array(jsonb_build_object('id',original,'length','32'))),
        checkpoint,checkpoint,checkpoint,decode(repeat('00',32),'hex'),checkpoint);
    INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
    VALUES (org,location,entry,event,original,checkpoint,60,checkpoint);
    INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
    VALUES (org,member,request,location,entry,event,checkpoint,checkpoint);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF NOT secpal.finish_private_archive() THEN RAISE EXCEPTION 'Missing final disposition'; END IF;
    IF EXISTS (SELECT FROM secpal.private_upload()) OR secpal.finish_private_archive()
        OR secpal.guard_recovery_endpoint(origin,cert) IS NOT NULL
    THEN RAISE EXCEPTION 'Consumed approval remained usable'; END IF;
    IF (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',true,creator))
        IS DISTINCT FROM 'archived' OR secpal.guard_offline_visible(org,location,entry)
        OR EXISTS (SELECT FROM secpal.work_offline_context())
        OR EXISTS (SELECT FROM secpal.guard_proposal_cases(location))
        OR EXISTS (SELECT FROM secpal.guard_private_targets(org,location))
    THEN RAISE EXCEPTION 'Sealed archive lost receipt or restored authority'; END IF;
END;
$$;
ROLLBACK TO sealed_change;

SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    device uuid := current_setting('secpal.test_endpoint')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    target uuid := current_setting('secpal.test_alternate')::uuid;
    request uuid := current_setting('secpal.test_archive')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
    choice record;
    entry uuid := gen_random_uuid();
    event uuid := gen_random_uuid();
    original uuid := gen_random_uuid();
    book uuid;
    category uuid := current_setting('secpal.test_category')::uuid;
    template uuid := current_setting('secpal.test_template')::uuid;
    received timestamptz := statement_timestamp();
    checkpoint bytea := sha256('sealed'::bytea);
BEGIN
    SELECT * INTO STRICT choice FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',false);
    IF choice.state<>'authorized' OR EXISTS (SELECT FROM secpal.private_upload())
        OR secpal.guard_recovery_endpoint(origin,cert) IS DISTINCT FROM device
        OR secpal.guard_recovery_endpoint('https://unrelated.invalid',cert) IS NOT NULL
        OR secpal.guard_recovery_endpoint(origin,sha256(cert)) IS NOT NULL
        OR has_function_privilege('secpal_runtime','secpal.eligible_private_uploads(bytea)','EXECUTE')
    THEN RAISE EXCEPTION 'Missing approval binding'; END IF;
    PERFORM set_config('secpal.private_approval',choice.approval::text,true);
    SELECT id INTO STRICT book FROM secpal.guard_book WHERE site_id=location;
    INSERT INTO secpal.guard_entry (tenant_id,site_id,id,book_id,category_id,template_version,creator_membership,
        recipient_membership,occurred_at,last_event,last_change,last_received)
    VALUES (org,location,entry,book,category,template,member,target,received,event,event,received);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,kind,
        document,nonce,leaf,root,predecessor,checkpoint)
    VALUES (org,location,entry,event,target,1,received,'recorded',
        jsonb_build_array('secpal-guard-evidence-v4',org,location,book,entry,event,'1','recorded',
            current_setting('secpal.test_guard'),member,device,'android-work-offline',received,received,received,
            category,template,target,null,null,null,'{}'::jsonb,'{}'::jsonb,request,
            jsonb_build_object('grant',request,'endpointPayloadDigest','other','endpointSignature','proof',
                'sealedArchive',jsonb_build_object('approval',choice.approval,'reviewer',choice.reviewer_id,
                    'reason',choice.rationale,'approvedAt',choice.decided),
                'confidentialRoute',jsonb_build_object('recipient',target,'route','alternate',
                    'revision',current_setting('secpal.offline_route_revision'))),
            jsonb_build_array(jsonb_build_object('id',original,'length','32'))),
        checkpoint,checkpoint,checkpoint,decode(repeat('00',32),'hex'),checkpoint);
    INSERT INTO secpal.guard_attachment (tenant_id,site_id,entry_id,event_id,id,wrapped_key,ciphertext_length,ciphertext_digest)
    VALUES (org,location,entry,event,original,checkpoint,60,checkpoint);
    INSERT INTO secpal.guard_request (tenant_id,membership_id,request_id,site_id,entry_id,event_id,nonce,fingerprint)
    VALUES (org,member,request,location,entry,event,checkpoint,checkpoint);
    SET CONSTRAINTS ALL IMMEDIATE;
    IF NOT secpal.finish_private_archive() THEN RAISE EXCEPTION 'Missing final disposition'; END IF;
    IF EXISTS (SELECT FROM secpal.private_upload()) OR secpal.finish_private_archive()
        OR secpal.guard_recovery_endpoint(origin,cert) IS NOT NULL
    THEN RAISE EXCEPTION 'Consumed approval remained usable'; END IF;
    IF (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',true))
        IS DISTINCT FROM 'archived' OR secpal.guard_offline_visible(org,location,entry)
        OR EXISTS (SELECT FROM secpal.work_offline_context())
    THEN RAISE EXCEPTION 'Sealed archive lost receipt or restored authority'; END IF;
END;
$$;
SAVEPOINT sealed_holds;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    member uuid := current_setting('secpal.test_primary')::uuid;
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    process uuid := gen_random_uuid();
    session_key bytea := sha256(gen_random_uuid()::text::bytea);
BEGIN
    -- Exercise the selection with full fixture visibility. Even an ordinary
    -- reader who also receives private reports must get only public sources.
    IF NOT EXISTS (SELECT FROM secpal.guard_entry e WHERE e.tenant_id=org AND e.site_id=site
        AND e.recipient_membership IS NOT NULL)
        OR EXISTS (SELECT FROM secpal.guard_entry e WHERE e.tenant_id=org AND e.site_id=site
            AND e.recipient_membership IS NOT NULL
            AND secpal.duty_sources(org,site,e.book_id) @> jsonb_build_array(jsonb_build_object('entry',e.id)))
    THEN RAISE EXCEPTION 'Invalid confidential duty source boundary'; END IF;
    UPDATE secpal.tenant_role SET permissions=permissions | 137438953472
    WHERE tenant_id=org AND name='Synthetic named confidential recipient';
    INSERT INTO secpal.identity_session(hash,account_id,process_id,expires_at,credential_id,generation)
    SELECT session_key,m.account_id,process,statement_timestamp()+interval '1 minute',c.id,g.generation
    FROM secpal.tenant_membership m JOIN secpal.identity_credential c ON c.account_id=m.account_id
    JOIN secpal.live_identity_generation g ON g.account_id=m.account_id WHERE m.id=member;
    INSERT INTO secpal.tenant_selection VALUES(session_key,org,member);
    PERFORM set_config('secpal.session',encode(session_key,'hex'),true);
    PERFORM set_config('secpal.process',replace(process::text,'-',''),true);
    PERFORM set_config('secpal.origin',current_setting('secpal.offline_origin'),true);
    PERFORM set_config('secpal.tenant',org::text,true);
    PERFORM set_config('secpal.private_site',site::text,true);
END;
$$;
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
    member uuid := current_setting('secpal.test_primary')::uuid;
    item record;
    prior record;
    action text;
    doc jsonb;
    salt bytea := sha256('synthetic hold'::bytea);
BEGIN
    SELECT * INTO STRICT item FROM secpal.private_cases(site);
    IF item.state<>'archived' OR EXISTS (SELECT FROM secpal.private_hold_context(site,item.ref,item.version))
    THEN RAISE EXCEPTION 'Archive permission alone allowed retention'; END IF;
    -- Mirror the verified retention handler's transaction context. Hardware
    -- proof is exercised separately in the real browser WORK session.
    PERFORM set_config('secpal.private_retention','verified',true);
    FOREACH action IN ARRAY ARRAY['held','released'] LOOP
        SELECT * INTO STRICT prior FROM secpal.private_hold_context(site,item.ref,item.version);
        doc := jsonb_build_array('secpal-guard-evidence-v1',org,site,prior.context->1,prior.context->0,
            gen_random_uuid(),(cardinality(prior.leaves)+1)::text,action,gen_random_uuid(),member,null,
            'synthetic-browser-work',prior.context->5,null,statement_timestamp(),prior.context->2,
            prior.context->3,prior.context->4,null,null,'Synthetic retention test',null,prior.context->6,gen_random_uuid());
        IF NOT secpal.private_hold(site,item.ref,item.version,doc,salt,salt,salt,salt)
        THEN RAISE EXCEPTION 'Missing retention transition'; END IF;
        IF secpal.private_hold(site,item.ref,item.version,doc,salt,salt,salt,salt)
        THEN RAISE EXCEPTION 'Reused prior version'; END IF;
        SELECT * INTO STRICT item FROM secpal.private_cases(site);
        IF item.state<>(CASE WHEN action='held' THEN 'held' ELSE 'archived' END)
        THEN RAISE EXCEPTION 'Incorrect hold'; END IF;
    END LOOP;
END;
$$;
ROLLBACK TO SAVEPOINT sealed_holds;

-- Exercise the deletion trigger on the isolated fixture. The retention job
-- controls the actual purge and is tested separately with custody snapshots.
SET LOCAL ROLE secpal_migration;
SET CONSTRAINTS ALL DEFERRED;
DELETE FROM secpal.guard_request WHERE request_id=current_setting('secpal.test_archive')::uuid;
DELETE FROM secpal.guard_evidence WHERE document->>23=current_setting('secpal.test_archive');
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    org uuid := current_setting('secpal.test_tenant')::uuid;
    location uuid := current_setting('secpal.test_site')::uuid;
    device uuid := current_setting('secpal.test_endpoint')::uuid;
    member uuid := current_setting('secpal.test_member')::uuid;
    target uuid := current_setting('secpal.test_alternate')::uuid;
    request uuid := current_setting('secpal.test_archive')::uuid;
    origin text := current_setting('secpal.offline_origin');
    cert bytea := decode(current_setting('secpal.offline_certificate'),'hex');
BEGIN
    IF (SELECT state FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'other','proof',true))
          IS DISTINCT FROM 'purged'
        OR EXISTS (SELECT FROM secpal.private_receipt(origin,cert,org,location,device,member,target,request,request,'wrong','proof',true))
    THEN RAISE EXCEPTION 'Purged original could be resubmitted or disclosed'; END IF;
END;
$$;
ROLLBACK TO SAVEPOINT confidential_reports;
SET CONSTRAINTS ALL DEFERRED;

SET LOCAL ROLE secpal_migration;
UPDATE secpal.user_identity SET generation = gen_random_uuid(), sign_in_since = clock_timestamp()
WHERE account_id::text = current_setting('secpal.test_guard');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.work_offline_people(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'), 'hex')) p
        WHERE p.authority_revision IS DISTINCT FROM current_setting('secpal.test_revision'))
    THEN RAISE EXCEPTION 'A previous personal sign-in generation could reuse its offline authority'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.identity_credential SET revoked_at = statement_timestamp()
WHERE account_id::text = current_setting('secpal.test_guard');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.work_offline_context()) THEN
        RAISE EXCEPTION 'A revoked credential retained offline write authority after reconnect';
    END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.work_offline_site_approval SET seconds = 0
WHERE endpoint_id::text = current_setting('secpal.test_endpoint');
UPDATE secpal.work_endpoint SET revoked_at = statement_timestamp(), revoked_by = current_setting('secpal.test_guard')::uuid
WHERE id::text = current_setting('secpal.test_endpoint');
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    origin text := current_setting('secpal.offline_origin');
    certificate bytea := decode(current_setting('secpal.offline_certificate'), 'hex');
    company uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_offline_recovery(origin, certificate, company, site))
        OR secpal.guard_recovery_endpoint(origin,certificate) IS NOT NULL
        OR secpal.approve_guard_offline_custody(site, current_setting('secpal.test_endpoint')::uuid) IS NOT NULL
    THEN RAISE EXCEPTION 'A withdrawn endpoint could open or use unapproved custody'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
WITH reviewer_role AS (
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
    VALUES (current_setting('secpal.test_tenant')::uuid, 'Fixture custody reviewer', 584132591616)
    RETURNING tenant_id, id
)
INSERT INTO secpal.tenant_assignment
    (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
SELECT m.tenant_id, m.id, role.id, m.tenant_id, u.authority_epoch, m.tenant_epoch, current_setting('secpal.test_site')::uuid,
    statement_timestamp() - interval '1 minute'
FROM reviewer_role role JOIN secpal.tenant_membership m USING (tenant_id)
JOIN secpal.user_identity u ON u.account_id = m.account_id
WHERE m.id::text <> current_setting('secpal.test_member');
INSERT INTO secpal.guard_offline_custody_approval
    (installation_id, tenant_id, site_id, endpoint_id, admission_id, tenant_epoch, site_policy_id, reviewer, reviewer_generation, reviewer_revision)
SELECT p.installation_id, p.tenant_id, p.site_id, p.endpoint_id, g.authority, p.tenant_epoch, p.policy_id, m.id, u.generation,
    secpal.guard_offline_reviewer_revision(p.tenant_id, p.site_id, m.id)
FROM secpal.work_offline_site_approval p JOIN secpal.guard_logbook_admission g USING (tenant_id)
JOIN secpal.tenant_membership m ON m.tenant_id = p.tenant_id AND m.id <> p.decided_by
JOIN secpal.user_identity u ON u.account_id = m.account_id
WHERE p.endpoint_id::text = current_setting('secpal.test_endpoint');
SET LOCAL ROLE secpal_runtime;
DO $$
DECLARE
    origin text := current_setting('secpal.offline_origin');
    certificate bytea := decode(current_setting('secpal.offline_certificate'), 'hex');
    company uuid := current_setting('secpal.test_tenant')::uuid;
    site uuid := current_setting('secpal.test_site')::uuid;
BEGIN
    IF (SELECT count(*) FROM secpal.guard_offline_recovery(origin, certificate, company, site)) <> 1
        OR secpal.guard_recovery_endpoint(origin,certificate) IS DISTINCT FROM current_setting('secpal.test_endpoint')::uuid
        OR secpal.guard_recovery_endpoint('https://unrelated.invalid',certificate) IS NOT NULL
        OR secpal.guard_recovery_endpoint(origin,sha256(certificate)) IS NOT NULL
        OR EXISTS (SELECT FROM secpal.guard_offline_recovery('https://unrelated.invalid', certificate, company, site))
        OR EXISTS (SELECT FROM secpal.guard_offline_recovery(origin, certificate, company, gen_random_uuid()))
        OR EXISTS (SELECT FROM secpal.guard_offline_recovery(origin, certificate, gen_random_uuid(), site))
        OR EXISTS (SELECT FROM secpal.guard_offline_recovery(origin, sha256('wrong'::bytea), company, site))
        OR EXISTS (SELECT FROM secpal.work_offline_site(origin, certificate))
        OR EXISTS (SELECT FROM secpal.work_offline_context())
    THEN RAISE EXCEPTION 'Controlled custody escaped its original scope or restored ordinary authority'; END IF;
END;
$$;
SAVEPOINT policy_rotation;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.work_offline_site_approval SET policy_id = gen_random_uuid()
WHERE endpoint_id::text = current_setting('secpal.test_endpoint');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_offline_recovery(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'), 'hex'),
        current_setting('secpal.test_tenant')::uuid, current_setting('secpal.test_site')::uuid))
        OR secpal.guard_recovery_endpoint(current_setting('secpal.offline_origin'),
            decode(current_setting('secpal.offline_certificate'),'hex')) IS NOT NULL
    THEN RAISE EXCEPTION 'A replacement site policy inherited a transfer window'; END IF;
END;
$$;
ROLLBACK TO SAVEPOINT policy_rotation;
SET LOCAL ROLE secpal_migration;
UPDATE secpal.tenant_assignment SET revoked_at = statement_timestamp()
WHERE role_id IN (SELECT id FROM secpal.tenant_role WHERE name = 'Fixture custody reviewer');
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_offline_recovery(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'), 'hex'),
        current_setting('secpal.test_tenant')::uuid, current_setting('secpal.test_site')::uuid))
        OR secpal.guard_recovery_endpoint(current_setting('secpal.offline_origin'),
            decode(current_setting('secpal.offline_certificate'),'hex')) IS NOT NULL
    THEN RAISE EXCEPTION 'A revoked reviewer assignment retained authority to receive evidence'; END IF;
END;
$$;
SET LOCAL ROLE secpal_migration;
INSERT INTO secpal.tenant_assignment
    (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
SELECT a.tenant_id, a.membership_id, a.role_id, a.scope_tenant_id, a.identity_epoch, a.tenant_epoch, a.site_id, statement_timestamp()
FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
WHERE r.name = 'Fixture custody reviewer' AND a.revoked_at IS NOT NULL;
SET LOCAL ROLE secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_offline_recovery(current_setting('secpal.offline_origin'),
        decode(current_setting('secpal.offline_certificate'), 'hex'),
        current_setting('secpal.test_tenant')::uuid, current_setting('secpal.test_site')::uuid))
    THEN RAISE EXCEPTION 'A replacement reviewer assignment revived an old transfer window'; END IF;
END;
$$;
ROLLBACK;
