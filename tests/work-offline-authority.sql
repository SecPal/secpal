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

    INSERT INTO secpal.work_nfc_credential
        (tenant_id, membership_id, identity_epoch, tenant_epoch, assignment, lookup, protected_identifier, assigned_by)
    SELECT company, member, guard_epoch, epoch, link.id, badge_lookup, 'synthetic encrypted badge', member
    FROM secpal.employee_membership link WHERE link.membership_id = member
    RETURNING id INTO badge;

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
    IF secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, other_site, member)
        OR NOT secpal.work_nfc_enable_policy(browser_session, native_process, origin, endpoint, site, member)
    THEN RAISE EXCEPTION 'The policy enable failed to enforce the approved tenant and site'; END IF;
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
        OR EXISTS (SELECT FROM secpal.work_offline_people(origin, key_digest))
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
    THEN RAISE EXCEPTION 'A withdrawn officer still authorized sealed transfer'; END IF;
END;
$$;
ROLLBACK TO SAVEPOINT withdraw_archive_officer;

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
    IF choice.state<>'authorized' OR EXISTS (SELECT FROM secpal.private_upload()) THEN RAISE EXCEPTION 'Missing approval binding'; END IF;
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
