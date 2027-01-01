-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Before setup, in the isolated integration database. Only the fixture supplies
-- synthetic credentials, WORK evidence and proof rows. Exercise the runtime API.
BEGIN;
SET LOCAL plpgsql.check_asserts = on;
CREATE FUNCTION pg_temp.prove(login bytea, device_key bytea, key_set uuid, action text DEFAULT NULL)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO secpal.tenant_hardware_proof (session_hash, credential_id, set_id, expires_at, mandate_action)
    VALUES (login, device_key, key_set, clock_timestamp() + interval '25 seconds', action)
    ON CONFLICT (session_hash) DO UPDATE SET credential_id = excluded.credential_id,
        set_id = excluded.set_id, expires_at = excluded.expires_at, mandate_action = excluded.mandate_action;
$$;

DO $$
DECLARE
    installation uuid;
    origin text := 'https://mandates.invalid';
    process uuid := gen_random_uuid();
    model uuid := gen_random_uuid();
    endpoint uuid;
    cert bytea := sha256('endpoint'::bytea);
    company uuid;
    epoch uuid;
    other_company uuid;
    unit uuid;
    other_unit uuid;
    foreign_unit uuid;
    staff_role uuid;
    reader_role uuid;
    staff uuid := gen_random_uuid();
    recipient uuid := gen_random_uuid();
    colleague uuid := gen_random_uuid();
    admin uuid := gen_random_uuid();
    person uuid;
    login_generation uuid;
    actor uuid;
    target uuid;
    substitute uuid;
    work bytea := sha256(uuid_send(staff));
    use_session bytea := sha256(uuid_send(recipient));
    substitute_session bytea := sha256(uuid_send(colleague));
    setup bytea := sha256(uuid_send(admin));
    employee uuid;
    employee_key bigint;
    document uuid;
    qualification uuid;
    accepted uuid := gen_random_uuid();
    draft record;
    second record;
    until_time timestamptz := date_trunc('second', now()) + interval '1 day';
    revision_before text;
    revision_after text;
BEGIN
    UPDATE secpal.installation SET identity_setup_required = false RETURNING id INTO STRICT installation;
    INSERT INTO secpal.installation_identity_continuity SELECT installation, origin, oid FROM pg_database WHERE datname = current_database();
    UPDATE secpal.fido_metadata SET known_models = ARRAY[model], serial = 1, signed_blob = 'fixture',
        payload_digest = cert, next_update = current_date + 2, checked_at = now(),
        database_oid = (SELECT oid FROM pg_database WHERE datname = current_database());
    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
    VALUES (installation, 'Synthetic', 'GmbH', 'Test', '10115', 'Berlin', 'DE') RETURNING id, authority_epoch INTO company, epoch;
    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
    VALUES (installation, 'Foreign', 'GmbH', 'Test', '10115', 'Berlin', 'DE') RETURNING id INTO other_company;
    INSERT INTO secpal.tenant_continuity VALUES (company), (other_company);
    SELECT id INTO STRICT unit FROM secpal.establishment WHERE tenant_id = company;
    SELECT id INTO STRICT foreign_unit FROM secpal.establishment WHERE tenant_id = other_company;
    INSERT INTO secpal.establishment (tenant_id, name) VALUES (company, 'Elsewhere') RETURNING id INTO other_unit;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (company, 'Personnel', 65535) RETURNING id INTO staff_role;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (company, 'Reader', 128 | 512) RETURNING id INTO reader_role;
    endpoint := secpal.register_work_endpoint(installation, origin, cert, cert, cert, 1, cert,
        170000, 202612, 20261201, 20261201, ARRAY['1','2','3'], now() + interval '1 day', 'io.secpal',
        'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT', 'GENERATED', 'VERIFIED', true);

    FOREACH person IN ARRAY ARRAY[admin, staff, recipient, colleague] LOOP
        INSERT INTO secpal.identity_account (id, kind) VALUES (person, CASE WHEN person = admin THEN 'administrator' ELSE 'user' END);
        INSERT INTO secpal.identity_credential (id, account_id, account_kind, public_key, signature_counter, aaguid, metadata_serial)
        SELECT k, person, a.kind, sha256(k), 0, model, 1 FROM secpal.identity_account a
        CROSS JOIN unnest(ARRAY[uuid_send(person), sha256(uuid_send(person))]) k WHERE a.id = person;
        IF person = admin THEN
            INSERT INTO secpal.installation_identity_authority (installation_id, account_id) VALUES (installation, admin)
            RETURNING generation INTO login_generation;
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
            VALUES (setup, admin, process, now() + interval '1 hour', uuid_send(admin), login_generation);
            CONTINUE;
        END IF;
        INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
        VALUES (person, installation, 'Member ' || person, 'active') RETURNING generation INTO login_generation;
        INSERT INTO secpal.tenant_membership (installation_id, tenant_id, id, account_id, tenant_epoch)
        VALUES (installation, company, gen_random_uuid(), person, epoch);
        INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
        SELECT company, m.id, CASE WHEN person = recipient THEN reader_role ELSE staff_role END, company, u.authority_epoch, epoch, now()
        FROM secpal.tenant_membership m JOIN secpal.user_identity u USING (account_id) WHERE m.account_id = person;
        INSERT INTO secpal.identity_credential (id, account_id, account_kind, public_key, signature_counter)
        VALUES (sha256(sha256(uuid_send(person))), person, 'user', uuid_send(person), 0);
        INSERT INTO secpal.tenant_hardware_set VALUES (person, person, uuid_send(person), sha256(uuid_send(person)));
        INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
        SELECT h, person, process, now() + interval '1 hour', sha256(sha256(uuid_send(person))), login_generation
        FROM unnest(ARRAY[sha256(uuid_send(person)), sha256(sha256(uuid_send(person)))]) h;
        INSERT INTO secpal.work_session VALUES (sha256(uuid_send(person)), sha256(sha256(uuid_send(person))), endpoint);
        INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
        SELECT installation, company, id, endpoint, 'approved', person FROM secpal.tenant_membership WHERE account_id = person;
        INSERT INTO secpal.tenant_selection SELECT sha256(uuid_send(person)), company, id FROM secpal.tenant_membership WHERE account_id = person;
        PERFORM pg_temp.prove(sha256(uuid_send(person)), uuid_send(person), person);
    END LOOP;
    SELECT id INTO STRICT actor FROM secpal.tenant_membership WHERE account_id = staff;
    SELECT id INTO STRICT target FROM secpal.tenant_membership WHERE account_id = recipient;
    SELECT id INTO STRICT substitute FROM secpal.tenant_membership WHERE account_id = colleague;
    INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
    VALUES (company, 'TEST', 'Synthetic', 'Employee') RETURNING id, range_key INTO employee, employee_key;
    INSERT INTO secpal.employee_placement (tenant_id, employee_id, employee_key, establishment_id, starts_on)
    VALUES (company, employee, employee_key, unit, current_date - 2);
    INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by) VALUES (company, employee, actor, substitute);
    INSERT INTO secpal.employment_period (tenant_id, employee_id, employee_key, starts_on, personal_access, personal_access_months, personal_access_epoch)
    VALUES (company, employee, employee_key, current_date - 2, true, 1, epoch);
    INSERT INTO secpal.employee_qualification (tenant_id, employee_id, title) VALUES (company, employee, 'Synthetic') RETURNING id INTO qualification;
    INSERT INTO secpal.personal_document_request (tenant_id, employee_id, membership_id, link_id, period_id, tenant_epoch,
        identity_epoch, delete_at, qualification_id, evidence_version, requested_by)
    SELECT company, employee, actor, l.id, p.id, epoch, u.authority_epoch, until_time, qualification, q.evidence_version, substitute
    FROM secpal.employee_membership l, secpal.employment_period p, secpal.user_identity u, secpal.employee_qualification q
    WHERE u.account_id = staff RETURNING id INTO STRICT document;

    SET LOCAL ROLE secpal_runtime;
    ASSERT NOT has_table_privilege(current_user, 'secpal.qualification_mandate', 'SELECT,INSERT,UPDATE,DELETE');
    ASSERT NOT has_function_privilege('secpal_backup', 'secpal.active_qualification_mandates()', 'EXECUTE');
    ASSERT NOT has_function_privilege('secpal_backup',
        'secpal.qualification_mandate_endpoint(bytea,uuid,text,uuid,text)', 'EXECUTE');
    ASSERT NOT has_function_privilege(current_user, 'secpal.mandate_personnel(bytea,uuid,text,uuid,uuid,boolean)', 'EXECUTE');
    ASSERT NOT has_table_privilege(current_user, 'secpal.open_qualification_mandate', 'SELECT');
    ASSERT NOT has_table_privilege(current_user, 'secpal.current_qualification_worker', 'SELECT');
    ASSERT (SELECT count(*) FROM secpal.qualification_mandate_choices(work, process, origin, endpoint, actor, 'members', NULL)) = 2;
    ASSERT (SELECT count(*) FROM secpal.qualification_mandate_choices(work, process, origin, endpoint, actor, 'units', NULL)) = 2;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(work, process, origin, endpoint, actor, 'units', greatest(unit, other_unit)));
    -- Even with selection and a valid key the source browser is not WORK.
    RESET ROLE;
    INSERT INTO secpal.tenant_selection VALUES (sha256(work), company, actor);
    PERFORM pg_temp.prove(sha256(work), uuid_send(staff), staff);
    SET LOCAL ROLE secpal_runtime;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(sha256(work), process, origin, endpoint, actor, 'members', NULL));
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = sha256(work);
    RESET ROLE;
    UPDATE secpal.tenant_assignment SET valid_until = until_time WHERE membership_id = actor;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(work, process, origin, endpoint, actor, 'members', NULL));
    UPDATE secpal.tenant_assignment SET valid_until = NULL, establishment_id = unit WHERE membership_id = actor;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(work, process, origin, endpoint, actor, 'members', NULL));
    UPDATE secpal.tenant_assignment SET establishment_id = NULL WHERE membership_id = actor;
    SET LOCAL ROLE secpal_runtime;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(work, process, origin, gen_random_uuid(), actor, 'members', NULL));
    ASSERT NOT EXISTS (SELECT FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor, gen_random_uuid(), actor, unit, until_time));
    ASSERT NOT EXISTS (SELECT FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor, gen_random_uuid(), target, foreign_unit, until_time));
    ASSERT NOT EXISTS (SELECT FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor, gen_random_uuid(), target, unit, 'infinity'));
    ASSERT NOT EXISTS (SELECT FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor,
        gen_random_uuid(), target, unit, until_time + interval '1 millisecond'));
    ASSERT NOT EXISTS (SELECT FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor,
        gen_random_uuid(), target, unit, now() - interval '1 day'));
    SELECT * INTO STRICT draft FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor, gen_random_uuid(), target, unit, until_time);
    ASSERT draft.state = 'draft' AND draft.member_name = 'Member ' || recipient AND draft.fingerprint ~ '^[0-9a-f]{64}$';
    ASSERT NOT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, unit, until_time, draft.fingerprint);
    PERFORM pg_temp.prove(work, uuid_send(staff), staff, 'revoke-qualification-mandate:' || draft.fingerprint);
    ASSERT NOT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, unit, until_time, draft.fingerprint);
    PERFORM pg_temp.prove(work, uuid_send(staff), staff, 'request-qualification-mandate:' || draft.fingerprint);
    UPDATE secpal.tenant_hardware_proof SET expires_at = now() + interval '5 minutes' WHERE session_hash = work;
    ASSERT NOT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, unit, until_time, draft.fingerprint);
    UPDATE secpal.tenant_hardware_proof SET expires_at = now() + interval '25 seconds' WHERE session_hash = work;
    ASSERT NOT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, other_unit, until_time, draft.fingerprint);
    ASSERT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, unit, until_time, draft.fingerprint);
    ASSERT NOT EXISTS (SELECT FROM secpal.tenant_hardware_proof WHERE session_hash = work);
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandates(work, process, origin, endpoint, actor, NULL));
    SELECT * INTO STRICT second FROM secpal.preview_qualification_mandate(substitute_session, process, origin, endpoint, substitute,
        gen_random_uuid(), target, unit, until_time);
    PERFORM pg_temp.prove(substitute_session, uuid_send(colleague), colleague, 'request-qualification-mandate:' || second.fingerprint);
    ASSERT NOT secpal.request_qualification_mandate(substitute_session, process, origin, endpoint, substitute,
        second.request_id, target, unit, until_time, second.fingerprint);
    ASSERT NOT EXISTS (SELECT FROM secpal.review_qualification_mandate(work, process, origin, draft.request_id, draft.fingerprint));
    ASSERT NOT EXISTS (SELECT FROM secpal.review_qualification_mandate(use_session, process, origin, draft.request_id, draft.fingerprint));
    ASSERT NOT EXISTS (SELECT FROM secpal.review_qualification_mandate(setup, process, origin, draft.request_id, repeat('0',64)));
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    PERFORM pg_temp.prove(setup, uuid_send(admin), NULL, 'approve-qualification-mandate:' || draft.fingerprint);
    RESET ROLE;
    -- The pending window outlives the already consumed 30-second proof.
    UPDATE secpal.qualification_mandate SET requested_at = now() - interval '1 minute',
        approve_until = now() + interval '14 minutes' WHERE request_id = draft.request_id;
    UPDATE secpal.identity_session SET expires_at = now() WHERE hash = work;
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.identity_session SET expires_at = until_time WHERE hash = work;
    -- A membership interruption is final even after reactivation. Roll back
    -- this branch to exercise the other pending-state denials independently.
    BEGIN
        UPDATE secpal.tenant_membership SET state = 'suspended' WHERE id = target;
        ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
        UPDATE secpal.tenant_membership SET state = 'active' WHERE id = target;
        ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
        ASSERT EXISTS (SELECT FROM secpal.qualification_mandate WHERE request_id = draft.request_id
            AND ended_at IS NOT NULL AND approved_at IS NULL);
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    UPDATE secpal.user_identity SET state = 'suspended' WHERE account_id = recipient;
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.user_identity SET state = 'active' WHERE account_id = recipient;
    UPDATE secpal.work_endpoint_approval SET state = 'suspended' WHERE membership_id = actor;
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.work_endpoint_approval SET state = 'approved' WHERE membership_id = actor;
    UPDATE secpal.tenant_assignment SET revoked_at = now() WHERE membership_id = actor;
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.tenant_assignment SET revoked_at = NULL WHERE membership_id = actor;
    UPDATE secpal.identity_credential SET revoked_at = now() WHERE id = uuid_send(staff);
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.identity_credential SET revoked_at = NULL WHERE id = uuid_send(staff);
    UPDATE secpal.identity_session SET expires_at = now() WHERE hash = sha256(work);
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.identity_session SET expires_at = until_time WHERE hash = sha256(work);
    UPDATE secpal.user_identity SET display_name = 'Changed' WHERE account_id = recipient;
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    UPDATE secpal.user_identity SET display_name = 'Member ' || recipient WHERE account_id = recipient;
    SET LOCAL ROLE secpal_runtime;
    ASSERT EXISTS (SELECT FROM secpal.review_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint)
        WHERE state = 'pending' AND approve_until <= clock_timestamp() + interval '15 minutes');
    ASSERT (SELECT id = endpoint FROM secpal.qualification_mandate_endpoint(setup, process, origin, draft.request_id, draft.fingerprint));
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_endpoint(work, process, origin, draft.request_id, draft.fingerprint));
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_endpoint(setup, process, origin, draft.request_id, repeat('0',64)));
    ASSERT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_endpoint(setup, process, origin, draft.request_id, draft.fingerprint));
    ASSERT NOT EXISTS (SELECT FROM secpal.tenant_hardware_proof WHERE session_hash = setup);
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    PERFORM set_config('secpal.session', encode(use_session, 'hex'), true);
    PERFORM set_config('secpal.tenant', company::text, true);
    PERFORM set_config('secpal.process', encode(uuid_send(process), 'hex'), true);
    PERFORM set_config('secpal.origin', origin, true);
    ASSERT (SELECT establishment_id = unit AND valid_until = until_time FROM secpal.active_qualification_mandates());
    PERFORM set_config('secpal.tenant', other_company::text, true);
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    PERFORM set_config('secpal.tenant', company::text, true);
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = use_session;
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    PERFORM pg_temp.prove(use_session, uuid_send(recipient), recipient);
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(document, NULL));
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_mandate_choices(use_session, process, origin, endpoint, target, 'units', NULL));
    RESET ROLE;
    ASSERT NOT EXISTS (SELECT FROM secpal.tenant_role WHERE permissions & (1::bigint << 62) <> 0);
    UPDATE secpal.tenant_role SET permissions = 512 | 2048 WHERE id = reader_role;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(document, NULL));
    UPDATE secpal.tenant_role SET permissions = 128 | 2048 WHERE id = reader_role;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(document, NULL));
    UPDATE secpal.tenant_role SET permissions = 128 | 512 | 2048 WHERE id = reader_role;
    UPDATE secpal.employee_placement SET establishment_id = other_unit WHERE employee_id = employee;
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(document, NULL));
    UPDATE secpal.employee_placement SET establishment_id = unit WHERE employee_id = employee;
    SET LOCAL ROLE secpal_runtime;
    SELECT revision INTO STRICT revision_before FROM secpal.qualification_use_cases(document, NULL);
    ASSERT (SELECT revision = revision_before FROM secpal.qualification_use_cases(NULL,
        '00000000-0000-0000-0000-000000000000', 'test'));
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(NULL, document));
    ASSERT NOT EXISTS (SELECT FROM secpal.qualification_use_cases(document, NULL, 'unrelated'));
    ASSERT secpal.change_qualification_use(employee, qualification, document, revision_before, accepted, true, true, false, false);
    SELECT revision INTO STRICT revision_after FROM secpal.qualification_use_cases(document, NULL);
    ASSERT EXISTS (SELECT FROM secpal.qualification_mandates(substitute_session, process, origin, endpoint, substitute, NULL)
        WHERE request_id = draft.request_id AND state = 'active' AND approve_until IS NULL);
    PERFORM pg_temp.prove(substitute_session, uuid_send(colleague), colleague, 'revoke-qualification-mandate:' || draft.fingerprint);
    ASSERT secpal.revoke_qualification_mandate(substitute_session, process, origin, endpoint, substitute, draft.request_id, draft.fingerprint);
    ASSERT NOT EXISTS (SELECT FROM secpal.tenant_hardware_proof WHERE session_hash = substitute_session);
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    ASSERT NOT secpal.change_qualification_use(employee, qualification, document, revision_after, accepted, false, false, false, true);
    RESET ROLE;
    ASSERT EXISTS (SELECT FROM secpal.personal_document_release WHERE request_id = document AND view_id = accepted);
    SET LOCAL ROLE secpal_runtime;
    PERFORM pg_temp.prove(work, uuid_send(staff), staff);
    SELECT * INTO STRICT second FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor, gen_random_uuid(), target, unit, until_time);
    PERFORM pg_temp.prove(work, uuid_send(staff), staff, 'request-qualification-mandate:' || second.fingerprint);
    ASSERT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, second.request_id, target, unit, until_time, second.fingerprint);
    PERFORM pg_temp.prove(setup, uuid_send(admin), NULL, 'approve-qualification-mandate:' || second.fingerprint);
    ASSERT secpal.approve_qualification_mandate(setup, process, origin, second.request_id, second.fingerprint);
    ASSERT NOT secpal.change_qualification_use(employee, qualification, document, revision_after, accepted, false, false, false, true);
    ASSERT (SELECT revision <> revision_after FROM secpal.qualification_use_cases(document, NULL));
    RESET ROLE;
    -- Pausing the account blocks use without removing the assignment.
    UPDATE secpal.user_identity SET state = 'suspended' WHERE account_id = recipient;
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    UPDATE secpal.user_identity SET state = 'active' WHERE account_id = recipient;
    ASSERT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    BEGIN
        UPDATE secpal.tenant_membership SET state = 'revoked' WHERE id = target;
        ASSERT EXISTS (SELECT FROM secpal.qualification_mandate WHERE request_id = second.request_id
            AND ended_at IS NOT NULL AND approved_at IS NOT NULL);
        ASSERT EXISTS (SELECT FROM secpal.personal_document_release WHERE request_id = document AND view_id = accepted);
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    -- Recovery must change the revision even if an independent explicit
    -- role would still allow the action. A mandate never becomes that role.
    UPDATE secpal.tenant_role SET permissions = permissions | (1::bigint << 62) WHERE id = reader_role;
    SELECT revision INTO STRICT revision_before FROM secpal.qualification_use_cases(document, NULL);
    BEGIN
        UPDATE secpal.user_identity SET authority_epoch = gen_random_uuid() WHERE account_id = recipient;
        ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    BEGIN
        UPDATE secpal.tenant SET authority_epoch = gen_random_uuid() WHERE id = company;
        ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    BEGIN
        UPDATE secpal.qualification_mandate SET requested_at = now() - interval '1 hour',
            approve_until = now() - interval '55 minutes', approved_at = now() - interval '58 minutes',
            valid_until = now() - interval '1 second' WHERE request_id = second.request_id;
        ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    ASSERT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, generation)
    VALUES (installation, recipient, 'activated', 'tenant-hardware-recovery', gen_random_uuid());
    ASSERT NOT EXISTS (SELECT FROM secpal.active_qualification_mandates());
    SELECT revision INTO STRICT revision_after FROM secpal.qualification_use_cases(document, NULL);
    ASSERT revision_after <> revision_before;
    ASSERT NOT secpal.change_qualification_use(employee, qualification, document, revision_before, accepted, false, false, false, true);
    ASSERT secpal.change_qualification_use(employee, qualification, document, revision_after, accepted, false, false, false, true);
    ASSERT NOT EXISTS (SELECT FROM secpal.personal_document_release WHERE request_id = document);

    SET LOCAL ROLE secpal_runtime;
    PERFORM pg_temp.prove(work, uuid_send(staff), staff);
    SELECT * INTO STRICT draft FROM secpal.preview_qualification_mandate(work, process, origin, endpoint, actor,
        gen_random_uuid(), target, unit, until_time);
    PERFORM pg_temp.prove(work, uuid_send(staff), staff, 'request-qualification-mandate:' || draft.fingerprint);
    ASSERT secpal.request_qualification_mandate(work, process, origin, endpoint, actor, draft.request_id, target, unit, until_time, draft.fingerprint);
    RESET ROLE;
    BEGIN
        UPDATE secpal.qualification_mandate SET requested_at = now() - interval '20 minutes',
            approve_until = now() - interval '5 minutes' WHERE request_id = draft.request_id;
        ASSERT NOT EXISTS (SELECT FROM secpal.review_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint));
        RAISE SQLSTATE 'Z0001';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    SET LOCAL ROLE secpal_runtime;
    PERFORM pg_temp.prove(substitute_session, uuid_send(colleague), colleague, 'revoke-qualification-mandate:' || draft.fingerprint);
    ASSERT secpal.revoke_qualification_mandate(substitute_session, process, origin, endpoint, substitute, draft.request_id, draft.fingerprint);
    PERFORM pg_temp.prove(setup, uuid_send(admin), NULL, 'approve-qualification-mandate:' || draft.fingerprint);
    ASSERT NOT secpal.approve_qualification_mandate(setup, process, origin, draft.request_id, draft.fingerprint);
    RESET ROLE;
END;
$$;
ROLLBACK;
