-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Only a newly established company gets a one-use initial admission.
-- Never infer a clean start from empty tables, a restored epoch or a
-- missing admission. Existing installations retain their custody boundary.
ALTER TABLE secpal.tenant_continuity ADD COLUMN initial_field_authority uuid;

CREATE OR REPLACE FUNCTION secpal.establish_tenant(session_key bytea, process uuid, site text, first_admin uuid,
    entity_name text, entity_form text, business_name text, address_street text, address_postal text,
    address_city text, address_country text, administrator_role text)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    owner_id uuid := secpal.active_tenant_session(session_key, process, site);
    identity_epoch uuid;
    established_tenant uuid;
    tenant_epoch uuid;
    member_id uuid;
    role_id uuid;
BEGIN
    SELECT u.installation_id, u.authority_epoch INTO installation, identity_epoch
    FROM secpal.live_user_identity u
    JOIN secpal.installation_identity_authority a ON a.installation_id = u.installation_id AND a.account_id = owner_id
    JOIN secpal.tenant_hardware_assurance h ON h.account_id = u.account_id
    WHERE u.account_id = first_admin AND u.state = 'active' AND u.origin = site
        AND secpal.has_tenant_hardware_proof(session_key, owner_id, true);
    IF NOT FOUND THEN RETURN NULL; END IF;

    DELETE FROM secpal.tenant_hardware_proof p WHERE p.session_hash = session_key;
    IF NOT FOUND THEN RETURN NULL; END IF;

    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, trading_name, street, postal_code, city, country)
    VALUES (installation, entity_name, entity_form, business_name, address_street, address_postal, address_city, address_country)
    RETURNING id, authority_epoch INTO established_tenant, tenant_epoch;
    INSERT INTO secpal.tenant_continuity (tenant_id, initial_field_authority) VALUES (established_tenant, gen_random_uuid());
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    VALUES (installation, established_tenant, first_admin, tenant_epoch) RETURNING id INTO member_id;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (established_tenant, administrator_role, 31) RETURNING id INTO role_id;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    VALUES (established_tenant, member_id, role_id, established_tenant, identity_epoch, tenant_epoch, statement_timestamp());
    RETURN established_tenant;
END;
$$;

CREATE FUNCTION secpal.consume_initial_field_authority() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.tenant_continuity SET initial_field_authority = NULL
    WHERE tenant_id = NEW.tenant_id AND initial_field_authority IS NOT NULL;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.consume_initial_field_authority() FROM PUBLIC;
CREATE TRIGGER consume_initial_field_authority AFTER INSERT ON secpal.guard_logbook_admission
    FOR EACH ROW EXECUTE FUNCTION secpal.consume_initial_field_authority();

-- An explicit field grant is separate from the three recoverable roles.
-- Its low bits are membership, role and assignment management and site read.
-- They are already held by the standing company administrator and allow a
-- single assignment to cover scoped delegation and withdrawal (including
-- suspension). Never copy the rest of the company role into a field grant.
ALTER TABLE secpal.tenant_recovery_request
    DROP CONSTRAINT tenant_recovery_request_catalog,
    DROP CONSTRAINT tenant_recovery_request_extension_role,
    ADD COLUMN standing_assignment uuid,
    ADD COLUMN field_authority uuid,
    ADD CONSTRAINT tenant_recovery_request_admission CHECK ((standing_assignment IS NULL) = (field_authority IS NULL)),
    ADD FOREIGN KEY (tenant_id, standing_assignment) REFERENCES secpal.tenant_assignment (tenant_id, id),
    ADD COLUMN field_permissions bigint NOT NULL DEFAULT 0,
    ADD COLUMN duty_actions integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT tenant_recovery_request_catalog CHECK (
        (standing_assignment IS NULL AND permissions IN (31, 65535, 16777215)
            AND field_permissions = 0 AND duty_actions = 0)
        OR (standing_assignment IS NOT NULL AND permissions = 262172
            AND NOT (lost_continuity OR enable_personnel OR enable_operations)
            AND field_permissions BETWEEN 0 AND 4611686018427387903 AND (field_permissions & 16777215) = 0
            AND duty_actions BETWEEN 0 AND 63 AND (field_permissions <> 0 OR duty_actions <> 0))),
    ADD CONSTRAINT tenant_recovery_request_extension_role CHECK (
        (role_id IS NULL) = (enable_personnel OR enable_operations OR standing_assignment IS NOT NULL)
        AND (new_role_id IS NOT NULL) = (role_id IS NULL));

-- Never combine partial, employment-dependent or scoped grants. Pin the
-- actual standing assignment across the independent approval interval.
CREATE FUNCTION secpal.field_sponsor(organization uuid, member uuid, tenant_epoch uuid, user_epoch uuid, required_id uuid)
RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT a.id FROM secpal.tenant_assignment a JOIN secpal.tenant_role r
        ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
    WHERE a.tenant_id = organization AND a.membership_id = member AND a.tenant_epoch = $3
        AND a.identity_epoch = user_epoch AND a.establishment_id IS NULL AND a.site_id IS NULL AND a.employment_period_id IS NULL
        AND a.revoked_at IS NULL AND (r.permissions & 16777215) = 16777215
        AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
        AND (required_id IS NULL OR a.id = required_id)
    ORDER BY a.id LIMIT 1;
$$;
REVOKE ALL ON FUNCTION secpal.field_sponsor(uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;

DROP FUNCTION secpal.personal_tenants(bytea, uuid, text);
CREATE FUNCTION secpal.personal_tenants(session_key bytea, process uuid, site text)
RETURNS TABLE (membership_id uuid, legal_name text, state text, selected boolean, recovery_available boolean, personnel_authority_available boolean, operations_authority_available boolean, field_authority_available boolean, field_locked boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, t.legal_name, effective.state, coalesce(s.membership_id = m.id AND s.tenant_id = m.tenant_id
        AND effective.state = 'active', false),
        (m.state = 'active' AND (live.tenant_id IS NULL OR (m.tenant_epoch = t.authority_epoch
            AND (secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, 31)
                OR secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, 65535)
                OR secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, 16777215))))),
        (effective.state = 'active' AND NOT t.personnel_authority_established
            AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch, 31)),
        (effective.state = 'active' AND NOT t.operations_authority_established
            AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch,
                CASE WHEN t.personnel_authority_established THEN 65535 ELSE 31 END)),
        (effective.state = 'active' AND t.operations_authority_established
            AND secpal.field_sponsor(t.id, m.id, t.authority_epoch, u.authority_epoch, NULL) IS NOT NULL),
        (effective.state = 'active' AND t.operations_authority_established
            AND secpal.field_sponsor(t.id, m.id, t.authority_epoch, u.authority_epoch, NULL) IS NOT NULL
            AND live.initial_field_authority IS NULL AND admission.tenant_id IS NULL)
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    LEFT JOIN secpal.guard_logbook_admission admission ON admission.tenant_id = t.id
    JOIN secpal.user_identity u ON u.account_id = m.account_id
    LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    LEFT JOIN secpal.tenant_selection s ON s.session_hash = session_key
    CROSS JOIN LATERAL (SELECT CASE WHEN m.state <> 'active' THEN m.state
        WHEN live.tenant_id IS NULL THEN 'locked' WHEN m.tenant_epoch <> t.authority_epoch THEN 'review'
        ELSE 'active' END AS state) effective
    WHERE m.account_id = secpal.active_tenant_session(session_key, process, site)
    ORDER BY t.legal_name, m.id;
$$;
REVOKE ALL ON FUNCTION secpal.personal_tenants(bytea, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_tenants(bytea, uuid, text) TO secpal_runtime;

DROP FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid, boolean, boolean);
CREATE FUNCTION secpal.request_tenant_recovery(session_key bytea, process uuid, site text, member uuid, enable_personnel boolean, enable_operations boolean,
    field_mask bigint, duty_mask integer)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, role_name text, identity_id uuid, permissions bigint, duty_permissions integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    owner_id uuid := secpal.active_tenant_session(session_key, process, site);
    request uuid := gen_random_uuid();
    target record;
    hardware secpal.tenant_hardware_proof%ROWTYPE;
    digest text;
    approved_permissions integer;
    approved_role uuid;
    approved_role_name text;
    field boolean := field_mask <> 0 OR duty_mask <> 0;
    extension boolean := enable_personnel OR enable_operations OR field;
    sponsor uuid;
    admission uuid;
    combined bigint := field_mask | ((duty_mask::bigint & 511) << 53);
BEGIN
    IF field_mask IS NULL OR duty_mask IS NULL OR field_mask NOT BETWEEN 0 AND 9007199254740991
        OR (field_mask & 16777215) <> 0 OR duty_mask NOT BETWEEN 0 AND 32767
        OR (field AND (enable_personnel OR enable_operations))
        OR (enable_personnel AND enable_operations) OR NOT secpal.has_tenant_hardware_proof(session_key, owner_id, false) THEN RETURN; END IF;
    SELECT * INTO hardware FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    SELECT t.id, t.authority_epoch AS tenant_epoch, u.authority_epoch AS user_epoch,
        t.personnel_authority_established AS enabled, t.operations_authority_established AS operations, live.tenant_id IS NULL AS locked INTO target
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    WHERE m.id = member AND m.account_id = owner_id AND m.state = 'active' AND u.state = 'active'
        AND (live.tenant_id IS NULL OR m.tenant_epoch = t.authority_epoch);
    IF NOT FOUND THEN RETURN; END IF;

    IF field THEN
        IF target.locked OR NOT target.operations THEN RETURN; END IF;
        sponsor := secpal.field_sponsor(target.id, member, target.tenant_epoch, target.user_epoch, NULL);
        SELECT coalesce(g.authority, live.initial_field_authority) INTO admission
        FROM secpal.tenant_continuity live LEFT JOIN secpal.guard_logbook_admission g USING (tenant_id)
        WHERE live.tenant_id = target.id;
        IF sponsor IS NULL OR admission IS NULL THEN RETURN; END IF;
        approved_permissions := 262172;
        approved_role := gen_random_uuid();
        approved_role_name := 'Field delegation ' || approved_role::text;
    ELSIF enable_operations THEN
        IF target.locked OR target.operations OR NOT secpal.has_standing_tenant_authority(
                target.id, member, target.tenant_epoch, target.user_epoch,
                CASE WHEN target.enabled THEN 65535 ELSE 31 END) THEN RETURN; END IF;
        approved_permissions := 16777215;
        approved_role := gen_random_uuid();
        approved_role_name := 'Company operations administration ' || approved_role::text;
    ELSIF enable_personnel THEN
        IF target.locked OR target.enabled OR NOT secpal.has_standing_tenant_authority(
                target.id, member, target.tenant_epoch, target.user_epoch, 31) THEN RETURN; END IF;
        approved_permissions := 65535;
        -- Bind the new role ID before it exists. Approval inserts that exact role.
        approved_role := gen_random_uuid();
        approved_role_name := 'Company and personnel administration ' || approved_role::text;
    ELSE
        approved_permissions := CASE
            WHEN target.operations AND (target.locked OR secpal.may_recover_tenant(
                target.id, member, target.tenant_epoch, target.user_epoch, 16777215)) THEN 16777215
            WHEN target.enabled AND (target.locked OR secpal.may_recover_tenant(
                target.id, member, target.tenant_epoch, target.user_epoch, 65535)) THEN 65535
            WHEN target.locked OR secpal.may_recover_tenant(target.id, member, target.tenant_epoch, target.user_epoch, 31)
                THEN 31 END;
        IF approved_permissions IS NULL THEN RETURN; END IF;
        SELECT r.id, r.name INTO approved_role, approved_role_name FROM secpal.tenant_role r
        WHERE r.tenant_id = target.id AND r.permissions = approved_permissions ORDER BY r.id LIMIT 1;
        IF NOT FOUND THEN RETURN; END IF;
    END IF;

    digest := encode(sha256(convert_to(jsonb_build_array('SecPal tenant authority v4', request, site, target.id,
        owner_id, member, approved_role, approved_permissions, enable_personnel, enable_operations, sponsor, admission,
        field_mask, duty_mask, target.tenant_epoch,
        target.user_epoch, target.locked, hardware.set_id, encode(hardware.credential_id, 'hex'))::text, 'UTF8')), 'hex');
    INSERT INTO secpal.tenant_recovery_request (tenant_id, id, membership_id, role_id, identity_epoch,
        tenant_epoch, set_id, credential_id, session_hash, lost_continuity, approval, expires_at, permissions,
        enable_personnel, enable_operations, new_role_id, standing_assignment, field_authority, field_permissions, duty_actions)
    VALUES (target.id, request, member, CASE WHEN NOT extension THEN approved_role END, target.user_epoch, target.tenant_epoch, hardware.set_id,
        hardware.credential_id, session_key, target.locked, digest, statement_timestamp() + interval '15 minutes',
        approved_permissions, enable_personnel, enable_operations, CASE WHEN extension THEN approved_role END,
        sponsor, admission, combined, duty_mask >> 9)
    ON CONFLICT ON CONSTRAINT tenant_recovery_request_pkey DO UPDATE SET id = excluded.id,
        membership_id = excluded.membership_id, role_id = excluded.role_id, identity_epoch = excluded.identity_epoch,
        tenant_epoch = excluded.tenant_epoch, set_id = excluded.set_id, credential_id = excluded.credential_id,
        session_hash = excluded.session_hash, lost_continuity = excluded.lost_continuity,
        approval = excluded.approval, expires_at = excluded.expires_at,
        permissions = excluded.permissions, enable_personnel = excluded.enable_personnel, enable_operations = excluded.enable_operations, new_role_id = excluded.new_role_id,
        standing_assignment = excluded.standing_assignment, field_authority = excluded.field_authority,
        field_permissions = excluded.field_permissions, duty_actions = excluded.duty_actions;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN QUERY SELECT request, digest, target.id, approved_role_name, owner_id, approved_permissions | field_mask, duty_mask;
END;
$$;

DROP FUNCTION secpal.approve_tenant_recovery(bytea, uuid, text, uuid, text);
CREATE FUNCTION secpal.approve_tenant_recovery(session_key bytea, process uuid, site text, request uuid, fingerprint text,
    field_mask bigint, duty_mask integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid := secpal.active_tenant_session(session_key, process, site);
    pending secpal.tenant_recovery_request%ROWTYPE;
    selected_epoch uuid;
    new_assignment uuid;
    assigned_role uuid;
BEGIN
    IF NOT secpal.has_tenant_hardware_proof(session_key, actor, true) THEN RETURN false; END IF;
    SELECT * INTO pending FROM secpal.tenant_recovery_request
    WHERE id = request AND approval = fingerprint AND expires_at > statement_timestamp()
        AND (field_permissions & 9007199254740991) = field_mask
        AND ((field_permissions >> 53) | (duty_actions << 9)) = duty_mask FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;

    -- The WORK transaction takes the same tenant lock. This prevents a live
    -- recovery from racing a new or reconciled access assignment.
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' ||
        encode(uuid_send(pending.tenant_id), 'hex'), 0));
    IF NOT EXISTS (
        SELECT 1 FROM secpal.tenant t
        JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (t.id, pending.membership_id)
        JOIN secpal.live_user_identity u ON u.account_id = m.account_id
        JOIN secpal.approved_tenant_hardware_key h ON (h.account_id, h.id, h.set_id) =
            (u.account_id, pending.credential_id, pending.set_id)
        JOIN secpal.installation_identity_authority a ON a.installation_id = t.installation_id AND a.account_id = actor
        LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
        WHERE t.id = pending.tenant_id AND t.authority_epoch = pending.tenant_epoch
            AND u.authority_epoch = pending.identity_epoch AND u.state = 'active' AND m.state = 'active'
            AND secpal.active_tenant_session(pending.session_hash, process, site) = u.account_id
            AND pending.lost_continuity = (live.tenant_id IS NULL)
            AND pending.expires_at > clock_timestamp()
            AND CASE WHEN pending.standing_assignment IS NOT NULL THEN
                actor <> u.account_id AND NOT pending.lost_continuity AND t.operations_authority_established
                AND m.tenant_epoch = t.authority_epoch
                AND secpal.field_sponsor(t.id, m.id, t.authority_epoch, u.authority_epoch, pending.standing_assignment) IS NOT NULL
            WHEN pending.enable_operations THEN NOT pending.lost_continuity
                AND NOT t.operations_authority_established AND m.tenant_epoch = t.authority_epoch
                AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch,
                    CASE WHEN t.personnel_authority_established THEN 65535 ELSE 31 END)
            WHEN pending.enable_personnel THEN NOT pending.lost_continuity
                AND NOT t.personnel_authority_established AND m.tenant_epoch = t.authority_epoch
                AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch, 31)
            ELSE (pending.permissions = 31 OR
                (pending.permissions = 65535 AND t.personnel_authority_established) OR
                (pending.permissions = 16777215 AND t.operations_authority_established))
                AND EXISTS (SELECT 1 FROM secpal.tenant_role r WHERE r.tenant_id = t.id
                      AND r.id = pending.role_id AND r.permissions = pending.permissions)
                AND (pending.lost_continuity OR (m.tenant_epoch = t.authority_epoch
                    AND secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, pending.permissions)))
            END
    ) THEN RETURN false; END IF;

    assigned_role := pending.role_id;
    IF pending.standing_assignment IS NOT NULL THEN
        IF NOT EXISTS (SELECT FROM secpal.guard_logbook_admission
                       WHERE tenant_id = pending.tenant_id AND authority = pending.field_authority) THEN
            INSERT INTO secpal.guard_logbook_admission (tenant_id, authority)
            SELECT tenant_id, initial_field_authority FROM secpal.tenant_continuity
            WHERE tenant_id = pending.tenant_id AND initial_field_authority = pending.field_authority
            ON CONFLICT DO NOTHING;
            IF NOT FOUND THEN RETURN false; END IF;
        END IF;
        assigned_role := pending.new_role_id;
        -- A retry after a lost response must not leave a second live copy.
        IF EXISTS (
            SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r
                ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            WHERE a.tenant_id = pending.tenant_id AND a.membership_id = pending.membership_id
                AND a.tenant_epoch = pending.tenant_epoch AND a.identity_epoch = pending.identity_epoch
                AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
                AND a.establishment_id IS NULL AND a.site_id IS NULL AND a.employment_period_id IS NULL
                AND r.permissions = (pending.permissions | pending.field_permissions) AND r.duty_actions = pending.duty_actions
        ) THEN RETURN false; END IF;
        INSERT INTO secpal.tenant_role (tenant_id, id, name, permissions, duty_actions)
        VALUES (pending.tenant_id, assigned_role, 'Field delegation ' || assigned_role::text,
            pending.permissions | pending.field_permissions, pending.duty_actions);
    ELSIF pending.enable_personnel OR pending.enable_operations THEN
        assigned_role := pending.new_role_id;
        INSERT INTO secpal.tenant_role (tenant_id, id, name, permissions)
        VALUES (pending.tenant_id, assigned_role, (CASE WHEN pending.enable_operations THEN 'Company operations administration '
            ELSE 'Company and personnel administration ' END) ||
            assigned_role::text, pending.permissions);
        UPDATE secpal.tenant SET personnel_authority_established = true,
            operations_authority_established = operations_authority_established OR pending.enable_operations
        WHERE id = pending.tenant_id;
    END IF;

    selected_epoch := pending.tenant_epoch;
    IF pending.lost_continuity THEN
        selected_epoch := gen_random_uuid();
        UPDATE secpal.tenant SET authority_epoch = selected_epoch WHERE id = pending.tenant_id;
        INSERT INTO secpal.tenant_continuity VALUES (pending.tenant_id);
        UPDATE secpal.tenant_membership SET tenant_epoch = selected_epoch
        WHERE tenant_id = pending.tenant_id AND id = pending.membership_id;
        DELETE FROM secpal.tenant_selection WHERE tenant_id = pending.tenant_id;
    END IF;

    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    VALUES (pending.tenant_id, pending.membership_id, assigned_role, pending.tenant_id, pending.identity_epoch,
        selected_epoch, statement_timestamp()) RETURNING id INTO new_assignment;
    INSERT INTO secpal.tenant_recovery_event (tenant_id, id, membership_id, assignment_id, approved_by, approval)
    VALUES (pending.tenant_id, pending.id, pending.membership_id, new_assignment, actor, pending.approval);
    DELETE FROM secpal.tenant_recovery_request WHERE tenant_id = pending.tenant_id;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid, boolean, boolean, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid, boolean, boolean, bigint, integer) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.approve_tenant_recovery(bytea, uuid, text, uuid, text, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.approve_tenant_recovery(bytea, uuid, text, uuid, text, bigint, integer) TO secpal_runtime;
