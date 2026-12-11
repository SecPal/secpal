-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_recovery_request ADD COLUMN permissions integer NOT NULL DEFAULT 31
    CHECK (permissions IN (31, 65535));
ALTER TABLE secpal.tenant_recovery_request ADD COLUMN enable_personnel boolean NOT NULL DEFAULT false
    CHECK (NOT enable_personnel OR permissions = 65535);

-- An approval prepared against the earlier catalog cannot authorize a new grant.
DELETE FROM secpal.tenant_recovery_request;

CREATE FUNCTION secpal.has_standing_tenant_authority(organization uuid, member uuid, tenant_epoch uuid,
    user_epoch uuid, permissions integer)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r
            ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        WHERE a.tenant_id = organization AND a.membership_id = member AND a.tenant_epoch = $3
            AND a.identity_epoch = user_epoch AND a.establishment_id IS NULL AND a.employment_period_id IS NULL
            AND a.revoked_at IS NULL AND (r.permissions & $5) = $5
            AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
    );
$$;

CREATE FUNCTION secpal.may_recover_tenant(organization uuid, member uuid, previous_epoch uuid, user_epoch uuid, permissions integer)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        WHERE a.tenant_id = organization AND a.tenant_epoch = previous_epoch AND a.membership_id = member
            AND a.identity_epoch <> user_epoch AND a.revoked_at IS NULL AND r.permissions = $5
            AND a.establishment_id IS NULL AND a.employment_period_id IS NULL
            AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
    ) AND NOT EXISTS (
        SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (a.tenant_id, a.membership_id)
        JOIN secpal.user_identity u ON u.account_id = m.account_id
        JOIN secpal.tenant_hardware_assurance h ON h.account_id = u.account_id
        WHERE a.tenant_id = organization AND a.scope_tenant_id = organization
            AND a.tenant_epoch = previous_epoch AND m.tenant_epoch = previous_epoch
            AND a.identity_epoch = u.authority_epoch AND m.state = 'active' AND u.state = 'active'
            AND a.revoked_at IS NULL AND (r.permissions & $5) = $5
            AND a.establishment_id IS NULL AND a.employment_period_id IS NULL
            AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
            AND EXISTS (SELECT 1 FROM secpal.active_identity_credential c WHERE c.account_id = u.account_id AND c.ordinary)
    );
$$;

DROP FUNCTION secpal.personal_tenants(bytea, uuid, text);
CREATE FUNCTION secpal.personal_tenants(session_key bytea, process uuid, site text)
RETURNS TABLE (membership_id uuid, legal_name text, state text, selected boolean, recovery_available boolean, personnel_authority_available boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, t.legal_name, effective.state, coalesce(s.membership_id = m.id AND s.tenant_id = m.tenant_id
        AND effective.state = 'active', false),
        (m.state = 'active' AND (live.tenant_id IS NULL OR (m.tenant_epoch = t.authority_epoch
            AND (secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, 31)
                OR secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, 65535))))),
        (effective.state = 'active' AND NOT t.personnel_authority_established
            AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch, 31))
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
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

ALTER TABLE secpal.tenant_recovery_request ALTER COLUMN role_id DROP NOT NULL,
    ADD COLUMN new_role_id uuid,
    ADD CHECK ((role_id IS NULL) = enable_personnel AND (new_role_id IS NOT NULL) = enable_personnel);

DROP FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid);
CREATE FUNCTION secpal.request_tenant_recovery(session_key bytea, process uuid, site text, member uuid, enable_personnel boolean)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, role_name text, identity_id uuid, permissions integer)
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
BEGIN
    IF NOT secpal.has_tenant_hardware_proof(session_key, owner_id, false) THEN RETURN; END IF;
    SELECT * INTO hardware FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    SELECT t.id, t.authority_epoch AS tenant_epoch, u.authority_epoch AS user_epoch,
        t.personnel_authority_established AS enabled, live.tenant_id IS NULL AS locked INTO target
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    WHERE m.id = member AND m.account_id = owner_id AND m.state = 'active' AND u.state = 'active'
        AND (live.tenant_id IS NULL OR m.tenant_epoch = t.authority_epoch);
    IF NOT FOUND THEN RETURN; END IF;

    IF enable_personnel THEN
        IF target.locked OR target.enabled OR NOT secpal.has_standing_tenant_authority(
                target.id, member, target.tenant_epoch, target.user_epoch, 31) THEN RETURN; END IF;
        approved_permissions := 65535;
        -- Bind the new role ID before it exists. Approval inserts that exact role.
        approved_role := gen_random_uuid();
        approved_role_name := 'Company and personnel administration ' || approved_role::text;
    ELSE
        approved_permissions := CASE
            WHEN target.enabled AND (target.locked OR secpal.may_recover_tenant(
                target.id, member, target.tenant_epoch, target.user_epoch, 65535)) THEN 65535
            WHEN target.locked OR secpal.may_recover_tenant(target.id, member, target.tenant_epoch, target.user_epoch, 31)
                THEN 31 END;
        IF approved_permissions IS NULL THEN RETURN; END IF;
        SELECT r.id, r.name INTO approved_role, approved_role_name FROM secpal.tenant_role r
        WHERE r.tenant_id = target.id AND r.permissions = approved_permissions ORDER BY r.id LIMIT 1;
        IF NOT FOUND THEN RETURN; END IF;
    END IF;

    digest := encode(sha256(convert_to(jsonb_build_array('SecPal tenant authority v2', request, site, target.id,
        owner_id, member, approved_role, approved_permissions, enable_personnel, target.tenant_epoch,
        target.user_epoch, target.locked, hardware.set_id, encode(hardware.credential_id, 'hex'))::text, 'UTF8')), 'hex');
    INSERT INTO secpal.tenant_recovery_request (tenant_id, id, membership_id, role_id, identity_epoch,
        tenant_epoch, set_id, credential_id, session_hash, lost_continuity, approval, expires_at, permissions, enable_personnel, new_role_id)
    VALUES (target.id, request, member, CASE WHEN NOT enable_personnel THEN approved_role END, target.user_epoch, target.tenant_epoch, hardware.set_id,
        hardware.credential_id, session_key, target.locked, digest, statement_timestamp() + interval '15 minutes',
        approved_permissions, enable_personnel, CASE WHEN enable_personnel THEN approved_role END)
    ON CONFLICT ON CONSTRAINT tenant_recovery_request_pkey DO UPDATE SET id = excluded.id,
        membership_id = excluded.membership_id, role_id = excluded.role_id, identity_epoch = excluded.identity_epoch,
        tenant_epoch = excluded.tenant_epoch, set_id = excluded.set_id, credential_id = excluded.credential_id,
        session_hash = excluded.session_hash, lost_continuity = excluded.lost_continuity,
        approval = excluded.approval, expires_at = excluded.expires_at,
        permissions = excluded.permissions, enable_personnel = excluded.enable_personnel, new_role_id = excluded.new_role_id;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN QUERY SELECT request, digest, target.id, approved_role_name, owner_id, approved_permissions;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.approve_tenant_recovery(session_key bytea, process uuid, site text, request uuid, fingerprint text)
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
    WHERE id = request AND approval = fingerprint AND expires_at > statement_timestamp() FOR UPDATE;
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
            AND CASE WHEN pending.enable_personnel THEN NOT pending.lost_continuity
                AND NOT t.personnel_authority_established AND m.tenant_epoch = t.authority_epoch
                AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch, 31)
            ELSE (pending.permissions = 31 OR t.personnel_authority_established)
                AND EXISTS (SELECT 1 FROM secpal.tenant_role r WHERE r.tenant_id = t.id
                      AND r.id = pending.role_id AND r.permissions = pending.permissions)
                AND (pending.lost_continuity OR (m.tenant_epoch = t.authority_epoch
                    AND secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch, pending.permissions)))
            END
    ) THEN RETURN false; END IF;

    assigned_role := pending.role_id;
    IF pending.enable_personnel THEN
        assigned_role := pending.new_role_id;
        INSERT INTO secpal.tenant_role (tenant_id, id, name, permissions)
        VALUES (pending.tenant_id, assigned_role, 'Company and personnel administration ' ||
            assigned_role::text, pending.permissions);
        UPDATE secpal.tenant SET personnel_authority_established = true WHERE id = pending.tenant_id;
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

DROP FUNCTION secpal.may_recover_tenant(uuid, uuid, uuid, uuid);
REVOKE ALL ON FUNCTION secpal.has_standing_tenant_authority(uuid, uuid, uuid, uuid, integer),
    secpal.may_recover_tenant(uuid, uuid, uuid, uuid, integer),
    secpal.request_tenant_recovery(bytea, uuid, text, uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid, boolean) TO secpal_runtime;
