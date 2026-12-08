-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant ADD COLUMN authority_epoch uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE secpal.tenant_membership ADD COLUMN tenant_epoch uuid;
ALTER TABLE secpal.tenant_assignment RENAME COLUMN identity_generation TO identity_epoch;
ALTER TABLE secpal.tenant_assignment ADD COLUMN tenant_epoch uuid;

-- Earlier grants cannot attest to an approved independent hardware set.
-- Keep the records and require explicit recovery for any pre-review tenant.
UPDATE secpal.tenant_membership m SET tenant_epoch = t.authority_epoch FROM secpal.tenant t WHERE t.id = m.tenant_id;
UPDATE secpal.tenant_assignment a SET tenant_epoch = t.authority_epoch FROM secpal.tenant t WHERE t.id = a.tenant_id;
ALTER TABLE secpal.tenant_membership ALTER COLUMN tenant_epoch SET NOT NULL;
ALTER TABLE secpal.tenant_assignment ALTER COLUMN tenant_epoch SET NOT NULL;
DELETE FROM secpal.tenant_continuity;
DELETE FROM secpal.tenant_selection;

-- A recovered former administrator can use this path when nobody can restore
-- the standing administrator grant through ordinary delegation. Delegation
-- requires one usable assignment covering the full role and its validity.
CREATE FUNCTION secpal.may_recover_tenant(organization uuid, member uuid, previous_epoch uuid, user_epoch uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        WHERE a.tenant_id = organization AND a.tenant_epoch = previous_epoch AND a.membership_id = member
            AND a.identity_epoch <> user_epoch AND a.revoked_at IS NULL AND r.permissions = 31
            AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
    ) AND NOT EXISTS (
        SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (a.tenant_id, a.membership_id)
        JOIN secpal.user_identity u ON u.account_id = m.account_id
        JOIN secpal.tenant_hardware_assurance h ON h.account_id = u.account_id
        WHERE a.tenant_id = organization AND a.scope_tenant_id = organization
            AND a.tenant_epoch = previous_epoch AND m.tenant_epoch = previous_epoch
            AND a.identity_epoch = u.authority_epoch AND m.state = 'active' AND u.state = 'active'
            AND a.revoked_at IS NULL AND r.permissions = 31
            AND a.valid_from <= statement_timestamp() AND a.valid_until IS NULL
            AND EXISTS (SELECT 1 FROM secpal.active_identity_credential c WHERE c.account_id = u.account_id AND c.ordinary)
    );
$$;

DROP FUNCTION secpal.personal_tenants(bytea, uuid, text);
CREATE FUNCTION secpal.personal_tenants(session_key bytea, process uuid, site text)
RETURNS TABLE (membership_id uuid, legal_name text, state text, selected boolean, recovery_available boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, t.legal_name, effective.state, coalesce(s.membership_id = m.id AND s.tenant_id = m.tenant_id
        AND effective.state = 'active', false),
        (m.state = 'active' AND (live.tenant_id IS NULL OR (m.tenant_epoch = t.authority_epoch
            AND secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch))))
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

CREATE OR REPLACE FUNCTION secpal.select_tenant(session_key bytea, process uuid, site text, member uuid)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH selected AS (
        INSERT INTO secpal.tenant_selection (session_hash, tenant_id, membership_id)
        SELECT session_key, m.tenant_id, m.id FROM secpal.tenant_membership m
        JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
        JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
        WHERE m.id = member AND m.state = 'active'
            AND m.account_id = secpal.active_tenant_session(session_key, process, site)
        ON CONFLICT (session_hash) DO UPDATE SET tenant_id = excluded.tenant_id, membership_id = excluded.membership_id
        RETURNING membership_id
    )
    SELECT EXISTS (SELECT 1 FROM selected);
$$;

CREATE OR REPLACE FUNCTION secpal.selected_tenant(session_key bytea, process uuid, site text)
RETURNS TABLE (tenant_id uuid, membership_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.tenant_id, m.id FROM secpal.tenant_selection s
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (s.tenant_id, s.membership_id)
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
    WHERE s.session_hash = session_key AND m.state = 'active'
        AND m.account_id = secpal.active_tenant_session(session_key, process, site);
$$;

GRANT INSERT (tenant_epoch), UPDATE (tenant_epoch) ON secpal.tenant_membership TO secpal_runtime;
GRANT INSERT (tenant_epoch) ON secpal.tenant_assignment TO secpal_runtime;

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
    INSERT INTO secpal.tenant_continuity VALUES (established_tenant);
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    VALUES (installation, established_tenant, first_admin, tenant_epoch) RETURNING id INTO member_id;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (established_tenant, administrator_role, 31) RETURNING id INTO role_id;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    VALUES (established_tenant, member_id, role_id, established_tenant, identity_epoch, tenant_epoch, statement_timestamp());
    RETURN established_tenant;
END;
$$;

CREATE UNLOGGED TABLE secpal.tenant_recovery_request (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL UNIQUE,
    membership_id uuid NOT NULL,
    role_id uuid NOT NULL,
    identity_epoch uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    set_id uuid NOT NULL,
    credential_id bytea NOT NULL REFERENCES secpal.identity_credential (id),
    session_hash bytea NOT NULL REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    lost_continuity boolean NOT NULL,
    approval text NOT NULL CHECK (approval ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, membership_id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES secpal.tenant_role (tenant_id, id)
);

CREATE TABLE secpal.tenant_recovery_event (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    membership_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    approved_by uuid NOT NULL REFERENCES secpal.identity_account (id),
    approval text NOT NULL,
    restored_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, assignment_id) REFERENCES secpal.tenant_assignment (tenant_id, id)
);

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['tenant_recovery_request', 'tenant_recovery_event'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('CREATE POLICY tenant_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup', relation);
    END LOOP;
END;
$$;

CREATE FUNCTION secpal.request_tenant_recovery(session_key bytea, process uuid, site text, member uuid)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, role_name text, identity_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    owner_id uuid := secpal.active_tenant_session(session_key, process, site);
    request uuid := gen_random_uuid();
    target record;
    hardware secpal.tenant_hardware_proof%ROWTYPE;
    digest text;
BEGIN
    IF NOT secpal.has_tenant_hardware_proof(session_key, owner_id, false) THEN RETURN; END IF;
    SELECT * INTO hardware FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    SELECT t.id, t.authority_epoch AS tenant_epoch, u.authority_epoch AS user_epoch,
        r.id AS role_id, r.name, live.tenant_id IS NULL AS locked INTO target
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    JOIN LATERAL (SELECT tr.id, tr.name FROM secpal.tenant_role tr WHERE tr.tenant_id = t.id
        AND tr.permissions = 31 ORDER BY tr.id LIMIT 1) r ON true
    LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    WHERE m.id = member AND m.account_id = owner_id AND m.state = 'active' AND u.state = 'active'
        AND (live.tenant_id IS NULL OR (m.tenant_epoch = t.authority_epoch
            AND secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch)));
    IF NOT FOUND THEN RETURN; END IF;

    digest := encode(sha256(convert_to(jsonb_build_array('SecPal tenant recovery v1', request, site, target.id,
        owner_id, member, target.role_id, 31, target.tenant_epoch, target.user_epoch, target.locked,
        hardware.set_id, encode(hardware.credential_id, 'hex'))::text, 'UTF8')), 'hex');
    INSERT INTO secpal.tenant_recovery_request VALUES (target.id, request, member, target.role_id, target.user_epoch,
        target.tenant_epoch, hardware.set_id, hardware.credential_id, session_key, target.locked, digest,
        statement_timestamp() + interval '15 minutes')
    ON CONFLICT ON CONSTRAINT tenant_recovery_request_pkey DO UPDATE SET id = excluded.id,
        membership_id = excluded.membership_id, role_id = excluded.role_id, identity_epoch = excluded.identity_epoch,
        tenant_epoch = excluded.tenant_epoch, set_id = excluded.set_id, credential_id = excluded.credential_id,
        session_hash = excluded.session_hash, lost_continuity = excluded.lost_continuity,
        approval = excluded.approval, expires_at = excluded.expires_at;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN QUERY SELECT request, digest, target.id, target.name, owner_id;
END;
$$;

CREATE FUNCTION secpal.approve_tenant_recovery(session_key bytea, process uuid, site text, request uuid, fingerprint text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid := secpal.active_tenant_session(session_key, process, site);
    pending secpal.tenant_recovery_request%ROWTYPE;
    selected_epoch uuid;
    new_assignment uuid;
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
        JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (t.id, pending.role_id) AND r.permissions = 31
        LEFT JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
        WHERE t.id = pending.tenant_id AND t.authority_epoch = pending.tenant_epoch
            AND u.authority_epoch = pending.identity_epoch AND u.state = 'active' AND m.state = 'active'
            AND secpal.active_tenant_session(pending.session_hash, process, site) = u.account_id
            AND pending.lost_continuity = (live.tenant_id IS NULL)
            AND (pending.lost_continuity OR (m.tenant_epoch = t.authority_epoch
                AND secpal.may_recover_tenant(t.id, m.id, t.authority_epoch, u.authority_epoch)))
    ) THEN RETURN false; END IF;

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
    VALUES (pending.tenant_id, pending.membership_id, pending.role_id, pending.tenant_id, pending.identity_epoch,
        selected_epoch, statement_timestamp()) RETURNING id INTO new_assignment;
    INSERT INTO secpal.tenant_recovery_event (tenant_id, id, membership_id, assignment_id, approved_by, approval)
    VALUES (pending.tenant_id, pending.id, pending.membership_id, new_assignment, actor, pending.approval);
    DELETE FROM secpal.tenant_recovery_request WHERE tenant_id = pending.tenant_id;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION secpal.may_recover_tenant(uuid, uuid, uuid, uuid),
    secpal.request_tenant_recovery(bytea, uuid, text, uuid),
    secpal.approve_tenant_recovery(bytea, uuid, text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.request_tenant_recovery(bytea, uuid, text, uuid),
    secpal.approve_tenant_recovery(bytea, uuid, text, uuid, text) TO secpal_runtime;
