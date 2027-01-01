-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_hardware_challenge DROP CONSTRAINT tenant_hardware_challenge_purpose_check,
    ADD CONSTRAINT tenant_hardware_challenge_purpose_check
        CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish', 'approve-set', 'approve-replacement',
            'verify-replacement-survivor', 'request-tenant-recovery', 'approve-tenant-recovery',
            'bootstrap-work-endpoint', 'manage-work-endpoint', 'revoke-work-endpoint', 'configure-offline-work',
            'request-qualification-mandate', 'approve-qualification-mandate', 'revoke-qualification-mandate'));
ALTER TABLE secpal.tenant_hardware_proof ADD COLUMN mandate_action text
    CHECK (mandate_action ~ '^(request|approve|revoke)-qualification-mandate:[0-9a-f]{64}$');

-- This is not a role or an assignment. In particular it must never participate
-- in role coverage. Preserve the exact names shown for this decision on revoke.
CREATE TABLE secpal.qualification_mandate (
    request_id uuid PRIMARY KEY,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    tenant_id uuid NOT NULL,
    tenant_name text NOT NULL,
    tenant_epoch uuid NOT NULL,
    requester_id uuid NOT NULL,
    requester_name text NOT NULL,
    requester_account uuid NOT NULL,
    requester_epoch uuid NOT NULL,
    member_id uuid NOT NULL CHECK (member_id <> requester_id),
    member_name text NOT NULL,
    member_account uuid NOT NULL CHECK (member_account <> requester_account),
    member_epoch uuid NOT NULL,
    establishment_id uuid NOT NULL,
    establishment_name text NOT NULL,
    valid_until timestamptz NOT NULL CHECK (isfinite(valid_until)),
    session_hash bytea NOT NULL,
    endpoint_id uuid NOT NULL,
    key_set uuid NOT NULL,
    requester_key bytea NOT NULL,
    requested_at timestamptz NOT NULL,
    approve_until timestamptz NOT NULL CHECK (approve_until <= valid_until
        AND approve_until <= requested_at + interval '15 minutes' AND approve_until > requested_at),
    approved_at timestamptz CHECK (approved_at < approve_until),
    approved_by uuid REFERENCES secpal.identity_account (id)
        CHECK (approved_by NOT IN (requester_account, member_account)),
    approval_key bytea,
    ended_at timestamptz,
    revoked_by uuid,
    revocation_key bytea,
    CHECK (num_nonnulls(approved_at, approved_by, approval_key) IN (0, 3)),
    CHECK ((revoked_by IS NULL) = (revocation_key IS NULL) AND (revoked_by IS NULL OR ended_at IS NOT NULL)),
    FOREIGN KEY (tenant_id, requester_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, member_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, revoked_by) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, establishment_id) REFERENCES secpal.establishment (tenant_id, id)
);
CREATE UNIQUE INDEX qualification_mandate_open ON secpal.qualification_mandate (tenant_id, member_id, establishment_id)
    WHERE ended_at IS NULL;
ALTER TABLE secpal.qualification_mandate ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.qualification_mandate FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_migration ON secpal.qualification_mandate TO secpal_migration USING (true);
CREATE POLICY tenant_backup ON secpal.qualification_mandate FOR SELECT TO secpal_backup USING (true);
GRANT SELECT ON secpal.qualification_mandate TO secpal_backup;

-- Tenant and personal authority epochs cover restore and user recovery.
-- Hardware recovery can replace an entire set without rotating either epoch.
CREATE FUNCTION secpal.end_recovered_qualification_mandates() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.qualification_mandate m SET ended_at = clock_timestamp()
    FROM secpal.tenant t
    WHERE t.id = m.tenant_id AND t.installation_id = NEW.installation_id AND m.ended_at IS NULL
        AND (NEW.purpose <> 'tenant-hardware-recovery' OR NEW.account_id IN (m.requester_account, m.member_account));
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.end_recovered_qualification_mandates() FROM PUBLIC;
CREATE TRIGGER end_recovered_qualification_mandates AFTER INSERT ON secpal.identity_security_event FOR EACH ROW
    WHEN (NEW.event = 'activated' AND NEW.purpose IN ('tenant-hardware-recovery', 'quorum', 'full', 'restore'))
    EXECUTE FUNCTION secpal.end_recovered_qualification_mandates();

-- Private views and helpers: no runtime access. A suspension blocks use, but
-- does not hide an outstanding grant from personnel administering revocation.
CREATE VIEW secpal.open_qualification_mandate AS
SELECT m.* FROM secpal.qualification_mandate m
JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
JOIN secpal.tenant_continuity c ON c.tenant_id = t.id
JOIN secpal.live_user_identity a ON (a.account_id, a.authority_epoch) = (m.requester_account, m.requester_epoch)
JOIN secpal.live_user_identity b ON (b.account_id, b.authority_epoch) = (m.member_account, m.member_epoch)
WHERE m.ended_at IS NULL AND m.valid_until > clock_timestamp()
    AND (m.approved_at IS NOT NULL OR m.approve_until > clock_timestamp());

-- Explicit WORK context for personnel administration, and the same checks
-- for the selected worker in qualification_use_cases. Never accept a source
-- browser session in place of its derived WORK session.
CREATE VIEW secpal.qualification_worker AS
SELECT t.id AS tenant_id, t.legal_name, t.authority_epoch, t.business_time_zone, s.membership_id, s.session_hash,
    w.endpoint_id, w.source_hash, login.account_id, login.process_id, login.origin, u.authority_epoch AS user_epoch
FROM secpal.tenant t
JOIN secpal.tenant_selection s ON s.tenant_id = t.id
JOIN secpal.work_session w ON w.session_hash = s.session_hash
JOIN secpal.live_user_session login ON login.hash = s.session_hash
JOIN secpal.live_user_session original ON original.hash = w.source_hash AND original.account_id = login.account_id
    AND original.process_id = login.process_id AND original.origin = login.origin
JOIN secpal.live_user_identity u ON u.account_id = login.account_id
JOIN secpal.work_endpoint e ON e.id = w.endpoint_id AND e.evidence_expires_at > clock_timestamp()
WHERE secpal.work_endpoint_approved(s.session_hash, login.process_id, login.origin, w.endpoint_id, s.membership_id);

-- After waiting on a lock, statement_timestamp() alone is not fresh enough.
CREATE FUNCTION secpal.qualification_work_proof(session_key bytea, owner_id uuid)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.has_tenant_hardware_proof(session_key, owner_id, false)
        AND EXISTS (SELECT FROM secpal.tenant_hardware_proof p
            WHERE p.session_hash = session_key AND p.expires_at > clock_timestamp());
$$;
REVOKE ALL ON FUNCTION secpal.qualification_work_proof(bytea, uuid) FROM PUBLIC;

CREATE VIEW secpal.current_qualification_worker AS
SELECT w.* FROM secpal.qualification_worker w
WHERE w.tenant_id = secpal.tenant_context() AND encode(w.session_hash, 'hex') = current_setting('secpal.session', true)
    AND secpal.qualification_work_proof(w.session_hash, w.account_id);

CREATE FUNCTION secpal.mandate_personnel(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, need_proof boolean)
RETURNS SETOF secpal.qualification_worker LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT w.* FROM secpal.qualification_worker w
    WHERE (w.session_hash, w.process_id, w.origin, w.endpoint_id, w.membership_id)
        = (session_key, process, site, endpoint, actor_membership)
        AND secpal.has_standing_tenant_authority(w.tenant_id, w.membership_id, w.authority_epoch, w.user_epoch, 65535)
        AND (NOT need_proof OR secpal.qualification_work_proof(session_key, w.account_id));
$$;
REVOKE ALL ON FUNCTION secpal.mandate_personnel(bytea, uuid, text, uuid, uuid, boolean) FROM PUBLIC;

CREATE FUNCTION secpal.qualification_mandate_choices(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, kind text, after_id uuid)
RETURNS TABLE (id uuid, name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH staff AS MATERIALIZED (SELECT * FROM secpal.mandate_personnel($1,$2,$3,$4,$5,true))
    SELECT m.id, u.display_name
    FROM staff s JOIN secpal.tenant_membership m ON (m.tenant_id, m.tenant_epoch) = (s.tenant_id, s.authority_epoch)
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    WHERE kind = 'members' AND m.state = 'active' AND u.state = 'active' AND m.account_id <> s.account_id
        AND (after_id IS NULL OR m.id > after_id)
    UNION ALL
    SELECT e.id, e.name FROM staff s JOIN secpal.establishment e ON e.tenant_id = s.tenant_id
    WHERE kind = 'units' AND (after_id IS NULL OR e.id > after_id)
    ORDER BY 1 LIMIT 26;
$$;

-- Rebuild the identical draft for preview, application and independent review.
-- The assertion may use either approved key; record the actual key on request.
CREATE FUNCTION secpal.mandate_draft(session_key bytea, process uuid, site text, endpoint uuid, actor_membership uuid,
    request uuid, member uuid, unit uuid, deadline timestamptz, need_proof boolean)
RETURNS TABLE (fingerprint text, tenant_id uuid, tenant_name text, tenant_epoch uuid, requester_name text,
    requester_account uuid, requester_epoch uuid, member_name text, member_account uuid, member_epoch uuid,
    establishment_name text, key_set uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array('SecPal qualification mandate v1', request, 1::bigint << 62,
        s.tenant_id, s.legal_name, s.authority_epoch, actor_membership, s.account_id, a.display_name, s.user_epoch,
        member, b.account_id, b.display_name, b.authority_epoch, unit, e.name, extract(epoch FROM deadline),
        process, site, endpoint, encode(session_key, 'hex'), encode(s.source_hash, 'hex'), h.id)::text, 'UTF8')), 'hex'),
        s.tenant_id, s.legal_name, s.authority_epoch, a.display_name, s.account_id, s.user_epoch,
        b.display_name, b.account_id, b.authority_epoch, e.name, h.id
    FROM secpal.mandate_personnel($1,$2,$3,$4,$5,need_proof) s
    JOIN secpal.live_user_identity a ON a.account_id = s.account_id
    JOIN secpal.tenant_hardware_set h ON h.account_id = s.account_id
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.tenant_epoch, m.id) = (s.tenant_id, s.authority_epoch, member)
    JOIN secpal.live_user_identity b ON b.account_id = m.account_id
    JOIN secpal.establishment e ON (e.tenant_id, e.id) = (s.tenant_id, unit)
    WHERE m.state = 'active' AND b.state = 'active' AND m.account_id <> s.account_id
        AND request <> '00000000-0000-0000-0000-000000000000' AND deadline > clock_timestamp()
        AND deadline < timestamptz '9998-01-01 00:00:00+00' AND date_trunc('second', deadline) = deadline;
$$;
REVOKE ALL ON FUNCTION secpal.mandate_draft(bytea, uuid, text, uuid, uuid, uuid, uuid, uuid, timestamptz, boolean) FROM PUBLIC;

CREATE FUNCTION secpal.preview_qualification_mandate(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, request uuid, member uuid, unit uuid, deadline timestamptz)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, tenant_name text, requester_id uuid,
    requester_name text, member_id uuid, member_name text, establishment_id uuid, establishment_name text,
    valid_until timestamptz, state text, approve_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT request, d.fingerprint, d.tenant_id, d.tenant_name, actor_membership, d.requester_name, member,
        d.member_name, unit, d.establishment_name, deadline, 'draft'::text, NULL::timestamptz
    FROM secpal.mandate_draft($1,$2,$3,$4,$5,$6,$7,$8,$9,true) d;
$$;

CREATE FUNCTION secpal.qualification_mandates(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, after_id uuid)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, tenant_name text, requester_id uuid,
    requester_name text, member_id uuid, member_name text, establishment_id uuid, establishment_name text,
    valid_until timestamptz, state text, approve_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.request_id, m.fingerprint, m.tenant_id, m.tenant_name, m.requester_id, m.requester_name,
        m.member_id, m.member_name, m.establishment_id, m.establishment_name, m.valid_until,
        CASE WHEN m.approved_at IS NULL THEN 'pending' ELSE 'active' END,
        CASE WHEN m.approved_at IS NULL THEN m.approve_until END
    FROM secpal.mandate_personnel($1,$2,$3,$4,$5,true) s
    JOIN secpal.open_qualification_mandate m ON m.tenant_id = s.tenant_id
    WHERE after_id IS NULL OR m.request_id > after_id
    ORDER BY m.request_id LIMIT 26;
$$;

CREATE FUNCTION secpal.review_qualification_mandate(session_key bytea, process uuid, site text, request uuid, digest text)
RETURNS TABLE (request_id uuid, fingerprint text, tenant_id uuid, tenant_name text, requester_id uuid,
    requester_name text, member_id uuid, member_name text, establishment_id uuid, establishment_name text,
    valid_until timestamptz, state text, approve_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.request_id, m.fingerprint, m.tenant_id, m.tenant_name, m.requester_id, m.requester_name,
        m.member_id, m.member_name, m.establishment_id, m.establishment_name, m.valid_until, 'pending'::text, m.approve_until
    FROM secpal.open_qualification_mandate m
    JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.installation_identity_authority i ON i.installation_id = t.installation_id
    JOIN secpal.administrator_assurance a ON a.account_id = i.account_id
    JOIN secpal.identity_session login ON login.hash = session_key AND login.expires_at > clock_timestamp()
    -- The applicant's one-time proof was consumed. Recheck that exact key,
    -- its approved set and the live WORK context, not another proof row.
    JOIN secpal.approved_tenant_hardware_key k ON (k.account_id, k.id, k.set_id)
        = (m.requester_account, m.requester_key, m.key_set)
    JOIN LATERAL secpal.mandate_draft(m.session_hash, process, site, m.endpoint_id, m.requester_id, request,
        m.member_id, m.establishment_id, m.valid_until, false) d ON d.fingerprint = m.fingerprint
    WHERE m.request_id = request AND m.fingerprint = digest AND m.approved_at IS NULL
        AND i.account_id = secpal.active_tenant_session(session_key, process, site)
        AND i.account_id NOT IN (m.requester_account, m.member_account);
$$;

-- The caller holds the lifecycle lock. Serialize with TenantStore and 016,
-- then resolve authority again under Read Committed after any wait.
CREATE FUNCTION secpal.lock_mandate_tenant(company uuid)
RETURNS void LANGUAGE sql VOLATILE STRICT SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(company), 'hex'), 0));
$$;
REVOKE ALL ON FUNCTION secpal.lock_mandate_tenant(uuid) FROM PUBLIC;

CREATE FUNCTION secpal.mandate_proof(session_key bytea, owner_id uuid, installation_admin boolean, action text)
RETURNS bytea LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
    WITH proof AS MATERIALIZED (
        SELECT p.credential_id, p.expires_at FROM secpal.tenant_hardware_proof p
        WHERE p.session_hash = session_key AND p.mandate_action = action FOR UPDATE
    )
    SELECT credential_id FROM proof
    WHERE expires_at > clock_timestamp() AND expires_at <= clock_timestamp() + interval '30 seconds'
        AND secpal.has_tenant_hardware_proof(session_key, owner_id, installation_admin);
$$;
REVOKE ALL ON FUNCTION secpal.mandate_proof(bytea, uuid, boolean, text) FROM PUBLIC;

CREATE FUNCTION secpal.request_qualification_mandate(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, request_id uuid, member_id uuid, establishment_id uuid, valid_until timestamptz, fingerprint text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    d record;
    proof bytea;
    stamp timestamptz;
BEGIN
    PERFORM secpal.lock_mandate_tenant(s.tenant_id) FROM secpal.tenant_selection s
        WHERE s.session_hash = session_key AND s.membership_id = actor_membership;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO d FROM secpal.mandate_draft($1,$2,$3,$4,$5,$6,$7,$8,$9,true) draft WHERE draft.fingerprint = $10;
    IF NOT FOUND THEN RETURN false; END IF;
    proof := secpal.mandate_proof(session_key, d.requester_account, false, 'request-qualification-mandate:' || fingerprint);
    IF proof IS NULL THEN RETURN false; END IF;

    -- Close only expired or epoch-invalid predecessors. Never replace a live
    -- request, even if its approval is temporarily blocked by a suspension.
    UPDATE secpal.qualification_mandate m SET ended_at = clock_timestamp()
    WHERE (m.tenant_id, m.member_id, m.establishment_id) = (d.tenant_id, $7, $8) AND m.ended_at IS NULL
        AND NOT EXISTS (SELECT FROM secpal.open_qualification_mandate live WHERE live.request_id = m.request_id);
    stamp := clock_timestamp();
    IF valid_until <= stamp THEN RETURN false; END IF;
    INSERT INTO secpal.qualification_mandate (request_id, fingerprint, tenant_id, tenant_name, tenant_epoch,
        requester_id, requester_name, requester_account, requester_epoch, member_id, member_name, member_account,
        member_epoch, establishment_id, establishment_name, valid_until, session_hash, endpoint_id,
        key_set, requester_key, requested_at, approve_until)
    VALUES (request_id, fingerprint, d.tenant_id, d.tenant_name, d.tenant_epoch, actor_membership, d.requester_name,
        d.requester_account, d.requester_epoch, member_id, d.member_name, d.member_account, d.member_epoch,
        establishment_id, d.establishment_name, valid_until, session_key, endpoint, d.key_set, proof, stamp,
        least(valid_until, stamp + interval '15 minutes'))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.approve_qualification_mandate(session_key bytea, process uuid, site text, request_id uuid, fingerprint text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid;
    proof bytea;
    stamp timestamptz;
BEGIN
    PERFORM secpal.lock_mandate_tenant(m.tenant_id) FROM secpal.qualification_mandate m
        WHERE m.request_id = $4 AND m.fingerprint = $5;
    IF NOT FOUND THEN RETURN false; END IF;
    actor := secpal.active_tenant_session(session_key, process, site);
    proof := secpal.mandate_proof(session_key, actor, true, 'approve-qualification-mandate:' || fingerprint);
    IF proof IS NULL OR NOT EXISTS (SELECT FROM secpal.review_qualification_mandate($1,$2,$3,$4,$5)) THEN RETURN false; END IF;
    stamp := clock_timestamp();
    UPDATE secpal.qualification_mandate m SET approved_at = stamp, approved_by = actor, approval_key = proof
    WHERE m.request_id = $4 AND m.fingerprint = $5 AND m.approved_at IS NULL AND m.ended_at IS NULL
        AND m.approve_until > stamp;
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.revoke_qualification_mandate(session_key bytea, process uuid, site text, endpoint uuid,
    actor_membership uuid, request_id uuid, fingerprint text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    staff record;
    proof bytea;
BEGIN
    PERFORM secpal.lock_mandate_tenant(s.tenant_id) FROM secpal.tenant_selection s
        WHERE s.session_hash = session_key AND s.membership_id = actor_membership;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO staff FROM secpal.mandate_personnel($1,$2,$3,$4,$5,true);
    IF NOT FOUND THEN RETURN false; END IF;
    proof := secpal.mandate_proof(session_key, staff.account_id, false, 'revoke-qualification-mandate:' || fingerprint);
    IF proof IS NULL THEN RETURN false; END IF;
    UPDATE secpal.qualification_mandate m SET ended_at = clock_timestamp(), revoked_by = actor_membership, revocation_key = proof
    WHERE (m.tenant_id, m.request_id, m.fingerprint) = (staff.tenant_id, $6, $7) AND m.ended_at IS NULL
        AND EXISTS (SELECT FROM secpal.open_qualification_mandate live WHERE live.request_id = m.request_id);
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.active_qualification_mandates()
RETURNS TABLE (establishment_id uuid, valid_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.establishment_id, m.valid_until
    FROM secpal.current_qualification_worker s
    JOIN secpal.open_qualification_mandate m ON (m.tenant_id, m.member_id, m.member_account)
        = (s.tenant_id, s.membership_id, s.account_id)
    WHERE m.approved_at IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION secpal.qualification_mandate_choices(bytea, uuid, text, uuid, uuid, text, uuid),
    secpal.preview_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, uuid, uuid, timestamptz),
    secpal.qualification_mandates(bytea, uuid, text, uuid, uuid, uuid),
    secpal.review_qualification_mandate(bytea, uuid, text, uuid, text),
    secpal.request_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, uuid, uuid, timestamptz, text),
    secpal.approve_qualification_mandate(bytea, uuid, text, uuid, text),
    secpal.revoke_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, text),
    secpal.active_qualification_mandates() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.qualification_mandate_choices(bytea, uuid, text, uuid, uuid, text, uuid),
    secpal.preview_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, uuid, uuid, timestamptz),
    secpal.qualification_mandates(bytea, uuid, text, uuid, uuid, uuid),
    secpal.review_qualification_mandate(bytea, uuid, text, uuid, text),
    secpal.request_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, uuid, uuid, timestamptz, text),
    secpal.approve_qualification_mandate(bytea, uuid, text, uuid, text),
    secpal.revoke_qualification_mandate(bytea, uuid, text, uuid, uuid, uuid, text),
    secpal.active_qualification_mandates() TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.qualification_use_cases(requested uuid, after_id uuid, personnel_reference text DEFAULT NULL)
RETURNS TABLE (request_id uuid, tenant_id uuid, actor_id uuid, account_id uuid, link_id uuid, period_id uuid,
    delete_at timestamptz, employer text, title text, revision text, use_epoch uuid, can_receive boolean,
    released_view uuid, allow_pdf boolean, employee_id uuid, qualification_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    -- Resolve the live staff session and its assignments once per statement,
    -- not once per candidate. Combine permissions only at the actual home.
    WITH staff AS MATERIALIZED (
        SELECT w.*, secpal.business_date(w.business_time_zone, statement_timestamp()) AS today
        FROM secpal.current_qualification_worker w
    ), mandates AS MATERIALIZED (
        SELECT m.establishment_id, m.request_id FROM staff s
        JOIN secpal.open_qualification_mandate m ON (m.tenant_id, m.member_id, m.member_account)
            = (s.tenant_id, s.membership_id, s.account_id)
        WHERE m.approved_at IS NOT NULL
    ), rights AS MATERIALIZED (
        SELECT a.establishment_id, role.permissions
        FROM staff s JOIN secpal.tenant_assignment a ON (a.tenant_id, a.membership_id, a.tenant_epoch)
            = (s.tenant_id, s.membership_id, s.authority_epoch)
        JOIN secpal.tenant_role role ON (role.tenant_id, role.id) = (a.tenant_id, a.role_id)
        JOIN secpal.live_user_identity person ON (person.account_id, person.authority_epoch)
            = (s.account_id, a.identity_epoch) AND person.state = 'active'
        WHERE a.site_id IS NULL AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
            AND (a.valid_until IS NULL OR a.valid_until > clock_timestamp())
            AND secpal.employment_assignment_active(a, s.today)
    ), eligible AS MATERIALIZED (
        SELECT h.employee_id, h.establishment_id, grant_scope.request_id AS mandate_id
        FROM staff s JOIN secpal.employee_home(s.tenant_id, s.today,
            (SELECT x.employee_id FROM secpal.personal_document_request x
                WHERE x.tenant_id = s.tenant_id AND x.id = requested)) h ON true
        JOIN secpal.employee e ON (e.tenant_id, e.id) = (s.tenant_id, h.employee_id)
        LEFT JOIN mandates grant_scope ON grant_scope.establishment_id = h.establishment_id
        WHERE (personnel_reference IS NULL OR lower(e.reference) = lower(personnel_reference))
            AND (SELECT bit_or(permissions) & (128 | 512 | 2048) = (128 | 512 | 2048)
                    AND (grant_scope.request_id IS NOT NULL OR bit_or(permissions) & (1::bigint << 62) <> 0)
                FROM rights WHERE establishment_id IS NULL OR establishment_id = h.establishment_id)
    )
    SELECT r.id, s.tenant_id, s.membership_id, m.account_id, r.link_id, r.period_id, r.delete_at, s.legal_name, q.title,
        encode(sha256(convert_to(jsonb_build_array(s.tenant_id, s.session_hash, s.membership_id, s.endpoint_id,
            home.establishment_id, q.id, q.evidence_version, r.id, r.link_id, r.period_id, r.membership_id,
            r.review_epoch, r.use_epoch, g.id, home.mandate_id)::text, 'UTF8')), 'hex'), r.use_epoch,
        access.can_receive, g.view_id, coalesce(g.allow_pdf, false), r.employee_id, r.qualification_id
    FROM staff s
    JOIN secpal.personal_document_request r ON (r.tenant_id, r.tenant_epoch) = (s.tenant_id, s.authority_epoch)
    JOIN eligible home ON home.employee_id = r.employee_id
    -- Keep both primary-key columns inside a single-row lookup, even with no statistics.
    CROSS JOIN LATERAL (
        SELECT q.id, q.evidence_version, q.title
        FROM secpal.employee_qualification q
        WHERE (q.tenant_id, q.id, q.evidence_version) = (r.tenant_id, r.qualification_id, r.evidence_version)
            AND q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL
        LIMIT 1
    ) q
    JOIN secpal.employee_membership l ON (l.tenant_id, l.id) = (s.tenant_id, r.link_id) AND l.unlinked_at IS NULL
    JOIN secpal.employment_period p ON (p.tenant_id, p.id) = (s.tenant_id, r.period_id)
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id, m.tenant_epoch) = (s.tenant_id, r.membership_id, s.authority_epoch)
    JOIN secpal.live_user_identity u ON (u.account_id, u.authority_epoch) = (m.account_id, r.identity_epoch)
    LEFT JOIN secpal.personal_document_release g ON g.request_id = r.id
    CROSS JOIN LATERAL (
        SELECT m.state = 'active' AND u.state = 'active' AND p.personal_access AND p.personal_access_epoch = s.authority_epoch
            AND secpal.personal_employment_visible(p.starts_on, p.ends_before, s.today) AS can_receive
    ) access
    WHERE r.id >= coalesce(requested, after_id)
        AND ((requested IS NOT NULL AND after_id IS NULL AND r.id = requested)
            OR (requested IS NULL AND r.id > after_id))
        AND (access.can_receive OR g.view_id IS NOT NULL)
        AND s.membership_id <> m.id AND s.account_id <> m.account_id
        AND r.withdrawn_at IS NULL AND r.delete_at > statement_timestamp()
        AND EXISTS (SELECT FROM eligible)
    ORDER BY r.id
    LIMIT 26;
$$;

CREATE OR REPLACE FUNCTION secpal.change_qualification_use(employee uuid, qualification uuid, requested uuid, expected text, accepted_view uuid,
    source_checked boolean, words boolean, pdf boolean, withdraw boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    target record;
BEGIN
    PERFORM secpal.lock_mandate_tenant(secpal.tenant_context());
    -- Only lock an authorized case. Do not wait out a mandate's lifetime
    -- behind a competing document write after checking the live scope.
    SELECT c.* INTO target FROM secpal.qualification_use_cases(requested, NULL) c
    JOIN secpal.personal_document_request r ON r.id = c.request_id AND r.use_epoch = c.use_epoch
    WHERE c.employee_id = employee AND c.qualification_id = qualification AND c.revision = expected
    FOR UPDATE OF r SKIP LOCKED;
    IF NOT FOUND OR accepted_view IS NULL OR accepted_view = '00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
    IF withdraw IS TRUE THEN
        IF target.released_view IS DISTINCT FROM accepted_view OR source_checked IS NOT FALSE
            OR words IS NOT FALSE OR pdf IS NOT FALSE THEN RETURN false; END IF;
    ELSIF withdraw IS NOT FALSE OR target.released_view IS NOT NULL OR target.can_receive IS NOT TRUE
        OR source_checked IS NOT TRUE OR words IS NOT TRUE OR pdf IS NULL THEN RETURN false;
    END IF;
    UPDATE secpal.personal_document_request SET use_epoch = gen_random_uuid(), use_changed_by = target.actor_id,
        use_changed_at = statement_timestamp()
    WHERE id = target.request_id AND use_epoch = target.use_epoch AND withdrawn_at IS NULL AND delete_at > clock_timestamp();
    IF NOT FOUND THEN RETURN false; END IF;
    IF withdraw THEN
        DELETE FROM secpal.personal_document_release WHERE request_id = target.request_id AND view_id = accepted_view;
    ELSE
        INSERT INTO secpal.personal_document_release (request_id, view_id, source_permits_use, allow_text,
            allow_search, allow_copy, allow_pdf)
        VALUES (target.request_id, accepted_view, source_checked, words, words, words, pdf);
    END IF;
    RETURN FOUND;
END;
$$;
