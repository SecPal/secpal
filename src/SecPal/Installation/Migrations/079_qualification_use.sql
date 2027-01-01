-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Bit 62 is independent of the nine duty bits and the six duty actions.
-- No role update, including on a previously full 62-bit mask.
ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (
        permissions >= 0 AND (permissions > 0 OR duty_actions > 0)
        AND (duty_actions = 0 OR permissions NOT IN (31,65535,16777215)));

-- Rotate even on withdrawal: an old form cannot create another identical
-- release after a grant/revoke cycle. Keep only the last actor and time.
ALTER TABLE secpal.personal_document_request
    ADD COLUMN use_epoch uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN use_changed_by uuid CHECK (use_changed_by <> membership_id),
    ADD COLUMN use_changed_at timestamptz,
    ADD CHECK ((use_changed_by IS NULL) = (use_changed_at IS NULL)),
    ADD FOREIGN KEY (tenant_id, use_changed_by) REFERENCES secpal.tenant_membership (tenant_id, id);

-- Only the server joins this candidate to the sealed, accepted manifest.
-- A person with temporarily suspended USER access can still lose a release.
CREATE FUNCTION secpal.qualification_use_candidate(employee uuid, qualification uuid)
RETURNS TABLE (request_id uuid, tenant_id uuid, actor_id uuid, account_id uuid, link_id uuid, period_id uuid,
    delete_at timestamptz, employer text, title text, revision text, use_epoch uuid, can_receive boolean,
    released_view uuid, allow_pdf boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.id, t.id, s.membership_id, m.account_id, r.link_id, r.period_id, r.delete_at, t.legal_name, q.title,
        encode(sha256(convert_to(jsonb_build_array(t.id, s.session_hash, s.membership_id, w.endpoint_id,
            home.establishment_id, q.id, q.evidence_version, r.id, r.link_id, r.period_id, r.membership_id,
            r.review_epoch, r.use_epoch, g.id)::text, 'UTF8')), 'hex'), r.use_epoch,
        m.state = 'active' AND u.state = 'active' AND p.personal_access AND p.personal_access_epoch = t.authority_epoch
            AND secpal.personal_employment_visible(p.starts_on, p.ends_before,
                secpal.business_date(t.business_time_zone, statement_timestamp())),
        g.view_id, coalesce(g.allow_pdf, false)
    FROM secpal.tenant t
    JOIN secpal.tenant_selection s ON s.tenant_id = t.id
        AND encode(s.session_hash, 'hex') = current_setting('secpal.session', true)
    JOIN secpal.work_session w ON w.session_hash = s.session_hash
    JOIN secpal.live_user_session staff ON staff.hash = s.session_hash
    JOIN secpal.live_user_session original ON original.hash = w.source_hash AND original.account_id = staff.account_id
        AND original.process_id = staff.process_id AND original.origin = staff.origin
    JOIN secpal.employee_home(t.id, secpal.business_date(t.business_time_zone, statement_timestamp()), employee) home ON true
    JOIN secpal.personal_document_request r ON (r.tenant_id, r.tenant_epoch, r.employee_id, r.qualification_id)
        = (t.id, t.authority_epoch, employee, qualification)
    JOIN secpal.employee_qualification q ON (q.tenant_id, q.id, q.evidence_version) = (t.id, qualification, r.evidence_version)
    JOIN secpal.employee_membership l ON (l.tenant_id, l.id) = (t.id, r.link_id) AND l.unlinked_at IS NULL
    JOIN secpal.employment_period p ON (p.tenant_id, p.id) = (t.id, r.period_id)
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id, m.tenant_epoch) = (t.id, r.membership_id, t.authority_epoch)
    JOIN secpal.live_user_identity u ON (u.account_id, u.authority_epoch) = (m.account_id, r.identity_epoch)
    LEFT JOIN secpal.personal_document_release g ON g.request_id = r.id
    WHERE t.id = secpal.tenant_context() AND s.membership_id <> m.id AND staff.account_id <> m.account_id
        AND secpal.work_endpoint_approved(s.session_hash, staff.process_id, staff.origin, w.endpoint_id, s.membership_id)
        AND secpal.has_tenant_hardware_proof(s.session_hash, staff.account_id, false)
        AND r.withdrawn_at IS NULL AND r.delete_at > statement_timestamp()
        AND q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL
        AND (SELECT bit_or(role.permissions) & (128 | 512 | 2048 | (1::bigint << 62))
            FROM secpal.tenant_assignment a
            JOIN secpal.tenant_role role ON (role.tenant_id, role.id) = (a.tenant_id, a.role_id)
            JOIN secpal.live_user_identity person ON (person.account_id, person.authority_epoch)
                = (staff.account_id, a.identity_epoch) AND person.state = 'active'
            WHERE (a.tenant_id, a.membership_id, a.tenant_epoch) = (t.id, s.membership_id, t.authority_epoch)
                AND (a.establishment_id IS NULL OR a.establishment_id = home.establishment_id)
                AND a.site_id IS NULL AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
                AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp())
                AND secpal.employment_assignment_active(a, secpal.business_date(t.business_time_zone, statement_timestamp()))
        ) = (128 | 512 | 2048 | (1::bigint << 62));
$$;

CREATE FUNCTION secpal.change_qualification_use(employee uuid, qualification uuid, expected text, accepted_view uuid,
    source_checked boolean, words boolean, pdf boolean, withdraw boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    target record;
BEGIN
    SELECT * INTO target FROM secpal.qualification_use_candidate(employee, qualification) c WHERE c.revision = expected;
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
REVOKE ALL ON FUNCTION secpal.qualification_use_candidate(uuid, uuid),
    secpal.change_qualification_use(uuid, uuid, text, uuid, boolean, boolean, boolean, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.qualification_use_candidate(uuid, uuid),
    secpal.change_qualification_use(uuid, uuid, text, uuid, boolean, boolean, boolean, boolean) TO secpal_runtime;
