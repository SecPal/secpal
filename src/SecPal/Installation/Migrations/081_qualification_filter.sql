-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Keep discovery, detail and change on the same live predicate. The two
-- argument detail/change calls still select one exact request (080).
DROP FUNCTION secpal.qualification_use_cases(uuid, uuid);
CREATE FUNCTION secpal.qualification_use_cases(requested uuid, after_id uuid, personnel_reference text DEFAULT NULL)
RETURNS TABLE (request_id uuid, tenant_id uuid, actor_id uuid, account_id uuid, link_id uuid, period_id uuid,
    delete_at timestamptz, employer text, title text, revision text, use_epoch uuid, can_receive boolean,
    released_view uuid, allow_pdf boolean, employee_id uuid, qualification_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    -- Resolve the live staff session and its assignments once per statement,
    -- not once per candidate. Combine permissions only at the actual home.
    WITH staff AS MATERIALIZED (
        SELECT t.id AS tenant_id, t.legal_name, t.authority_epoch, s.membership_id, s.session_hash,
            w.endpoint_id, login.account_id, secpal.business_date(t.business_time_zone, statement_timestamp()) AS today
        FROM secpal.tenant t
        JOIN secpal.tenant_selection s ON s.tenant_id = t.id
            AND encode(s.session_hash, 'hex') = current_setting('secpal.session', true)
        JOIN secpal.work_session w ON w.session_hash = s.session_hash
        JOIN secpal.live_user_session login ON login.hash = s.session_hash
        JOIN secpal.live_user_session original ON original.hash = w.source_hash AND original.account_id = login.account_id
            AND original.process_id = login.process_id AND original.origin = login.origin
        WHERE t.id = secpal.tenant_context()
            AND secpal.work_endpoint_approved(s.session_hash, login.process_id, login.origin, w.endpoint_id, s.membership_id)
            AND secpal.has_tenant_hardware_proof(s.session_hash, login.account_id, false)
    ), rights AS MATERIALIZED (
        SELECT a.establishment_id, role.permissions
        FROM staff s JOIN secpal.tenant_assignment a ON (a.tenant_id, a.membership_id, a.tenant_epoch)
            = (s.tenant_id, s.membership_id, s.authority_epoch)
        JOIN secpal.tenant_role role ON (role.tenant_id, role.id) = (a.tenant_id, a.role_id)
        JOIN secpal.live_user_identity person ON (person.account_id, person.authority_epoch)
            = (s.account_id, a.identity_epoch) AND person.state = 'active'
        WHERE a.site_id IS NULL AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
            AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp())
            AND secpal.employment_assignment_active(a, s.today)
    ), eligible AS MATERIALIZED (
        SELECT h.employee_id, h.establishment_id
        FROM staff s JOIN secpal.employee_home(s.tenant_id, s.today,
            (SELECT x.employee_id FROM secpal.personal_document_request x
                WHERE x.tenant_id = s.tenant_id AND x.id = requested)) h ON true
        JOIN secpal.employee e ON (e.tenant_id, e.id) = (s.tenant_id, h.employee_id)
        WHERE (personnel_reference IS NULL OR lower(e.reference) = lower(personnel_reference))
            AND (SELECT bit_or(permissions) & (128 | 512 | 2048 | (1::bigint << 62)) FROM rights
                WHERE establishment_id IS NULL OR establishment_id = h.establishment_id)
                = (128 | 512 | 2048 | (1::bigint << 62))
    )
    SELECT r.id, s.tenant_id, s.membership_id, m.account_id, r.link_id, r.period_id, r.delete_at, s.legal_name, q.title,
        encode(sha256(convert_to(jsonb_build_array(s.tenant_id, s.session_hash, s.membership_id, s.endpoint_id,
            home.establishment_id, q.id, q.evidence_version, r.id, r.link_id, r.period_id, r.membership_id,
            r.review_epoch, r.use_epoch, g.id)::text, 'UTF8')), 'hex'), r.use_epoch,
        access.can_receive, g.view_id, coalesce(g.allow_pdf, false), r.employee_id, r.qualification_id
    FROM staff s
    JOIN secpal.personal_document_request r ON (r.tenant_id, r.tenant_epoch) = (s.tenant_id, s.authority_epoch)
    JOIN eligible home ON home.employee_id = r.employee_id
    JOIN secpal.employee_qualification q ON (q.tenant_id, q.id, q.evidence_version) = (s.tenant_id, r.qualification_id, r.evidence_version)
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
        AND q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL
        AND EXISTS (SELECT FROM eligible)
    ORDER BY r.id
    LIMIT 26;
$$;

REVOKE ALL ON FUNCTION secpal.qualification_use_cases(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.qualification_use_cases(uuid, uuid, text) TO secpal_runtime;
