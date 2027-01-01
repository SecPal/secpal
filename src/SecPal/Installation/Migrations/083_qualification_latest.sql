-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Preserve the authority, revision and complete employee lookup from 082.
-- Resolve the latest request as a set, not a correlated scan per qualification:
-- with statistics from a single request PostgreSQL can repeatedly read the
-- entire tenant through the membership index, even with an ordered index.
CREATE OR REPLACE FUNCTION secpal.qualification_intakes(employee uuid, after_id uuid DEFAULT NULL, requested uuid DEFAULT NULL)
RETURNS TABLE (tenant_id uuid, actor_id uuid, qualification_id uuid, evidence_version uuid,
    membership_id uuid, link_id uuid, period_id uuid, tenant_epoch uuid, identity_epoch uuid,
    revision text, request_id uuid, delete_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH context AS MATERIALIZED (
        -- The live listener is needed for issuance, not for withdrawal.
        SELECT t.id AS tenant_id, t.legal_name, t.authority_epoch AS tenant_epoch, s.membership_id AS actor_id,
            m.id AS membership_id, l.id AS link_id, p.id AS period_id, u.authority_epoch AS identity_epoch,
            m.state = 'active' AND u.state = 'active' AND p.personal_access AND p.personal_access_epoch = t.authority_epoch
                AND EXISTS (
                    SELECT FROM pg_locks lease JOIN pg_stat_activity backend ON backend.pid = lease.pid
                    WHERE lease.locktype = 'advisory' AND lease.granted AND lease.mode = 'ExclusiveLock'
                        AND lease.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                        AND lease.objsubid = 2 AND backend.usename = 'secpal_runtime'
                        AND lease.classid = hashtext('secpal.documents:' || t.installation_id::text)::oid
                        AND lease.objid = hashtext(u.origin)::oid
                ) AS can_issue
        FROM secpal.tenant t
        JOIN secpal.tenant_selection s ON s.tenant_id = t.id
            AND encode(s.session_hash, 'hex') = current_setting('secpal.session', true)
        JOIN secpal.employee_membership l ON (l.tenant_id, l.employee_id) = (t.id, employee) AND l.unlinked_at IS NULL
        JOIN secpal.tenant_membership m ON (m.tenant_id, m.id, m.tenant_epoch) = (t.id, l.membership_id, t.authority_epoch)
        JOIN secpal.live_user_identity u ON u.account_id = m.account_id
        JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (t.id, employee)
        WHERE t.id = secpal.tenant_context() AND s.membership_id <> m.id
            AND secpal.has_tenant_hardware_proof(s.session_hash,
                (SELECT staff.account_id FROM secpal.tenant_membership staff WHERE staff.id = s.membership_id), false)
            -- No new SECURITY DEFINER path from mere tenant selection. Check the
            -- same four permissions at the employee's actual unit (never a site).
            AND (SELECT bit_or(role.permissions) & (128 | 512 | 2048 | 4096)
                FROM secpal.tenant_assignment a
                JOIN secpal.tenant_role role ON (role.tenant_id, role.id) = (a.tenant_id, a.role_id)
                JOIN secpal.tenant_membership staff ON (staff.tenant_id, staff.id) = (a.tenant_id, a.membership_id)
                JOIN secpal.live_user_identity person ON (person.account_id, person.authority_epoch)
                    = (staff.account_id, a.identity_epoch)
                JOIN secpal.employee_home(t.id, secpal.business_date(t.business_time_zone, statement_timestamp()), employee)
                    home ON a.establishment_id IS NULL OR a.establishment_id = home.establishment_id
                WHERE (a.tenant_id, a.membership_id, a.tenant_epoch) = (t.id, s.membership_id, t.authority_epoch)
                    AND a.site_id IS NULL AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
                    AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp())
                    AND secpal.employment_assignment_active(a, secpal.business_date(t.business_time_zone, statement_timestamp()))
            ) = (128 | 512 | 2048 | 4096)
            AND secpal.personal_employment_visible(p.starts_on, p.ends_before,
                secpal.business_date(t.business_time_zone, statement_timestamp()))
    ), selected AS (
        SELECT r.qualification_id FROM secpal.personal_document_request r
        WHERE r.tenant_id = secpal.tenant_context() AND r.employee_id = employee AND r.id = requested
    ), candidates AS (
        -- The live link is unique and employment periods cannot overlap.
        -- Put a marker (null request) before the history of each eligible
        -- qualification. Never pair all qualifications with all requests,
        -- even when the planner expects a single history row.
        SELECT q.id, q.evidence_version, NULL::uuid AS request_id, NULL::timestamptz AS requested_at,
            NULL::timestamptz AS withdrawn_at, NULL::timestamptz AS delete_at
        FROM context c
        JOIN secpal.employee_qualification q ON q.tenant_id = c.tenant_id AND q.employee_id = employee
        WHERE q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL
            AND (after_id IS NULL OR q.id > after_id)
            AND (requested IS NULL OR q.id = (SELECT qualification_id FROM selected))
        UNION ALL
        SELECT r.qualification_id, r.evidence_version, r.id, r.requested_at, r.withdrawn_at, r.delete_at
        FROM context c
        JOIN secpal.personal_document_request r
            ON (r.tenant_id, r.membership_id, r.link_id, r.period_id, r.tenant_epoch, r.identity_epoch)
                = (c.tenant_id, c.membership_id, c.link_id, c.period_id, c.tenant_epoch, c.identity_epoch)
        WHERE (after_id IS NULL OR r.qualification_id > after_id)
            AND (requested IS NULL OR r.qualification_id = (SELECT qualification_id FROM selected))
    ), ranked AS (
        -- requested_at is NOT NULL on real requests. The row immediately
        -- after the marker is the latest, even if withdrawn or expired.
        SELECT id, evidence_version, request_id IS NULL AS eligible,
            lead(request_id) OVER history AS latest_id, lead(requested_at) OVER history AS requested_at,
            lead(withdrawn_at) OVER history AS withdrawn_at, lead(delete_at) OVER history AS delete_at
        FROM candidates
        WINDOW history AS (PARTITION BY id, evidence_version ORDER BY requested_at DESC NULLS FIRST, request_id)
    )
    SELECT c.tenant_id, c.actor_id, q.id, q.evidence_version, c.membership_id, c.link_id, c.period_id, c.tenant_epoch, c.identity_epoch,
        encode(sha256(convert_to(jsonb_build_array(c.tenant_id, c.tenant_epoch, c.legal_name, c.actor_id,
            q.id, q.evidence_version, c.link_id, c.period_id, c.identity_epoch, q.latest_id,
            q.withdrawn_at IS NULL AND q.delete_at > statement_timestamp())::text, 'UTF8')), 'hex'),
        CASE WHEN q.withdrawn_at IS NULL AND q.delete_at > statement_timestamp() THEN q.latest_id END,
        CASE WHEN q.withdrawn_at IS NULL AND q.delete_at > statement_timestamp() THEN q.delete_at END
    FROM context c CROSS JOIN ranked q
    WHERE q.eligible AND (q.latest_id IS NULL OR q.requested_at < statement_timestamp())
        -- An ID narrows the lookup, never substitutes for the current live request.
        AND ((q.withdrawn_at IS NULL AND q.delete_at > statement_timestamp()
                AND (requested IS NULL OR q.latest_id = requested))
            OR (requested IS NULL AND c.can_issue))
    ORDER BY q.id
    LIMIT CASE WHEN after_id IS NOT NULL THEN 26 END;
$$;
