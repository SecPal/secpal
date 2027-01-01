-- SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Earlier isolated fixtures have no attributable personnel case. Fail on such
-- rows rather than invent a qualification, requester or retention decision.
ALTER TABLE secpal.employee_qualification ADD UNIQUE (tenant_id, employee_id, id);
ALTER TABLE secpal.personal_document_request
    ADD COLUMN qualification_id uuid NOT NULL,
    ADD COLUMN evidence_version uuid NOT NULL,
    ADD COLUMN requested_by uuid NOT NULL CHECK (requested_by <> membership_id),
    ADD COLUMN requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN withdrawn_by uuid CHECK (withdrawn_by <> membership_id),
    ADD COLUMN withdrawn_at timestamptz,
    ADD CHECK ((withdrawn_by IS NULL) = (withdrawn_at IS NULL)),
    ADD FOREIGN KEY (tenant_id, employee_id, qualification_id)
        REFERENCES secpal.employee_qualification (tenant_id, employee_id, id),
    ADD FOREIGN KEY (tenant_id, requested_by) REFERENCES secpal.tenant_membership (tenant_id, id),
    ADD FOREIGN KEY (tenant_id, withdrawn_by) REFERENCES secpal.tenant_membership (tenant_id, id);
CREATE INDEX ON secpal.personal_document_request (tenant_id, qualification_id, requested_at DESC);

-- The personnel service checks hardware and scoped permissions under the
-- tenant lock. Derive the actor again from the live WORK transaction. Only
-- the opaque revision, current period and request metadata leave the server.
CREATE FUNCTION secpal.qualification_intakes(employee uuid)
RETURNS TABLE (tenant_id uuid, actor_id uuid, qualification_id uuid, evidence_version uuid,
    membership_id uuid, link_id uuid, period_id uuid, tenant_epoch uuid, identity_epoch uuid,
    revision text, request_id uuid, delete_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT t.id, s.membership_id, q.id, q.evidence_version, m.id, l.id, p.id, t.authority_epoch, u.authority_epoch,
        encode(sha256(convert_to(jsonb_build_array(t.id, t.authority_epoch, t.legal_name, s.membership_id,
            q.id, q.evidence_version, l.id, p.id, u.authority_epoch, last.id,
            last.withdrawn_at IS NULL AND last.delete_at > statement_timestamp())::text, 'UTF8')), 'hex'),
        CASE WHEN last.withdrawn_at IS NULL AND last.delete_at > statement_timestamp() THEN last.id END,
        CASE WHEN last.withdrawn_at IS NULL AND last.delete_at > statement_timestamp() THEN last.delete_at END
    FROM secpal.tenant t
    JOIN secpal.tenant_selection s ON s.tenant_id = t.id
        AND encode(s.session_hash, 'hex') = current_setting('secpal.session', true)
    JOIN secpal.employee_qualification q ON q.tenant_id = t.id AND q.employee_id = employee
    JOIN secpal.employee_membership l ON (l.tenant_id, l.employee_id) = (t.id, employee) AND l.unlinked_at IS NULL
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id, m.tenant_epoch) = (t.id, l.membership_id, t.authority_epoch)
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (t.id, employee)
    LEFT JOIN LATERAL (
        SELECT r.id, r.delete_at, r.withdrawn_at, r.requested_at FROM secpal.personal_document_request r
        WHERE (r.tenant_id, r.qualification_id, r.evidence_version, r.link_id, r.period_id, r.tenant_epoch, r.identity_epoch)
            = (t.id, q.id, q.evidence_version, l.id, p.id, t.authority_epoch, u.authority_epoch)
        ORDER BY r.requested_at DESC, r.id LIMIT 1
    ) last ON true
    WHERE t.id = secpal.tenant_context() AND s.membership_id <> m.id
        AND secpal.has_tenant_hardware_proof(s.session_hash,
            (SELECT staff.account_id FROM secpal.tenant_membership staff WHERE staff.id = s.membership_id), false)
        AND (last.id IS NULL OR last.requested_at < statement_timestamp())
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
        -- Withdrawal depends on the staff authority, not on the recipient
        -- being able to receive today. Never expose the state of a submission.
        AND ((last.withdrawn_at IS NULL AND last.delete_at > statement_timestamp()) OR (
            m.state = 'active' AND u.state = 'active'
            AND p.personal_access AND p.personal_access_epoch = t.authority_epoch
            -- A live, recovered USER listener for this installation and origin
            -- holds this two-int session lock. A flag on WORK is not sufficient.
            AND EXISTS (
                SELECT FROM pg_locks lease JOIN pg_stat_activity backend ON backend.pid = lease.pid
                WHERE lease.locktype = 'advisory' AND lease.granted AND lease.mode = 'ExclusiveLock'
                    AND lease.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                    AND lease.objsubid = 2 AND backend.usename = 'secpal_runtime'
                    AND lease.classid = hashtext('secpal.documents:' || t.installation_id::text)::oid
                    AND lease.objid = hashtext(u.origin)::oid
            )
        ))
        AND secpal.personal_employment_visible(p.starts_on, p.ends_before,
            secpal.business_date(t.business_time_zone, statement_timestamp()))
        AND q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL;
$$;

-- No direct runtime grants on the request or release tables. No caller-chosen
-- account, link, actor, purpose, identifier, or update to a deadline.
CREATE FUNCTION secpal.change_qualification_intake(employee uuid, qualification uuid, expected text,
    deadline timestamptz, withdraw uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    target record;
    changed uuid;
BEGIN
    SELECT * INTO target FROM secpal.qualification_intakes(employee) i
    WHERE i.qualification_id = qualification AND i.revision = expected;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF withdraw IS NULL AND target.request_id IS NULL AND isfinite(deadline) AND deadline > clock_timestamp() THEN
        INSERT INTO secpal.personal_document_request (tenant_id, employee_id, membership_id, link_id, period_id,
            tenant_epoch, identity_epoch, delete_at, qualification_id, evidence_version, requested_by)
        VALUES (target.tenant_id, employee, target.membership_id, target.link_id, target.period_id,
            target.tenant_epoch, target.identity_epoch, deadline, qualification, target.evidence_version, target.actor_id)
        RETURNING id INTO changed;
    ELSIF deadline IS NULL AND withdraw = target.request_id THEN
        UPDATE secpal.personal_document_request SET withdrawn_by = target.actor_id, withdrawn_at = statement_timestamp()
        WHERE id = withdraw AND withdrawn_at IS NULL RETURNING id INTO changed;
    END IF;
    RETURN changed;
END;
$$;
REVOKE ALL ON FUNCTION secpal.qualification_intakes(uuid),
    secpal.change_qualification_intake(uuid, uuid, text, timestamptz, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.qualification_intakes(uuid),
    secpal.change_qualification_intake(uuid, uuid, text, timestamptz, uuid) TO secpal_runtime;

-- One USER predicate for listing, processing, review and separately released use.
DROP FUNCTION secpal.personal_document_authority(bytea, uuid, text, uuid, uuid);
DROP FUNCTION secpal.personal_document_use(bytea, uuid, text, uuid, uuid[]);
DROP FUNCTION secpal.personal_document_requests(bytea, uuid, text, uuid, uuid);

CREATE FUNCTION secpal.personal_document_requests(session_key bytea, process uuid, site text,
    owner_id uuid, requested uuid)
RETURNS TABLE (id uuid, tenant_id uuid, link_id uuid, period_id uuid, delete_at timestamptz,
    employer text, title text, review_epoch uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.id, r.tenant_id, r.link_id, r.period_id, r.delete_at, t.legal_name, q.title, r.review_epoch
    FROM secpal.personal_document_request r
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (r.tenant_id, r.tenant_epoch)
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (r.tenant_id, r.membership_id)
    JOIN secpal.user_identity u ON (u.account_id, u.authority_epoch) = (m.account_id, r.identity_epoch)
    JOIN secpal.employee_qualification q ON (q.tenant_id, q.id, q.evidence_version)
        = (r.tenant_id, r.qualification_id, r.evidence_version)
    WHERE m.account_id = owner_id AND (requested IS NULL OR r.id = requested)
        AND r.withdrawn_at IS NULL AND r.delete_at > statement_timestamp()
        AND q.evidence_reference IS NULL AND q.verified_at IS NULL AND q.invalidated_at IS NULL
        AND secpal.personal_document_access(session_key, process, site, owner_id, r.tenant_id, r.link_id, r.period_id)
    ORDER BY r.delete_at, r.id;
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_requests(bytea, uuid, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_requests(bytea, uuid, text, uuid, uuid) TO secpal_runtime;

-- A client receiving words can also search and copy them. Never deliver that
-- layer with a lesser grant. Serialize revocation with the final bounded write.
CREATE FUNCTION secpal.personal_document_use(session_key bytea, process uuid, site text,
    owner_id uuid, requested uuid[])
RETURNS TABLE (id uuid, tenant_id uuid, link_id uuid, period_id uuid, delete_at timestamptz, employer text,
    view_id uuid, release_id uuid, allow_pdf boolean, title text)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT a.id, a.tenant_id, a.link_id, a.period_id, a.delete_at, a.employer,
        g.view_id, g.id, g.allow_pdf, a.title
    FROM unnest(requested) q(request_id)
    CROSS JOIN LATERAL secpal.personal_document_requests(session_key, process, site, owner_id, q.request_id) a
    JOIN secpal.personal_document_request r ON r.id = a.id
    JOIN secpal.personal_document_release g ON g.request_id = a.id
    JOIN secpal.identity_session s ON s.hash = session_key AND s.account_id = owner_id
    WHERE cardinality(requested) BETWEEN 1 AND 16 AND q.request_id = a.id
        AND g.source_permits_use AND g.allow_text AND g.allow_search AND g.allow_copy
    ORDER BY a.id FOR SHARE OF g, r, s;
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_use(bytea, uuid, text, uuid, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_use(bytea, uuid, text, uuid, uuid[]) TO secpal_runtime;
