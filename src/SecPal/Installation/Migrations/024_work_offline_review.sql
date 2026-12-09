-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 1099511627775);

ALTER TABLE secpal.guard_entry ADD COLUMN offline_review text
    CHECK (offline_review IN ('withheld', 'clarification', 'accepted', 'declined')
        AND recipient_membership IS NULL AND matter_id IS NULL OR offline_review IS NULL);
CREATE INDEX guard_offline_review_site ON secpal.guard_entry (tenant_id, site_id, last_received DESC, id)
    WHERE offline_review IS NOT NULL;
ALTER TABLE secpal.guard_evidence DROP CONSTRAINT guard_evidence_kind_check,
    ADD CHECK (kind IN ('recorded', 'corrected', 'supplemented', 'cancelled', 'flagged', 'closed', 'reopened', 'held',
        'released', 'offline-clarification', 'offline-accepted', 'offline-declined'));

-- Derive the exact live assignment basis for the short custody window.
-- A newly assigned grant cannot revive a window issued under the old grant.
CREATE FUNCTION secpal.guard_offline_reviewer_revision(organization uuid, site uuid, member uuid)
RETURNS bytea LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN bit_or(role.permissions) & 584132591616 = 584132591616
        THEN sha256(convert_to(string_agg(assignment.id::text || ':' || (role.permissions & 584132591616)::text,
            ',' ORDER BY assignment.id), 'UTF8')) END
    FROM secpal.tenant t
    JOIN secpal.tenant_membership reviewer ON (reviewer.tenant_id, reviewer.id, reviewer.tenant_epoch) =
        (t.id, member, t.authority_epoch) AND reviewer.state = 'active'
    JOIN secpal.live_user_identity identity ON identity.account_id = reviewer.account_id AND identity.state = 'active'
    JOIN secpal.tenant_assignment assignment ON
        (assignment.tenant_id, assignment.scope_tenant_id, assignment.membership_id,
            assignment.tenant_epoch, assignment.identity_epoch) = (t.id, t.id, reviewer.id, t.authority_epoch, identity.authority_epoch)
    JOIN secpal.tenant_role role ON (role.tenant_id, role.id) = (assignment.tenant_id, assignment.role_id)
    CROSS JOIN LATERAL (SELECT secpal.business_date(t.business_time_zone, statement_timestamp()) AS today) civil
    WHERE t.id = organization AND assignment.revoked_at IS NULL AND (role.permissions & 584132591616) <> 0
        AND assignment.valid_from <= statement_timestamp()
        AND (assignment.valid_until IS NULL OR assignment.valid_until > statement_timestamp())
        AND secpal.employment_assignment_active(assignment, civil.today)
        AND (assignment.site_id = site OR (assignment.site_id IS NULL AND (assignment.establishment_id IS NULL OR EXISTS (
            SELECT FROM secpal.site_establishment boundary
            WHERE (boundary.tenant_id, boundary.site_id, boundary.establishment_id) = (t.id, site, assignment.establishment_id)
                AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
                AND boundary.starts_on <= civil.today AND (boundary.ends_before IS NULL OR boundary.ends_before > civil.today)
        ))));
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_reviewer_revision(uuid, uuid, uuid) FROM PUBLIC;

CREATE UNLOGGED TABLE secpal.guard_offline_custody_approval (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    admission_id uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    site_policy_id uuid NOT NULL,
    reviewer uuid NOT NULL,
    reviewer_generation uuid NOT NULL,
    reviewer_revision bytea NOT NULL CHECK (octet_length(reviewer_revision) = 32),
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (tenant_id, site_id, endpoint_id),
    FOREIGN KEY (installation_id, endpoint_id) REFERENCES secpal.work_endpoint(installation_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id),
    FOREIGN KEY (installation_id, tenant_id, reviewer) REFERENCES secpal.tenant_membership(installation_id, tenant_id, id)
);
ALTER TABLE secpal.guard_offline_custody_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_offline_custody_approval FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.guard_offline_custody_approval FROM PUBLIC, secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.guard_offline_custody_approval TO secpal_backup;
CREATE POLICY guard_offline_custody_approval_migration ON secpal.guard_offline_custody_approval TO secpal_migration USING (true);
CREATE POLICY guard_offline_custody_approval_backup ON secpal.guard_offline_custody_approval FOR SELECT TO secpal_backup USING (true);

CREATE FUNCTION secpal.approve_guard_offline_custody(site uuid, endpoint uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE approval uuid;
BEGIN
    IF secpal.guard_tenant() IS NULL OR site::text IS DISTINCT FROM current_setting('secpal.guard_offline_review_site', true)
    THEN RETURN NULL; END IF;
    DELETE FROM secpal.guard_offline_custody_approval
    WHERE tenant_id = secpal.guard_tenant() AND approved_at + interval '15 minutes' <= statement_timestamp();
    INSERT INTO secpal.guard_offline_custody_approval
        (installation_id, tenant_id, site_id, endpoint_id, admission_id, tenant_epoch, site_policy_id, reviewer, reviewer_generation, reviewer_revision)
    SELECT prior.installation_id, prior.tenant_id, prior.site_id, prior.endpoint_id, admission.authority,
        t.authority_epoch, prior.policy_id, member.id, identity.generation, scope.revision
    FROM secpal.work_offline_site_approval prior
    JOIN secpal.guard_logbook_admission admission ON admission.tenant_id = prior.tenant_id
    JOIN secpal.tenant t ON t.id = prior.tenant_id
    JOIN secpal.tenant_membership member ON (member.tenant_id, member.id, member.tenant_epoch) =
        (t.id, secpal.guard_membership(), t.authority_epoch) AND member.state = 'active'
    JOIN secpal.live_user_identity identity ON identity.account_id = member.account_id AND identity.state = 'active'
    CROSS JOIN LATERAL (SELECT secpal.guard_offline_reviewer_revision(t.id, site, member.id) AS revision) scope
    JOIN secpal.work_endpoint device ON (device.installation_id, device.id) = (prior.installation_id, prior.endpoint_id)
    WHERE (prior.tenant_id, prior.site_id, prior.endpoint_id) = (secpal.guard_tenant(), site, endpoint) AND scope.revision IS NOT NULL
        AND (prior.seconds = 0 OR prior.tenant_epoch <> t.authority_epoch OR device.revoked_at IS NOT NULL
            OR device.evidence_expires_at <= statement_timestamp()
            OR NOT EXISTS (SELECT FROM secpal.work_endpoint_live WHERE endpoint_id = device.id))
    ON CONFLICT (tenant_id, site_id, endpoint_id) DO UPDATE SET id = excluded.id, reviewer = excluded.reviewer,
        reviewer_generation = excluded.reviewer_generation, reviewer_revision = excluded.reviewer_revision,
        tenant_epoch = excluded.tenant_epoch, site_policy_id = excluded.site_policy_id,
        admission_id = excluded.admission_id, approved_at = excluded.approved_at
    RETURNING id INTO approval;
    RETURN approval;
END;
$$;

CREATE FUNCTION secpal.guard_offline_recovery(expected_origin text, certificate_digest bytea, organization uuid, site uuid)
RETURNS TABLE (installation_id uuid, endpoint_id uuid, tenant_id uuid, site_id uuid, policy_id uuid,
    admission_id uuid, issued_at timestamptz, expires_at timestamptz, site_name text, business_zone text,
    recovery_id uuid, reviewer_id uuid, approved_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.installation_id, e.id, t.id, s.id, history.policy_id, admission.authority,
        statement_timestamp(), approved.approved_at + interval '15 minutes', s.name, t.business_time_zone,
        approved.id, approved.reviewer, approved.approved_at
    FROM secpal.guard_offline_custody_approval approved
    JOIN secpal.work_endpoint e ON (e.installation_id, e.id) = (approved.installation_id, approved.endpoint_id)
    JOIN secpal.work_offline_site_approval history
        ON (history.tenant_id, history.site_id, history.endpoint_id, history.policy_id) =
            (approved.tenant_id, approved.site_id, e.id, approved.site_policy_id)
    JOIN secpal.tenant t ON (t.installation_id, t.id) = (approved.installation_id, approved.tenant_id)
        AND t.authority_epoch = approved.tenant_epoch
    JOIN secpal.tenant_continuity continuity ON continuity.tenant_id = t.id
    JOIN secpal.live_installation_identity live ON live.id = t.installation_id AND live.origin = expected_origin
    JOIN secpal.guard_logbook_admission admission ON (admission.tenant_id, admission.authority) = (t.id, approved.admission_id)
    JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, approved.site_id)
    JOIN secpal.tenant_membership reviewer ON (reviewer.tenant_id, reviewer.id, reviewer.tenant_epoch) =
        (t.id, approved.reviewer, t.authority_epoch) AND reviewer.state = 'active'
    JOIN secpal.live_user_identity identity ON identity.account_id = reviewer.account_id AND identity.state = 'active'
        AND identity.generation = approved.reviewer_generation
    WHERE e.certificate_hash = certificate_digest AND (t.id, s.id) = (organization, site)
        AND s.deactivated_at IS NULL AND approved.approved_at + interval '15 minutes' > statement_timestamp() AND NOT pg_is_in_recovery()
        AND approved.reviewer_revision = secpal.guard_offline_reviewer_revision(t.id, s.id, reviewer.id)
    ORDER BY approved.approved_at DESC, approved.id LIMIT 1;
$$;
REVOKE ALL ON FUNCTION secpal.approve_guard_offline_custody(uuid, uuid), secpal.guard_offline_recovery(text, bytea, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.approve_guard_offline_custody(uuid, uuid), secpal.guard_offline_recovery(text, bytea, uuid, uuid) TO secpal_runtime;

-- A verified capture can enter custody from an endpoint still approved for
-- the original site. This context does not grant ordinary guard access.
CREATE FUNCTION secpal.work_offline_custody()
RETURNS TABLE (tenant_id uuid, site_id uuid, membership_id uuid, endpoint_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH settings AS (
        SELECT current_setting('secpal.offline_origin', true) AS origin,
            CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
                THEN decode(current_setting('secpal.offline_certificate', true), 'hex') END AS certificate,
            nullif(current_setting('secpal.offline_custody_recovery', true), '') AS recovery
    ), approved AS (
        SELECT s.tenant_id, s.site_id, s.endpoint_id, s.policy_id
        FROM settings JOIN LATERAL secpal.work_offline_site(settings.origin, settings.certificate) s ON settings.recovery IS NULL
        UNION ALL
        SELECT s.tenant_id, s.site_id, s.endpoint_id, s.policy_id
        FROM settings
        JOIN secpal.guard_offline_custody_approval lease ON lease.id::text = settings.recovery
        JOIN LATERAL secpal.guard_offline_recovery(settings.origin, settings.certificate, lease.tenant_id, lease.site_id) s
            ON s.recovery_id = lease.id
    )
    SELECT approved.tenant_id, approved.site_id, member.id, approved.endpoint_id
    FROM approved
    JOIN secpal.tenant_membership member ON member.tenant_id = approved.tenant_id
        AND member.id::text = current_setting('secpal.offline_custodian_author', true)
    WHERE approved.policy_id::text = current_setting('secpal.offline_policy', true)
        AND approved.site_id::text = current_setting('secpal.offline_custody_site', true)
        AND secpal.tenant_context() IS NULL;
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_custody() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_custody() TO secpal_runtime;

CREATE POLICY guard_book_offline_custody ON secpal.guard_book FOR SELECT TO secpal_runtime USING (
    (tenant_id, site_id) IN (SELECT c.tenant_id, c.site_id FROM secpal.work_offline_custody() c));
CREATE POLICY guard_category_offline_custody ON secpal.guard_category FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE c.tenant_id = guard_category.tenant_id
        AND (guard_category.site_id IS NULL OR c.site_id = guard_category.site_id)));
CREATE POLICY guard_template_offline_custody ON secpal.guard_template FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE c.tenant_id = guard_template.tenant_id
        AND (guard_template.site_id IS NULL OR c.site_id = guard_template.site_id)));
CREATE POLICY guard_entry_offline_custody ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    offline_review = 'withheld' AND recipient_membership IS NULL AND matter_id IS NULL
    AND (tenant_id, site_id, creator_membership) IN (SELECT c.tenant_id, c.site_id, c.membership_id FROM secpal.work_offline_custody() c));
CREATE POLICY guard_evidence_offline_custody ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    recipient_membership IS NULL AND position = 1 AND kind = 'recorded' AND document->>0 = 'secpal-guard-evidence-v3'
    AND document->24->>'withholdingReason' IN ('authority-changed', 'expired', 'capture-time', 'logbook-changed')
    AND EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE c.tenant_id = guard_evidence.tenant_id
        AND c.site_id = guard_evidence.site_id AND c.membership_id::text = guard_evidence.document->>9
        AND c.endpoint_id::text = guard_evidence.document->>10));
CREATE POLICY guard_request_offline_custody ON secpal.guard_request FOR INSERT TO secpal_runtime WITH CHECK (
    (tenant_id, site_id, membership_id) IN (SELECT c.tenant_id, c.site_id, c.membership_id FROM secpal.work_offline_custody() c));

CREATE FUNCTION secpal.guard_offline_receipt(request uuid)
RETURNS TABLE (site_id uuid, entry_id uuid, event_id uuid, nonce bytea, fingerprint bytea, review text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.site_id, r.entry_id, r.event_id, r.nonce, r.fingerprint, e.offline_review
    FROM secpal.work_offline_custody() c
    JOIN secpal.guard_request r ON (r.tenant_id, r.site_id, r.membership_id) = (c.tenant_id, c.site_id, c.membership_id)
    JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id) = (r.tenant_id, r.site_id, r.entry_id)
    JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
    WHERE r.request_id = request AND r.event_id = first.id AND first.document->>10 = c.endpoint_id::text
        AND first.document->>0 = 'secpal-guard-evidence-v3';
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_receipt(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_offline_receipt(uuid) TO secpal_runtime;

-- Only the qualified WORK review handlers set the transaction-local review
-- site after checking scope and a fresh tenant hardware proof.
CREATE FUNCTION secpal.guard_offline_visible(organization uuid, site uuid, entry uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM secpal.guard_entry e
        WHERE (e.tenant_id, e.site_id, e.id) = (organization, site, entry)
            AND (organization = secpal.guard_tenant()
                    AND (e.recipient_membership IS NULL OR e.recipient_membership = secpal.guard_membership())
                    AND (e.offline_review IS NULL OR e.offline_review = 'accepted'
                        OR site::text = current_setting('secpal.guard_offline_review_site', true))
                OR (e.offline_review IS NULL OR e.offline_review = 'accepted') AND e.recipient_membership IS NULL
                    AND (organization, site) IN (SELECT c.tenant_id, c.site_id FROM secpal.work_offline_context() c)));
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_visible(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_offline_visible(uuid, uuid, uuid) TO secpal_runtime;

CREATE POLICY guard_entry_disposition_visibility ON secpal.guard_entry AS RESTRICTIVE FOR SELECT TO secpal_runtime
    USING (secpal.guard_offline_visible(tenant_id, site_id, id));
CREATE POLICY guard_entry_disposition_update ON secpal.guard_entry AS RESTRICTIVE FOR UPDATE TO secpal_runtime
    USING (secpal.guard_offline_visible(tenant_id, site_id, id)) WITH CHECK (true);
CREATE POLICY guard_evidence_disposition_visibility ON secpal.guard_evidence AS RESTRICTIVE FOR SELECT TO secpal_runtime
    USING (secpal.guard_offline_visible(tenant_id, site_id, entry_id));
CREATE POLICY guard_request_disposition_visibility ON secpal.guard_request AS RESTRICTIVE FOR SELECT TO secpal_runtime
    USING (secpal.guard_offline_visible(tenant_id, site_id, entry_id));
GRANT UPDATE (offline_review) ON secpal.guard_entry TO secpal_runtime;
CREATE FUNCTION secpal.guard_offline_review_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.offline_review IS DISTINCT FROM OLD.offline_review AND (
        OLD.offline_review IS NULL OR OLD.offline_review NOT IN ('withheld', 'clarification')
        OR NEW.offline_review IS NULL OR NEW.offline_review NOT IN ('clarification', 'accepted', 'declined')
        OR (NEW.tenant_id = secpal.guard_tenant()
            AND NEW.site_id::text = current_setting('secpal.guard_offline_review_site', true)) IS DISTINCT FROM true
        OR NOT EXISTS (SELECT FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id, v.id) = (NEW.tenant_id, NEW.site_id, NEW.id, NEW.last_event)
                AND v.kind = 'offline-' || NEW.offline_review AND v.document->>9 = secpal.guard_membership()::text)
    ) THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_offline_review_transition BEFORE UPDATE OF offline_review ON secpal.guard_entry
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_offline_review_transition();

CREATE FUNCTION secpal.guard_offline_evidence_transition()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE state text;
DECLARE author text;
BEGIN
    SELECT e.offline_review INTO state FROM secpal.guard_entry e
        WHERE (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id);
    IF NEW.position = 1 THEN
        IF (state IS NOT DISTINCT FROM 'withheld') IS DISTINCT FROM
            (NEW.document->>0 = 'secpal-guard-evidence-v3' AND NEW.document->24->>'withholdingReason' IS NOT NULL)
            OR state IS NOT NULL AND state <> 'withheld'
        THEN RAISE check_violation; END IF;
    ELSIF NEW.kind IN ('offline-clarification', 'offline-accepted', 'offline-declined') THEN
        SELECT v.document->>8 INTO author FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id, v.position) = (NEW.tenant_id, NEW.site_id, NEW.entry_id, 1);
        IF state IS NULL OR state NOT IN ('withheld', 'clarification') OR NEW.kind = 'offline-' || state
            OR NEW.document->>8 IS NOT DISTINCT FROM author OR NEW.document->>0 IS DISTINCT FROM 'secpal-guard-evidence-v1'
            OR NEW.document->>11 IS DISTINCT FROM 'synthetic-browser-work' OR NEW.document->>20 IS NULL
            OR NEW.document->21 IS DISTINCT FROM 'null'::jsonb
            OR (NEW.tenant_id = secpal.guard_tenant()
                AND NEW.site_id::text = current_setting('secpal.guard_offline_review_site', true)
                AND NEW.document->>9 = secpal.guard_membership()::text) IS DISTINCT FROM true
        THEN RAISE insufficient_privilege; END IF;
    ELSIF state IN ('withheld', 'clarification', 'declined') THEN
        RAISE insufficient_privilege;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_offline_evidence_transition BEFORE INSERT ON secpal.guard_evidence
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_offline_evidence_transition();
REVOKE ALL ON FUNCTION secpal.guard_offline_review_transition(), secpal.guard_offline_evidence_transition() FROM PUBLIC;

ALTER FUNCTION secpal.guard_projection_inconsistent(uuid) RENAME TO guard_attachment_projection_inconsistent;
REVOKE ALL ON FUNCTION secpal.guard_attachment_projection_inconsistent(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_projection_inconsistent(organization uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.guard_attachment_projection_inconsistent(organization) OR EXISTS (
        SELECT FROM secpal.guard_entry e
        JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
        LEFT JOIN LATERAL (SELECT substring(v.kind FROM 9) AS review FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
                AND v.kind IN ('offline-clarification', 'offline-accepted', 'offline-declined')
            ORDER BY v.position DESC LIMIT 1) last ON true
        WHERE e.tenant_id = organization AND (e.offline_review IS DISTINCT FROM CASE
            WHEN first.document->24->>'withholdingReason' IS NOT NULL THEN coalesce(last.review, 'withheld') END
            OR last.review IS NOT NULL AND first.document->24->>'withholdingReason' IS NULL));
$$;
REVOKE ALL ON FUNCTION secpal.guard_projection_inconsistent(uuid) FROM PUBLIC, secpal_runtime;
GRANT EXECUTE ON FUNCTION secpal.guard_projection_inconsistent(uuid) TO secpal_backup;

-- Projection is checked before selecting retention candidates. The independent
-- verifier also reconstructs the unresolved state directly from evidence.
CREATE OR REPLACE FUNCTION secpal.guard_purge(organization uuid, batch integer)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE decision timestamptz := statement_timestamp();
DECLARE authority jsonb;
DECLARE result jsonb;
BEGIN
    IF batch IS NULL OR batch NOT BETWEEN 1 AND 1000 THEN RAISE invalid_parameter_value; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(organization), 'hex'), 0));
    authority := secpal.guard_custody_authority(organization);
    IF authority IS NULL THEN
        RAISE insufficient_privilege USING MESSAGE = 'Guard logbook reconciliation required';
    END IF;
    IF secpal.guard_projection_inconsistent(organization) THEN
        RAISE integrity_constraint_violation USING MESSAGE = 'Guard projection differs from its evidence';
    END IF;

    WITH facts AS MATERIALIZED (
            SELECT first.site_id, first.entry_id AS id,
                coalesce((first.document->>18)::uuid, first.entry_id) AS cohort,
                (first.document->>15)::uuid AS category_id, recent.received_at,
                (hold.kind IS NOT DISTINCT FROM 'held' OR e.offline_review IN ('withheld', 'clarification')) IS TRUE AS held
            FROM secpal.guard_evidence first
            JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id) = (first.tenant_id, first.site_id, first.entry_id)
            JOIN LATERAL (SELECT v.received_at FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (first.tenant_id, first.site_id, first.entry_id)
                ORDER BY v.position DESC LIMIT 1) recent ON true
            LEFT JOIN LATERAL (SELECT v.kind FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (first.tenant_id, first.site_id, first.entry_id)
                AND v.kind IN ('held', 'released') ORDER BY v.position DESC LIMIT 1) hold ON true
            WHERE first.tenant_id = organization AND first.position = 1
        ), candidates AS MATERIALIZED (
            SELECT f.cohort FROM facts f
            CROSS JOIN LATERAL (SELECT secpal.guard_retention_days(organization, f.site_id, f.category_id) AS days) policy
            GROUP BY f.cohort
            HAVING bool_and(NOT f.held AND policy.days IS NOT NULL
                AND f.received_at + policy.days * interval '24 hours' <= decision)
            ORDER BY f.cohort LIMIT batch
        ), targets AS MATERIALIZED (
            SELECT f.site_id, f.id, f.cohort, f.category_id, f.received_at, policy.days, latest.checkpoint
            FROM facts f JOIN candidates c ON c.cohort = f.cohort
            JOIN LATERAL (SELECT v.checkpoint FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (organization, f.site_id, f.id)
                ORDER BY v.position DESC LIMIT 1) latest ON true
            CROSS JOIN LATERAL (SELECT secpal.guard_retention_days(organization, f.site_id, f.category_id) AS days) policy
        ), removed_requests AS (
            DELETE FROM secpal.guard_request r USING targets t
            WHERE r.tenant_id = organization AND (r.site_id, r.entry_id) = (t.site_id, t.id)
        ), removed_evidence AS (
            DELETE FROM secpal.guard_evidence e USING targets t
            WHERE e.tenant_id = organization AND (e.site_id, e.entry_id) = (t.site_id, t.id)
        ), removed_entries AS (
            DELETE FROM secpal.guard_entry e USING targets t
            WHERE e.tenant_id = organization AND (e.site_id, e.id) = (t.site_id, t.id)
            RETURNING e.id
        ) SELECT jsonb_build_object('authority', authority,
            'policies', (SELECT coalesce(jsonb_agg(jsonb_build_array(site_id, category_id, days)
                ORDER BY site_id NULLS FIRST, category_id NULLS FIRST), '[]'::jsonb)
                FROM secpal.guard_retention_policy WHERE tenant_id = organization),
            'decided', to_char(decision AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'targets', coalesce(jsonb_agg(jsonb_build_object(
                'entry', t.id, 'cohort', t.cohort, 'site', t.site_id, 'category', t.category_id,
                'received', to_char(t.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'days', t.days, 'checkpoint', encode(t.checkpoint, 'hex')) ORDER BY t.id), '[]'::jsonb))
        INTO result FROM targets t JOIN removed_entries r ON r.id = t.id;
    RETURN result;
END;
$$;
