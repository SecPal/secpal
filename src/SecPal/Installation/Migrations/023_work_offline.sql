-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.work_offline_site_approval (
    endpoint_id uuid NOT NULL,
    installation_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    site_id uuid NOT NULL,
    policy_id uuid NOT NULL UNIQUE,
    method text NOT NULL CHECK (method = 'fido2-uv'),
    seconds integer NOT NULL CHECK (seconds BETWEEN 0 AND 86400),
    decided_by uuid NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (endpoint_id, tenant_id, site_id),
    FOREIGN KEY (installation_id, endpoint_id) REFERENCES secpal.work_endpoint(installation_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id),
    FOREIGN KEY (installation_id, tenant_id, decided_by) REFERENCES secpal.tenant_membership(installation_id, tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.work_offline_site_approval (endpoint_id) WHERE seconds > 0;
ALTER TABLE secpal.work_offline_site_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.work_offline_site_approval FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.work_offline_site_approval FROM PUBLIC, secpal_runtime, secpal_backup;
CREATE POLICY work_offline_site_migration ON secpal.work_offline_site_approval TO secpal_migration USING (true);
CREATE POLICY work_offline_site_backup ON secpal.work_offline_site_approval FOR SELECT TO secpal_backup USING (true);
GRANT SELECT ON secpal.work_offline_site_approval TO secpal_backup;

CREATE FUNCTION secpal.configure_work_offline(
    session_key bytea, process_id uuid, origin text, member uuid, endpoint uuid, key_digest bytea, site uuid, duration integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    principal uuid := secpal.active_tenant_session(session_key, process_id, origin);
BEGIN
    IF duration NOT BETWEEN 0 AND 86400 OR principal IS NULL
        OR NOT secpal.has_tenant_hardware_proof(session_key, principal, false)
    THEN RETURN false; END IF;

    INSERT INTO secpal.work_offline_site_approval AS approval
        (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, policy_id, method, seconds, decided_by)
    SELECT e.id, e.installation_id, t.id, t.authority_epoch, s.id, gen_random_uuid(), 'fido2-uv', duration, m.id
    FROM secpal.selected_tenant(session_key, process_id, origin) selected
    JOIN secpal.tenant t ON t.id = selected.tenant_id
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (t.id, selected.membership_id)
    JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, site)
    JOIN secpal.work_endpoint e ON (e.installation_id, e.id) = (t.installation_id, endpoint)
    WHERE m.id = member AND e.public_key_hash = key_digest AND EXISTS (
        SELECT FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
        JOIN secpal.live_user_identity u ON u.account_id = principal AND u.authority_epoch = a.identity_epoch AND u.state = 'active'
        WHERE (a.tenant_id, a.scope_tenant_id, a.membership_id, a.tenant_epoch) = (t.id, t.id, m.id, t.authority_epoch)
            AND a.revoked_at IS NULL AND a.establishment_id IS NULL AND a.site_id IS NULL
            AND a.valid_from <= statement_timestamp() AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp())
            AND (r.permissions & 4) <> 0
            AND secpal.employment_assignment_active(a, secpal.business_date(t.business_time_zone, statement_timestamp()))
    ) AND (duration = 0 OR (
        EXISTS (
            SELECT FROM secpal.tenant_assignment a JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            JOIN secpal.live_user_identity u ON u.account_id = principal AND u.authority_epoch = a.identity_epoch AND u.state = 'active'
            WHERE (a.tenant_id, a.scope_tenant_id, a.membership_id, a.tenant_epoch) = (t.id, t.id, m.id, t.authority_epoch)
                AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
                AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp()) AND (r.permissions & 524288) <> 0
                AND secpal.employment_assignment_active(a, secpal.business_date(t.business_time_zone, statement_timestamp()))
                AND (a.site_id = s.id OR (a.site_id IS NULL AND (a.establishment_id IS NULL OR EXISTS (
                    SELECT FROM secpal.site_establishment boundary
                    WHERE (boundary.tenant_id, boundary.site_id, boundary.establishment_id) = (t.id, s.id, a.establishment_id)
                        AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
                        AND boundary.starts_on <= secpal.business_date(t.business_time_zone, statement_timestamp())
                        AND (boundary.ends_before IS NULL OR boundary.ends_before > secpal.business_date(t.business_time_zone, statement_timestamp()))
                ))))
        ) AND
        s.deactivated_at IS NULL AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp()
        AND EXISTS (SELECT FROM secpal.work_endpoint_live l WHERE l.endpoint_id = e.id)
        AND EXISTS (SELECT FROM secpal.guard_logbook_admission a WHERE a.tenant_id = t.id)))
    ON CONFLICT (endpoint_id, tenant_id, site_id) DO UPDATE SET
        tenant_epoch = excluded.tenant_epoch, policy_id = excluded.policy_id, seconds = excluded.seconds,
        decided_by = excluded.decided_by, decided_at = excluded.decided_at
    WHERE approval.tenant_epoch <> excluded.tenant_epoch OR approval.seconds <> excluded.seconds;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION secpal.work_offline_site(origin text, certificate_digest bytea)
RETURNS TABLE (installation_id uuid, endpoint_id uuid, tenant_id uuid, site_id uuid, policy_id uuid,
    admission_id uuid, issued_at timestamptz, expires_at timestamptz, site_name text, business_zone text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.installation_id, e.id, t.id, s.id, approval.policy_id, admission.authority,
        statement_timestamp(), least(e.evidence_expires_at, statement_timestamp() + make_interval(secs => approval.seconds)),
        s.name, t.business_time_zone
    FROM secpal.work_offline_site_approval approval
    JOIN secpal.work_endpoint_evidence(origin, certificate_digest) e
        ON (approval.installation_id, approval.endpoint_id) = (e.installation_id, e.id)
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (approval.tenant_id, approval.tenant_epoch)
        AND t.installation_id = e.installation_id
    JOIN secpal.tenant_continuity continuity ON continuity.tenant_id = t.id
    JOIN secpal.guard_logbook_admission admission ON admission.tenant_id = t.id
    JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, approval.site_id)
    WHERE approval.seconds > 0 AND approval.method = 'fido2-uv' AND s.deactivated_at IS NULL AND NOT pg_is_in_recovery();
$$;

CREATE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT approved.*, secpal.business_date(approved.business_zone, approved.issued_at) AS business_on
        FROM secpal.work_offline_site(origin, certificate_digest) approved
    ), active AS (
        SELECT u.account_id, m.id AS membership_id, u.authority_epoch, site.expires_at,
            -- ReadSites, ReadGuardLog and CreateGuardEntry.
            bit_or(r.permissions) & 50593792 AS permissions,
            min(least(a.valid_until, employment.ends_before::timestamp AT TIME ZONE site.business_zone,
                CASE WHEN a.establishment_id IS NOT NULL THEN
                    least(boundary.ends_before, placement.ends_before)::timestamp AT TIME ZONE site.business_zone END)) AS next_end,
            encode(sha256(convert_to(string_agg(
                jsonb_build_array(u.generation, extract(epoch FROM u.sign_in_since),
                    a.id, r.permissions & 50593792, employee.id, employment.id, employment.ends_before,
                    extract(epoch FROM a.valid_until), boundary.starts_on, boundary.ends_before, placement.ends_before)::text,
                ',' ORDER BY a.id), 'UTF8')), 'hex') AS revision
        FROM site
        JOIN secpal.tenant t ON t.id = site.tenant_id
        JOIN secpal.tenant_membership m ON m.tenant_id = t.id AND m.tenant_epoch = t.authority_epoch AND m.state = 'active'
        JOIN secpal.live_user_identity u ON u.account_id = m.account_id AND u.installation_id = site.installation_id
            AND u.state = 'active'
        JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.membership_id) = (t.id, m.id)
            AND employee.unlinked_at IS NULL
        JOIN secpal.employment_period employment ON (employment.tenant_id, employment.employee_id) = (t.id, employee.employee_id)
            AND employment.starts_on <= site.business_on AND (employment.ends_before IS NULL OR employment.ends_before > site.business_on)
        JOIN secpal.tenant_assignment a ON (a.tenant_id, a.membership_id, a.tenant_epoch, a.identity_epoch) =
            (t.id, m.id, t.authority_epoch, u.authority_epoch) AND a.scope_tenant_id = t.id
        JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (t.id, a.role_id)
        LEFT JOIN secpal.site_establishment boundary ON (boundary.tenant_id, boundary.site_id) = (t.id, site.site_id)
            AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
            AND boundary.starts_on <= site.business_on AND (boundary.ends_before IS NULL OR boundary.ends_before > site.business_on)
        LEFT JOIN secpal.employee_placement placement ON (placement.tenant_id, placement.employee_id, placement.establishment_id) =
            (t.id, employee.employee_id, a.establishment_id)
            AND placement.starts_on <= site.business_on AND (placement.ends_before IS NULL OR placement.ends_before > site.business_on)
        WHERE (r.permissions & 50593792) <> 0 AND a.revoked_at IS NULL AND a.valid_from <= site.issued_at
            AND (a.valid_until IS NULL OR a.valid_until > site.issued_at)
            AND (a.site_id = site.site_id OR (a.site_id IS NULL AND
                (a.establishment_id IS NULL OR a.establishment_id = boundary.establishment_id)))
            AND secpal.employment_assignment_active(a, site.business_on)
        GROUP BY u.account_id, m.id, u.authority_epoch, site.expires_at
    )
    SELECT active.account_id, active.membership_id, active.authority_epoch, c.id, c.public_key,
        active.permissions, least(active.expires_at, active.next_end), active.revision
    FROM active JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (active.permissions & 262144) <> 0 AND (active.permissions & 50331648) <> 0
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;

REVOKE ALL ON FUNCTION secpal.configure_work_offline(bytea, uuid, text, uuid, uuid, bytea, uuid, integer),
    secpal.work_offline_site(text, bytea), secpal.work_offline_people(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.configure_work_offline(bytea, uuid, text, uuid, uuid, bytea, uuid, integer),
    secpal.work_offline_site(text, bytea), secpal.work_offline_people(text, bytea) TO secpal_runtime;

-- Only the offline service sets these transaction-local settings after checking
-- the transport certificate. They never establish a selected tenant or session.
CREATE FUNCTION secpal.work_offline_context()
RETURNS TABLE (tenant_id uuid, site_id uuid, membership_id uuid, can_snapshot boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH confirmed AS (
        SELECT current_setting('secpal.offline_origin', true) AS origin,
            CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
                THEN decode(current_setting('secpal.offline_certificate', true), 'hex') END AS certificate,
            current_setting('secpal.offline_member', true) AS member,
            current_setting('secpal.offline_policy', true) AS policy
    )
    SELECT site.tenant_id, site.site_id, people.membership_id,
        confirmed.member = '' AND EXISTS (
            SELECT FROM secpal.work_offline_people(confirmed.origin, confirmed.certificate) reader
            WHERE (reader.permissions & 16777216) <> 0)
    FROM confirmed
    JOIN LATERAL secpal.work_offline_site(confirmed.origin, confirmed.certificate) site
        ON site.policy_id::text = confirmed.policy
    LEFT JOIN LATERAL (
        SELECT DISTINCT membership_id FROM secpal.work_offline_people(confirmed.origin, confirmed.certificate)
        WHERE membership_id::text = confirmed.member AND (permissions & 33554432) <> 0
    ) people ON true
    WHERE (confirmed.member = '' OR people.membership_id IS NOT NULL) AND secpal.tenant_context() IS NULL;
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_context() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_context() TO secpal_runtime;

CREATE POLICY guard_book_offline ON secpal.guard_book FOR SELECT TO secpal_runtime USING (
    (tenant_id, site_id) IN (SELECT c.tenant_id, c.site_id FROM secpal.work_offline_context() c));
CREATE POLICY guard_category_offline ON secpal.guard_category FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.tenant_id = guard_category.tenant_id
        AND (guard_category.site_id IS NULL OR c.site_id = guard_category.site_id)));
CREATE POLICY guard_template_offline ON secpal.guard_template FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.tenant_id = guard_template.tenant_id
        AND (guard_template.site_id IS NULL OR c.site_id = guard_template.site_id)));
CREATE POLICY guard_retention_offline ON secpal.guard_retention_policy FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.tenant_id = guard_retention_policy.tenant_id
        AND (guard_retention_policy.site_id IS NULL OR c.site_id = guard_retention_policy.site_id)));
CREATE FUNCTION secpal.work_offline_ordinary_entry(organization uuid, site uuid, entry uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM secpal.work_offline_context() c
        JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id) = (c.tenant_id, c.site_id)
        WHERE c.can_snapshot AND (e.tenant_id, e.site_id, e.id) = (organization, site, entry)
            AND e.recipient_membership IS NULL AND e.matter_id IS NULL AND NOT e.cancelled
            AND NOT EXISTS (SELECT FROM secpal.guard_attachment a
                WHERE (a.tenant_id, a.site_id, a.entry_id) = (e.tenant_id, e.site_id, e.id)));
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_ordinary_entry(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_ordinary_entry(uuid, uuid, uuid) TO secpal_runtime;
CREATE POLICY guard_entry_offline_read ON secpal.guard_entry FOR SELECT TO secpal_runtime USING (
    secpal.work_offline_ordinary_entry(tenant_id, site_id, id));
CREATE POLICY guard_evidence_offline_read ON secpal.guard_evidence FOR SELECT TO secpal_runtime USING (
    recipient_membership IS NULL AND secpal.work_offline_ordinary_entry(tenant_id, site_id, entry_id));
CREATE POLICY guard_entry_offline_create ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    recipient_membership IS NULL AND matter_id IS NULL AND (tenant_id, site_id, creator_membership) IN (
        SELECT c.tenant_id, c.site_id, c.membership_id FROM secpal.work_offline_context() c));
CREATE POLICY guard_evidence_offline_append ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    recipient_membership IS NULL AND position = 1 AND kind = 'recorded' AND document->>0 = 'secpal-guard-evidence-v3'
    AND EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.tenant_id = guard_evidence.tenant_id
        AND c.site_id = guard_evidence.site_id AND c.membership_id::text = guard_evidence.document->>9));
CREATE POLICY guard_request_offline_read ON secpal.guard_request FOR SELECT TO secpal_runtime USING (
    (tenant_id, site_id, membership_id) IN (SELECT c.tenant_id, c.site_id, c.membership_id FROM secpal.work_offline_context() c));
CREATE POLICY guard_request_offline_insert ON secpal.guard_request FOR INSERT TO secpal_runtime WITH CHECK (
    (tenant_id, site_id, membership_id) IN (SELECT c.tenant_id, c.site_id, c.membership_id FROM secpal.work_offline_context() c));

-- Preserve the existing attachment consistency rule for v1 and v2, and
-- require offline records to be ordinary attachment-free originals.
ALTER FUNCTION secpal.guard_attachment_matches(secpal.guard_evidence) RENAME TO guard_attachment_matches_online;
CREATE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE e.document->>0
        WHEN 'secpal-guard-evidence-v3' THEN jsonb_array_length(e.document) = 25
            AND e.kind = 'recorded' AND e.position = 1 AND e.recipient_membership IS NULL
            AND e.document->>11 = 'android-work-offline' AND jsonb_typeof(e.document->24) = 'object'
            AND NOT EXISTS (SELECT FROM secpal.guard_attachment a
                WHERE (a.tenant_id, a.site_id, a.entry_id, a.event_id) = (e.tenant_id, e.site_id, e.entry_id, e.id))
        ELSE secpal.guard_attachment_matches_online(e) END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_attachment_matches(secpal.guard_evidence) FROM PUBLIC, secpal_runtime;
