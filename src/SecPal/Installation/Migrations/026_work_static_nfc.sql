-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Static NFC is a separate WORK credential. A badge can never become an
-- identity credential or produce an ordinary user or hardware-proof session.
CREATE TABLE secpal.work_nfc_policy (
    endpoint_id uuid PRIMARY KEY,
    installation_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    site_id uuid NOT NULL,
    authority uuid NOT NULL DEFAULT gen_random_uuid(),
    enabled boolean NOT NULL,
    decided_by uuid NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (installation_id, endpoint_id) REFERENCES secpal.work_endpoint (installation_id, id),
    FOREIGN KEY (installation_id, tenant_id) REFERENCES secpal.tenant (installation_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site (tenant_id, id),
    FOREIGN KEY (tenant_id, decided_by) REFERENCES secpal.tenant_membership (tenant_id, id)
);

CREATE TABLE secpal.work_nfc_identifier_key (
    tenant_id uuid PRIMARY KEY REFERENCES secpal.tenant (id),
    wrapped_key text NOT NULL
);

CREATE TABLE secpal.work_nfc_credential (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    membership_id uuid NOT NULL,
    identity_epoch uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    assignment uuid NOT NULL,
    lookup bytea CHECK (octet_length(lookup) = 32),
    protected_identifier text,
    authority uuid NOT NULL DEFAULT gen_random_uuid(),
    assigned_by uuid NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    suspended_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, assigned_by) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, assignment) REFERENCES secpal.employee_membership (tenant_id, id),
    CHECK ((lookup IS NULL) = (revoked_at IS NOT NULL)),
    CHECK ((protected_identifier IS NULL) = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX ON secpal.work_nfc_credential (tenant_id, lookup) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX ON secpal.work_nfc_credential (tenant_id, membership_id) WHERE revoked_at IS NULL;

CREATE TABLE secpal.work_nfc_credential_event (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    credential_id uuid NOT NULL,
    actor uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('assigned', 'suspended', 'resumed', 'revoked')),
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, credential_id) REFERENCES secpal.work_nfc_credential (tenant_id, id),
    FOREIGN KEY (tenant_id, actor) REFERENCES secpal.tenant_membership (tenant_id, id)
);

-- A verified administrator delegates one concrete assignment to one endpoint.
-- A live enrollment is transient and never restored from backup.
CREATE UNLOGGED TABLE secpal.work_nfc_enrollment (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id uuid NOT NULL UNIQUE REFERENCES secpal.work_nfc_policy (endpoint_id),
    tenant_id uuid NOT NULL,
    policy_authority uuid NOT NULL,
    membership_id uuid NOT NULL,
    identity_epoch uuid NOT NULL,
    assignment uuid NOT NULL,
    issued_by uuid NOT NULL,
    issued_session bytea NOT NULL CHECK (octet_length(issued_session) = 32),
    issued_process uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, issued_by) REFERENCES secpal.tenant_membership (tenant_id, id)
);

CREATE UNLOGGED TABLE secpal.work_nfc_session (
    session_hash bytea PRIMARY KEY CHECK (octet_length(session_hash) = 32),
    process_id uuid NOT NULL,
    endpoint_id uuid NOT NULL REFERENCES secpal.work_nfc_policy (endpoint_id),
    tenant_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    credential_authority uuid NOT NULL,
    policy_authority uuid NOT NULL,
    identity_generation uuid NOT NULL,
    authority_revision text NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, credential_id) REFERENCES secpal.work_nfc_credential (tenant_id, id)
);

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['work_nfc_policy', 'work_nfc_identifier_key', 'work_nfc_credential',
        'work_nfc_credential_event', 'work_nfc_enrollment', 'work_nfc_session'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('REVOKE ALL ON secpal.%I FROM PUBLIC, secpal_runtime, secpal_backup', relation);
        EXECUTE format('CREATE POLICY nfc_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        -- pg_dump needs a lock for the schema even when unlogged data is
        -- excluded. Leave transient rows inaccessible under forced RLS.
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup', relation);
        IF relation NOT IN ('work_nfc_enrollment', 'work_nfc_session') THEN
            EXECUTE format('CREATE POLICY nfc_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        END IF;
        IF relation <> 'work_nfc_session' THEN
            EXECUTE format('CREATE POLICY nfc_tenant ON secpal.%I TO secpal_runtime USING
                (tenant_id = (SELECT secpal.tenant_context()))', relation);
        END IF;
    END LOOP;
END;
$$;
GRANT SELECT, INSERT ON secpal.work_nfc_policy, secpal.work_nfc_identifier_key, secpal.work_nfc_credential,
    secpal.work_nfc_credential_event, secpal.work_nfc_enrollment TO secpal_runtime;
GRANT UPDATE (site_id, tenant_epoch, authority, enabled, decided_by, decided_at) ON secpal.work_nfc_policy TO secpal_runtime;
GRANT UPDATE (authority, suspended_at, revoked_at, lookup, protected_identifier) ON secpal.work_nfc_credential TO secpal_runtime;
GRANT UPDATE (id, policy_authority, membership_id, identity_epoch, assignment, issued_by, issued_session, issued_process, expires_at)
    ON secpal.work_nfc_enrollment TO secpal_runtime;
GRANT DELETE ON secpal.work_nfc_enrollment TO secpal_runtime;

ALTER TABLE secpal.tenant_hardware_challenge DROP CONSTRAINT tenant_hardware_challenge_purpose_check,
    ADD CONSTRAINT tenant_hardware_challenge_purpose_check
        CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish', 'approve-set', 'approve-replacement',
            'verify-replacement-survivor', 'request-tenant-recovery', 'approve-tenant-recovery',
            'bootstrap-work-endpoint', 'manage-work-endpoint', 'revoke-work-endpoint', 'configure-offline-work',
            'manage-work-nfc'));

-- Evaluate the same scoped employment and logbook permissions for both methods.
CREATE FUNCTION secpal.work_site_members(organization uuid, worksite uuid, as_of timestamptz, until_at timestamptz, allow_pending_badge boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, permissions bigint,
    expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT t.id AS tenant_id, t.installation_id, worksite AS site_id, as_of AS issued_at,
            until_at AS expires_at, t.business_time_zone AS business_zone,
            secpal.business_date(t.business_time_zone, as_of) AS business_on
        FROM secpal.tenant t JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, worksite)
        JOIN secpal.tenant_continuity continuity ON continuity.tenant_id = t.id
        WHERE t.id = organization AND s.deactivated_at IS NULL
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
            AND (u.state = 'active' OR (allow_pending_badge AND u.state = 'pending'))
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
    SELECT account_id, membership_id, authority_epoch, permissions, least(expires_at, next_end), revision FROM active
    WHERE (permissions & 262144) <> 0;
$$;
REVOKE ALL ON FUNCTION secpal.work_site_members(uuid, uuid, timestamptz, timestamptz, boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT active.account_id, active.membership_id, active.identity_epoch, c.id, c.public_key,
        active.permissions, active.expires_at, active.authority_revision
    FROM secpal.work_offline_site(origin, certificate_digest) site
    CROSS JOIN LATERAL secpal.work_site_members(site.tenant_id, site.site_id, site.issued_at, site.expires_at, false) active
    JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (active.permissions & 50331648) <> 0 AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;

-- A policy belongs to one shared endpoint, tenant and site. It has no effect
-- on the existing FIDO site approval or on any browser identity route.
CREATE FUNCTION secpal.work_nfc_active_policy(site text, endpoint uuid)
RETURNS SETOF secpal.work_nfc_policy
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.work_nfc_policy p
    JOIN secpal.work_endpoint_by_id(site, endpoint) e ON (e.installation_id, e.id) = (p.installation_id, p.endpoint_id)
    JOIN secpal.tenant t ON (t.installation_id, t.id, t.authority_epoch) = (p.installation_id, p.tenant_id, p.tenant_epoch)
    JOIN secpal.tenant_continuity continuity ON continuity.tenant_id = t.id
    JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, p.site_id)
    WHERE p.enabled AND s.deactivated_at IS NULL AND NOT pg_is_in_recovery();
$$;

CREATE FUNCTION secpal.work_nfc_people(site text, endpoint uuid, as_of timestamptz, until_at timestamptz)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id uuid,
    credential_authority uuid, protected_identifier text, lookup bytea, permissions bigint,
    expires_at timestamptz, authority_revision text, policy_authority uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.account_id, m.membership_id, m.identity_epoch, c.id, c.authority, c.protected_identifier, c.lookup,
        m.permissions, m.expires_at,
        encode(sha256(convert_to(jsonb_build_array(m.authority_revision, p.authority, c.authority,
            extract(epoch FROM approval.changed_at))::text, 'UTF8')), 'hex'), p.authority
    FROM secpal.work_nfc_active_policy(site, endpoint) p
    CROSS JOIN LATERAL secpal.work_site_members(p.tenant_id, p.site_id, as_of, until_at, true) m
    JOIN secpal.work_nfc_credential c ON (c.tenant_id, c.membership_id, c.identity_epoch, c.tenant_epoch)
        = (p.tenant_id, m.membership_id, m.identity_epoch, p.tenant_epoch)
    JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.id, employee.membership_id)
        = (c.tenant_id, c.assignment, c.membership_id) AND employee.unlinked_at IS NULL
    JOIN secpal.work_endpoint_approval approval ON (approval.installation_id, approval.tenant_id, approval.endpoint_id, approval.membership_id)
        = (p.installation_id, p.tenant_id, p.endpoint_id, m.membership_id) AND approval.state = 'approved'
    WHERE c.revoked_at IS NULL AND c.suspended_at IS NULL
    ORDER BY m.membership_id, c.id;
$$;

CREATE FUNCTION secpal.work_offline_nfc_people(origin text, certificate_digest bytea)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id uuid,
    credential_authority uuid, protected_identifier text, permissions bigint,
    expires_at timestamptz, authority_revision text, policy_authority uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT n.account_id, n.membership_id, n.identity_epoch, n.credential_id, n.credential_authority,
        n.protected_identifier, n.permissions, n.expires_at, n.authority_revision, n.policy_authority
    FROM secpal.work_offline_site(origin, certificate_digest) site
    JOIN secpal.work_nfc_active_policy(origin, site.endpoint_id) p ON (p.tenant_id, p.site_id) = (site.tenant_id, site.site_id)
    CROSS JOIN LATERAL secpal.work_nfc_people(origin, site.endpoint_id, site.issued_at, site.expires_at) n
    WHERE (n.permissions & 50331648) <> 0;
$$;

CREATE FUNCTION secpal.work_offline_nfc_author(origin text, organization uuid, member uuid, badge uuid)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.account_id FROM secpal.work_nfc_credential c
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (c.tenant_id, c.membership_id)
    JOIN secpal.live_installation_identity i ON i.id = m.installation_id
    WHERE i.origin = origin AND (c.tenant_id, c.membership_id, c.id) = (organization, member, badge);
$$;

CREATE FUNCTION secpal.work_offline_permissions(origin text, certificate_digest bytea)
RETURNS TABLE (membership_id uuid, permissions bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT membership_id, permissions FROM secpal.work_offline_people(origin, certificate_digest)
    UNION ALL SELECT membership_id, permissions FROM secpal.work_offline_nfc_people(origin, certificate_digest);
$$;

CREATE OR REPLACE FUNCTION secpal.work_offline_context()
RETURNS TABLE (tenant_id uuid, site_id uuid, membership_id uuid, can_snapshot boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH confirmed AS (
        SELECT current_setting('secpal.offline_origin', true) AS origin,
            CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
                THEN decode(current_setting('secpal.offline_certificate'), 'hex') END AS certificate,
            current_setting('secpal.offline_member', true) AS member,
            current_setting('secpal.offline_policy', true) AS policy
    )
    SELECT site.tenant_id, site.site_id, people.membership_id,
        confirmed.member = '' AND EXISTS (
            SELECT FROM secpal.work_offline_permissions(confirmed.origin, confirmed.certificate) reader
            WHERE (reader.permissions & 16777216) <> 0)
    FROM confirmed
    JOIN LATERAL secpal.work_offline_site(confirmed.origin, confirmed.certificate) site
        ON site.policy_id::text = confirmed.policy
    LEFT JOIN LATERAL (
        SELECT DISTINCT membership_id FROM secpal.work_offline_permissions(confirmed.origin, confirmed.certificate)
        WHERE membership_id::text = confirmed.member AND (permissions & 33554432) <> 0
    ) people ON true
    WHERE (confirmed.member = '' OR people.membership_id IS NOT NULL) AND secpal.tenant_context() IS NULL;
$$;

REVOKE ALL ON FUNCTION secpal.work_nfc_active_policy(text, uuid), secpal.work_nfc_people(text, uuid, timestamptz, timestamptz),
    secpal.work_offline_nfc_people(text, bytea), secpal.work_offline_nfc_author(text, uuid, uuid, uuid),
    secpal.work_offline_permissions(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_nfc_active_policy(text, uuid), secpal.work_nfc_people(text, uuid, timestamptz, timestamptz),
    secpal.work_offline_nfc_people(text, bytea), secpal.work_offline_nfc_author(text, uuid, uuid, uuid) TO secpal_runtime;

CREATE FUNCTION secpal.work_nfc_pending(site text, endpoint uuid)
RETURNS TABLE (id uuid, tenant_id uuid, site_id uuid, membership_id uuid, identity_epoch uuid, assignment uuid,
    issued_by uuid, issued_account uuid, issued_session bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT pending.id, p.tenant_id, p.site_id, pending.membership_id, pending.identity_epoch, pending.assignment,
        pending.issued_by, issuer.account_id, pending.issued_session
    FROM secpal.work_nfc_active_policy(site, endpoint) p
    JOIN secpal.work_nfc_enrollment pending ON (pending.endpoint_id, pending.tenant_id, pending.policy_authority)
        = (p.endpoint_id, p.tenant_id, p.authority)
    JOIN secpal.tenant_membership issuer ON (issuer.tenant_id, issuer.id) = (p.tenant_id, pending.issued_by)
    CROSS JOIN LATERAL secpal.work_site_members(p.tenant_id, p.site_id, statement_timestamp(), pending.expires_at, true) m
    JOIN secpal.work_endpoint_approval approval ON (approval.tenant_id, approval.endpoint_id, approval.membership_id)
        = (p.tenant_id, p.endpoint_id, m.membership_id) AND approval.state = 'approved'
    JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.id, employee.membership_id)
        = (p.tenant_id, pending.assignment, pending.membership_id) AND employee.unlinked_at IS NULL
    WHERE pending.expires_at > statement_timestamp() AND issuer.state = 'active'
        AND (pending.membership_id, pending.identity_epoch) = (m.membership_id, m.identity_epoch)
        AND secpal.active_tenant_session(pending.issued_session, pending.issued_process, site) = issuer.account_id
        AND secpal.has_tenant_hardware_proof(pending.issued_session, issuer.account_id, false);
$$;

CREATE FUNCTION secpal.work_nfc_lookup_key(site text, endpoint uuid)
RETURNS TABLE (tenant_id uuid, wrapped_key text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.tenant_id, k.wrapped_key FROM secpal.work_nfc_active_policy(site, endpoint) p
    JOIN secpal.work_nfc_identifier_key k ON k.tenant_id = p.tenant_id;
$$;

CREATE FUNCTION secpal.work_nfc_start_session(site text, endpoint uuid, organization uuid, badge uuid, member uuid,
    person uuid, badge_authority uuid, site_authority uuid, scope_revision text, process uuid, session_key bytea, code_hash bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH expired AS (DELETE FROM secpal.work_nfc_session WHERE expires_at <= statement_timestamp()),
        expired_codes AS (DELETE FROM secpal.work_oauth_code_use WHERE expires_at <= statement_timestamp()),
        eligible AS (
            SELECT p.endpoint_id, p.tenant_id, n.credential_id, n.credential_authority, p.authority, u.generation,
                n.authority_revision, n.expires_at
            FROM secpal.work_nfc_active_policy(site, endpoint) p
            CROSS JOIN LATERAL secpal.work_nfc_people(site, endpoint, statement_timestamp(),
                statement_timestamp() + interval '15 minutes') n
            JOIN secpal.live_user_identity u ON u.account_id = n.account_id
            WHERE (p.tenant_id, n.credential_id, n.membership_id, n.account_id, n.credential_authority, p.authority, n.authority_revision)
                = (organization, badge, member, person, badge_authority, site_authority, scope_revision)
        ), redeemed AS (
            INSERT INTO secpal.work_oauth_code_use (hash, expires_at)
            SELECT code_hash, statement_timestamp() + interval '5 minutes' FROM eligible
            ON CONFLICT DO NOTHING RETURNING hash
        ), admitted AS (
            INSERT INTO secpal.work_nfc_session (session_hash, process_id, endpoint_id, tenant_id, credential_id,
                credential_authority, policy_authority, identity_generation, authority_revision, expires_at)
            SELECT session_key, process, e.endpoint_id, e.tenant_id, e.credential_id, e.credential_authority,
                e.authority, e.generation, e.authority_revision, e.expires_at FROM eligible e, redeemed
            RETURNING session_hash
        )
    SELECT EXISTS (SELECT FROM admitted);
$$;

CREATE FUNCTION secpal.work_nfc_scope(site text, endpoint uuid, session_key bytea, process uuid)
RETURNS TABLE (account_id uuid, tenant_id uuid, membership_id uuid, site_id uuid, legal_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT n.account_id, p.tenant_id, n.membership_id, p.site_id, t.legal_name
    FROM secpal.work_nfc_session s
    JOIN secpal.work_nfc_active_policy(site, endpoint) p ON (p.endpoint_id, p.tenant_id, p.authority)
        = (s.endpoint_id, s.tenant_id, s.policy_authority)
    JOIN secpal.tenant t ON t.id = p.tenant_id
    CROSS JOIN LATERAL secpal.work_nfc_people(site, endpoint, statement_timestamp(), s.expires_at) n
    JOIN secpal.live_user_identity u ON (u.account_id, u.generation) = (n.account_id, s.identity_generation)
    WHERE (s.credential_id, s.credential_authority, s.authority_revision)
        = (n.credential_id, n.credential_authority, n.authority_revision)
        AND s.session_hash = session_key AND s.process_id = process AND s.expires_at > statement_timestamp();
$$;

CREATE FUNCTION secpal.work_nfc_end_session(endpoint uuid, session_key bytea, process uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM secpal.work_nfc_session WHERE endpoint_id = endpoint AND session_hash = session_key AND process_id = process;
$$;

-- Only the native request transaction can opt into this lookup. Web sessions,
-- tenant management and credential/recovery operations keep the existing scope.
CREATE OR REPLACE FUNCTION secpal.selected_tenant(session_key bytea, process uuid, site text)
RETURNS TABLE (tenant_id uuid, membership_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.tenant_id, m.id FROM secpal.tenant_selection s
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (s.tenant_id, s.membership_id)
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
    WHERE s.session_hash = session_key AND m.state = 'active'
        AND m.account_id = secpal.active_tenant_session(session_key, process, site)
    UNION ALL
    SELECT n.tenant_id, n.membership_id FROM secpal.work_nfc_scope(site,
        CASE WHEN current_setting('secpal.static_nfc_endpoint', true) ~ '^[0-9a-f]{32}$'
            THEN current_setting('secpal.static_nfc_endpoint')::uuid END, session_key, process) n;
$$;

REVOKE ALL ON FUNCTION secpal.work_nfc_pending(text, uuid), secpal.work_nfc_lookup_key(text, uuid),
    secpal.work_nfc_start_session(text, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, uuid, bytea, bytea),
    secpal.work_nfc_scope(text, uuid, bytea, uuid), secpal.work_nfc_end_session(uuid, bytea, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_nfc_pending(text, uuid), secpal.work_nfc_lookup_key(text, uuid),
    secpal.work_nfc_start_session(text, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, uuid, bytea, bytea),
    secpal.work_nfc_scope(text, uuid, bytea, uuid), secpal.work_nfc_end_session(uuid, bytea, uuid) TO secpal_runtime;

CREATE FUNCTION secpal.work_nfc_admin_endpoints(organization uuid)
RETURNS TABLE (id uuid, label text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, right(encode(e.public_key_hash, 'hex'), 8)
    FROM secpal.work_endpoint e
    WHERE organization = secpal.tenant_context() AND (
        EXISTS (SELECT FROM secpal.work_endpoint_approval a WHERE a.endpoint_id = e.id
            AND a.tenant_id = organization AND a.state = 'approved')
        OR EXISTS (SELECT FROM secpal.work_nfc_policy p WHERE p.endpoint_id = e.id AND p.tenant_id = organization))
    ORDER BY e.id;
$$;
REVOKE ALL ON FUNCTION secpal.work_nfc_admin_endpoints(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_nfc_admin_endpoints(uuid) TO secpal_runtime;

-- Pending personal identities can be approved for a linked employee only on an
-- explicitly enabled badge endpoint and only after ordinary bootstrap.
CREATE OR REPLACE FUNCTION secpal.change_work_endpoint_approval(session_key bytea, process uuid, site text, endpoint uuid,
    member uuid, key_hash bytea, new_state text, bootstrap boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid := secpal.active_tenant_session(session_key, process, site);
    target secpal.tenant_membership%ROWTYPE;
BEGIN
    SELECT m.* INTO target
        FROM secpal.tenant_membership m
        JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
        JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
        JOIN secpal.work_endpoint e ON e.installation_id = m.installation_id AND e.id = endpoint
        JOIN secpal.live_installation_identity i ON i.id = e.installation_id AND i.origin = site
        WHERE m.id = member AND e.public_key_hash = key_hash;
    IF NOT FOUND OR actor IS NULL OR new_state NOT IN ('approved', 'suspended', 'revoked') THEN RETURN false; END IF;

    IF new_state = 'approved' AND (target.state <> 'active' OR NOT EXISTS (
        SELECT 1 FROM secpal.work_endpoint_live l JOIN secpal.work_endpoint e ON e.id = l.endpoint_id
        JOIN secpal.live_user_identity u ON u.account_id = target.account_id AND u.installation_id = e.installation_id
        WHERE l.endpoint_id = endpoint AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp()
            AND (u.state = 'active' OR (u.state = 'pending' AND NOT bootstrap AND EXISTS (
                SELECT FROM secpal.work_nfc_active_policy(site, endpoint) p
                JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.membership_id) = (p.tenant_id, target.id)
                    AND employee.unlinked_at IS NULL
                WHERE p.tenant_id = target.tenant_id)))))
    THEN RETURN false; END IF;

    -- The caller holds the tenant transaction lock before evaluating scope or changing approval.
    IF bootstrap THEN
        IF new_state <> 'approved' OR NOT EXISTS (
            SELECT 1 FROM secpal.installation_identity_authority a
            WHERE a.installation_id = target.installation_id AND a.account_id = actor)
            OR NOT secpal.has_tenant_hardware_proof(session_key, actor, true)
            OR EXISTS (SELECT 1 FROM secpal.work_endpoint_bootstrap b WHERE b.tenant_id = target.tenant_id)
            OR EXISTS (SELECT 1 FROM secpal.work_endpoint_approval a WHERE a.tenant_id = target.tenant_id)
        THEN RETURN false; END IF;
    ELSIF target.tenant_id IS DISTINCT FROM secpal.tenant_context()
        OR NOT secpal.has_tenant_hardware_proof(session_key, actor, false)
        OR NOT EXISTS (SELECT 1 FROM secpal.work_endpoint_bootstrap b WHERE b.tenant_id = target.tenant_id)
    THEN RETURN false;
    END IF;

    IF new_state = 'approved' THEN
        INSERT INTO secpal.work_endpoint_approval AS approval
            (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
        VALUES (target.installation_id, target.tenant_id, member, endpoint, new_state, actor)
        ON CONFLICT (tenant_id, membership_id, endpoint_id) DO UPDATE
            SET state = excluded.state, actor_id = excluded.actor_id, changed_at = statement_timestamp()
            WHERE approval.state = 'suspended';
    ELSE
        UPDATE secpal.work_endpoint_approval a SET state = new_state, actor_id = actor, changed_at = statement_timestamp()
        WHERE (a.tenant_id, a.membership_id, a.endpoint_id) = (target.tenant_id, member, endpoint)
            AND a.state <> 'revoked' AND a.state <> new_state;
    END IF;
    IF NOT FOUND THEN RETURN false; END IF;

    IF bootstrap THEN
        INSERT INTO secpal.work_endpoint_bootstrap (tenant_id, membership_id, endpoint_id, actor_id)
        VALUES (target.tenant_id, member, endpoint, actor);
    END IF;
    RETURN true;
END;
$$;
