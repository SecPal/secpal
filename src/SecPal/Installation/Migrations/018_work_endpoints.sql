-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.work_endpoint (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES secpal.installation (id),
    public_key_hash bytea NOT NULL CHECK (octet_length(public_key_hash) = 32),
    certificate_hash bytea NOT NULL CHECK (octet_length(certificate_hash) = 32),
    application_signer bytea NOT NULL CHECK (octet_length(application_signer) = 32),
    application_version bigint NOT NULL CHECK (application_version > 0),
    boot_key bytea NOT NULL CHECK (octet_length(boot_key) = 32),
    os_version integer NOT NULL CHECK (os_version > 0),
    os_patch integer NOT NULL CHECK (os_patch > 0),
    vendor_patch integer NOT NULL CHECK (vendor_patch > 0),
    boot_patch integer NOT NULL CHECK (boot_patch > 0),
    attestation_serials text[] NOT NULL CHECK (cardinality(attestation_serials) BETWEEN 2 AND 8),
    attested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    evidence_expires_at timestamptz NOT NULL CHECK (isfinite(evidence_expires_at) AND evidence_expires_at > attested_at),
    revoked_at timestamptz,
    revoked_by uuid REFERENCES secpal.identity_account (id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    UNIQUE (installation_id, id),
    UNIQUE (installation_id, public_key_hash),
    UNIQUE (installation_id, certificate_hash)
);

-- A historical attestation is retained for reconciliation. The enrollment itself
-- is ineligible after losing database continuity, including on a logical restore.
CREATE UNLOGGED TABLE secpal.work_endpoint_live (
    endpoint_id uuid PRIMARY KEY REFERENCES secpal.work_endpoint (id)
);

CREATE UNLOGGED TABLE secpal.work_endpoint_challenge (
    hash bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    installation_id uuid NOT NULL REFERENCES secpal.installation (id),
    process_id uuid NOT NULL,
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at))
);
CREATE INDEX ON secpal.work_endpoint_challenge (expires_at);

ALTER TABLE secpal.tenant_membership ADD UNIQUE (installation_id, tenant_id, id);

CREATE TABLE secpal.work_endpoint_approval (
    installation_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('approved', 'suspended', 'revoked')),
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    actor_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    PRIMARY KEY (tenant_id, membership_id, endpoint_id),
    FOREIGN KEY (installation_id, tenant_id, membership_id)
        REFERENCES secpal.tenant_membership (installation_id, tenant_id, id),
    FOREIGN KEY (installation_id, endpoint_id) REFERENCES secpal.work_endpoint (installation_id, id)
);
CREATE INDEX ON secpal.work_endpoint_approval (endpoint_id);

-- Installation approval enables at most one bootstrap per tenant. A logical
-- restore retains this restriction. Routine changes use tenant authority.
CREATE TABLE secpal.work_endpoint_bootstrap (
    tenant_id uuid PRIMARY KEY REFERENCES secpal.tenant (id),
    membership_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    actor_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (tenant_id, membership_id, endpoint_id)
        REFERENCES secpal.work_endpoint_approval (tenant_id, membership_id, endpoint_id)
);

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['work_endpoint', 'work_endpoint_live', 'work_endpoint_challenge',
        'work_endpoint_approval', 'work_endpoint_bootstrap'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('CREATE POLICY work_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        EXECUTE format('CREATE POLICY work_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup', relation);
    END LOOP;
END;
$$;

CREATE POLICY work_runtime ON secpal.work_endpoint_challenge TO secpal_runtime USING (true);
GRANT SELECT, INSERT, DELETE ON secpal.work_endpoint_challenge TO secpal_runtime;

CREATE FUNCTION secpal.register_work_endpoint(installation uuid, site text, key_hash bytea, cert_hash bytea,
    signer bytea, version bigint, os_key bytea, android_version integer, system_patch integer,
    firmware_patch integer, kernel_patch integer, serials text[], expires timestamptz)
RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH added AS (
        INSERT INTO secpal.work_endpoint (installation_id, public_key_hash, certificate_hash, application_signer,
            application_version, boot_key, os_version, os_patch, vendor_patch, boot_patch,
            attestation_serials, evidence_expires_at)
        SELECT i.id, key_hash, cert_hash, signer, version, os_key, android_version, system_patch,
            firmware_patch, kernel_patch, serials, expires
        FROM secpal.live_installation_identity i WHERE i.id = installation AND i.origin = site
        ON CONFLICT DO NOTHING
        RETURNING id
    )
    INSERT INTO secpal.work_endpoint_live (endpoint_id) SELECT id FROM added RETURNING endpoint_id;
$$;

CREATE FUNCTION secpal.work_endpoint_evidence(site text, cert_hash bytea)
RETURNS SETOF secpal.work_endpoint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.* FROM secpal.work_endpoint e
    JOIN secpal.work_endpoint_live live ON live.endpoint_id = e.id
    JOIN secpal.live_installation_identity i ON i.id = e.installation_id
    WHERE i.origin = site AND e.certificate_hash = cert_hash AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp();
$$;

CREATE FUNCTION secpal.work_endpoint_tenants(session_key bytea, process uuid, site text, endpoint uuid)
RETURNS TABLE (membership_id uuid, legal_name text, approval text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, t.legal_name, coalesce(a.state, 'pending')
    FROM secpal.work_endpoint e
    JOIN secpal.work_endpoint_live live ON live.endpoint_id = e.id
    JOIN secpal.live_installation_identity i ON i.id = e.installation_id
    JOIN secpal.tenant_membership m ON m.installation_id = i.id
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity continuity ON continuity.tenant_id = t.id
    LEFT JOIN secpal.work_endpoint_approval a ON (a.tenant_id, a.membership_id, a.endpoint_id) = (t.id, m.id, e.id)
    WHERE i.origin = site AND e.id = endpoint AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp()
        AND m.account_id = secpal.active_tenant_session(session_key, process, site) AND m.state = 'active'
    ORDER BY t.legal_name, m.id;
$$;

CREATE FUNCTION secpal.work_endpoint_approved(session_key bytea, process uuid, site text, endpoint uuid, member uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM secpal.work_endpoint_tenants(session_key, process, site, endpoint) t
        WHERE t.membership_id = member AND t.approval = 'approved');
$$;

CREATE FUNCTION secpal.change_work_endpoint_approval(session_key bytea, process uuid, site text, endpoint uuid,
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
        WHERE l.endpoint_id = endpoint AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp() AND u.state = 'active'))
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

REVOKE ALL ON FUNCTION secpal.register_work_endpoint(uuid, text, bytea, bytea, bytea, bigint, bytea, integer,
        integer, integer, integer, text[], timestamptz), secpal.work_endpoint_evidence(text, bytea),
    secpal.work_endpoint_tenants(bytea, uuid, text, uuid), secpal.work_endpoint_approved(bytea, uuid, text, uuid, uuid),
    secpal.change_work_endpoint_approval(bytea, uuid, text, uuid, uuid, bytea, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.register_work_endpoint(uuid, text, bytea, bytea, bytea, bigint, bytea, integer,
        integer, integer, integer, text[], timestamptz), secpal.work_endpoint_evidence(text, bytea),
    secpal.work_endpoint_tenants(bytea, uuid, text, uuid), secpal.work_endpoint_approved(bytea, uuid, text, uuid, uuid),
    secpal.change_work_endpoint_approval(bytea, uuid, text, uuid, uuid, bytea, text, boolean) TO secpal_runtime;

CREATE UNLOGGED TABLE secpal.work_oauth_code_use (
    hash bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    expires_at timestamptz NOT NULL
);

CREATE UNLOGGED TABLE secpal.work_session (
    session_hash bytea PRIMARY KEY REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    source_hash bytea NOT NULL REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES secpal.work_endpoint (id),
    CHECK (session_hash <> source_hash)
);

ALTER TABLE secpal.work_oauth_code_use ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.work_oauth_code_use FORCE ROW LEVEL SECURITY;
ALTER TABLE secpal.work_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.work_session FORCE ROW LEVEL SECURITY;
CREATE POLICY work_migration ON secpal.work_oauth_code_use TO secpal_migration USING (true);
CREATE POLICY work_migration ON secpal.work_session TO secpal_migration USING (true);
CREATE POLICY work_backup ON secpal.work_oauth_code_use FOR SELECT TO secpal_backup USING (true);
CREATE POLICY work_backup ON secpal.work_session FOR SELECT TO secpal_backup USING (true);
CREATE POLICY work_runtime ON secpal.work_oauth_code_use TO secpal_runtime USING (true);
CREATE POLICY work_runtime ON secpal.work_session TO secpal_runtime USING (true);
GRANT SELECT ON secpal.work_oauth_code_use, secpal.work_session TO secpal_backup;
GRANT SELECT, INSERT, DELETE ON secpal.work_oauth_code_use TO secpal_runtime;
GRANT SELECT, INSERT ON secpal.work_session TO secpal_runtime;

CREATE FUNCTION secpal.work_endpoint_by_id(site text, endpoint uuid)
RETURNS SETOF secpal.work_endpoint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.* FROM secpal.work_endpoint e
    JOIN secpal.work_endpoint_live live ON live.endpoint_id = e.id
    JOIN secpal.live_installation_identity i ON i.id = e.installation_id
    WHERE i.origin = site AND e.id = endpoint AND e.revoked_at IS NULL AND e.evidence_expires_at > statement_timestamp();
$$;

REVOKE ALL ON FUNCTION secpal.work_endpoint_by_id(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_endpoint_by_id(text, uuid) TO secpal_runtime;

ALTER TABLE secpal.tenant_hardware_challenge DROP CONSTRAINT tenant_hardware_challenge_purpose_check,
    ADD CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish', 'approve-set', 'approve-replacement',
        'verify-replacement-survivor', 'request-tenant-recovery', 'approve-tenant-recovery',
        'bootstrap-work-endpoint', 'manage-work-endpoint', 'revoke-work-endpoint'));

-- Installation security authority can permanently withdraw the exact lost key
-- across all tenants. This operation grants no tenant or business permissions.
CREATE FUNCTION secpal.revoke_work_endpoint(session_key bytea, process uuid, site text, endpoint uuid, key_hash bytea)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH changed AS (
        UPDATE secpal.work_endpoint e SET revoked_at = statement_timestamp(), revoked_by = a.account_id
        FROM secpal.live_installation_identity i JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
        WHERE i.id = e.installation_id AND i.origin = site AND e.id = endpoint AND e.public_key_hash = key_hash
            AND e.revoked_at IS NULL AND a.account_id = secpal.active_tenant_session(session_key, process, site)
            AND secpal.has_tenant_hardware_proof(session_key, a.account_id, true)
        RETURNING e.id
    )
    SELECT EXISTS (SELECT 1 FROM changed);
$$;
REVOKE ALL ON FUNCTION secpal.revoke_work_endpoint(bytea, uuid, text, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.revoke_work_endpoint(bytea, uuid, text, uuid, bytea) TO secpal_runtime;
