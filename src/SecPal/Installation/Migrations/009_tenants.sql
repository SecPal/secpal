-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.tenant (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES secpal.installation (id),
    legal_name text NOT NULL CHECK (char_length(legal_name) BETWEEN 1 AND 160),
    legal_form text NOT NULL CHECK (char_length(legal_form) BETWEEN 1 AND 80),
    trading_name text CHECK (char_length(trading_name) BETWEEN 1 AND 160),
    street text NOT NULL CHECK (char_length(street) BETWEEN 1 AND 160),
    postal_code text NOT NULL CHECK (char_length(postal_code) BETWEEN 1 AND 24),
    city text NOT NULL CHECK (char_length(city) BETWEEN 1 AND 120),
    country text NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
    UNIQUE (installation_id, id)
);

-- A logical backup retains the legal and historical records but no live access
-- authority. Recovering installation identity cannot make historical grants live.
CREATE UNLOGGED TABLE secpal.tenant_continuity (
    tenant_id uuid PRIMARY KEY REFERENCES secpal.tenant (id)
);

ALTER TABLE secpal.user_identity ADD UNIQUE (installation_id, account_id);

CREATE TABLE secpal.tenant_membership (
    installation_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'revoked')),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (id),
    FOREIGN KEY (installation_id, tenant_id) REFERENCES secpal.tenant (installation_id, id),
    FOREIGN KEY (installation_id, account_id) REFERENCES secpal.user_identity (installation_id, account_id)
);
CREATE UNIQUE INDEX ON secpal.tenant_membership (tenant_id, account_id) WHERE state <> 'revoked';
CREATE INDEX ON secpal.tenant_membership (account_id, id);

CREATE TABLE secpal.tenant_role (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    permissions integer NOT NULL CHECK (permissions BETWEEN 1 AND 31),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE secpal.tenant_assignment (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    membership_id uuid NOT NULL,
    role_id uuid NOT NULL,
    scope_tenant_id uuid NOT NULL CHECK (scope_tenant_id = tenant_id),
    identity_generation uuid NOT NULL,
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_until timestamptz CHECK (isfinite(valid_until) AND valid_until > valid_from),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES secpal.tenant_role (tenant_id, id),
    FOREIGN KEY (scope_tenant_id) REFERENCES secpal.tenant (id)
);
CREATE INDEX ON secpal.tenant_assignment (tenant_id, membership_id);
CREATE INDEX ON secpal.tenant_assignment (tenant_id, role_id);

CREATE UNLOGGED TABLE secpal.tenant_selection (
    session_hash bytea PRIMARY KEY REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id)
);

CREATE FUNCTION secpal.personal_tenants(session_key bytea, process uuid, site text)
RETURNS TABLE (membership_id uuid, legal_name text, state text, selected boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, t.legal_name, m.state, coalesce(s.membership_id = m.id AND s.tenant_id = m.tenant_id
        AND m.state = 'active', false)
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    LEFT JOIN secpal.tenant_selection s ON s.session_hash = session_key
    WHERE m.account_id = secpal.active_tenant_session(session_key, process, site)
    ORDER BY t.legal_name, m.id;
$$;

CREATE FUNCTION secpal.select_tenant(session_key bytea, process uuid, site text, member uuid)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH selected AS (
        INSERT INTO secpal.tenant_selection (session_hash, tenant_id, membership_id)
        SELECT session_key, m.tenant_id, m.id FROM secpal.tenant_membership m
        JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
        WHERE m.id = member AND m.state = 'active'
            AND m.account_id = secpal.active_tenant_session(session_key, process, site)
        ON CONFLICT (session_hash) DO UPDATE SET tenant_id = excluded.tenant_id, membership_id = excluded.membership_id
        RETURNING membership_id
    )
    SELECT EXISTS (SELECT 1 FROM selected);
$$;

CREATE FUNCTION secpal.selected_tenant(session_key bytea, process uuid, site text)
RETURNS TABLE (tenant_id uuid, membership_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.tenant_id, m.id FROM secpal.tenant_selection s
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (s.tenant_id, s.membership_id)
    JOIN secpal.tenant_continuity live ON live.tenant_id = m.tenant_id
    WHERE s.session_hash = session_key AND m.state = 'active'
        AND m.account_id = secpal.active_tenant_session(session_key, process, site);
$$;

-- Context is set by the WORK transaction only after deriving its tenant from the
-- live session. Each statement rechecks the context against that live selection.
-- Compare the textual tenant ID, so missing and malformed context default to deny.
CREATE FUNCTION secpal.tenant_context()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT tenant_id FROM secpal.selected_tenant(
        CASE WHEN current_setting('secpal.session', true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.session'), 'hex') END,
        CASE WHEN current_setting('secpal.process', true) ~ '^[0-9a-f]{32}$'
            THEN current_setting('secpal.process')::uuid END,
        current_setting('secpal.origin', true))
    WHERE tenant_id::text = current_setting('secpal.tenant', true);
$$;

ALTER TABLE secpal.tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_runtime ON secpal.tenant TO secpal_runtime
    USING (id = (SELECT secpal.tenant_context()));
CREATE POLICY tenant_migration ON secpal.tenant TO secpal_migration USING (true);
CREATE POLICY tenant_backup ON secpal.tenant FOR SELECT TO secpal_backup USING (true);

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['tenant_membership', 'tenant_role', 'tenant_assignment',
        'tenant_selection', 'tenant_continuity'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('CREATE POLICY tenant_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
    END LOOP;
    FOREACH relation IN ARRAY ARRAY['tenant_membership', 'tenant_role', 'tenant_assignment'] LOOP
        EXECUTE format('CREATE POLICY tenant_runtime ON secpal.%I TO secpal_runtime
            USING (tenant_id = (SELECT secpal.tenant_context()))', relation);
    END LOOP;
END;
$$;

GRANT SELECT ON secpal.tenant, secpal.tenant_membership, secpal.tenant_role, secpal.tenant_assignment TO secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.tenant_continuity, secpal.tenant_selection TO secpal_backup;
GRANT UPDATE (legal_name, legal_form, trading_name, street, postal_code, city, country) ON secpal.tenant TO secpal_runtime;
GRANT INSERT (installation_id, tenant_id, account_id), UPDATE (state) ON secpal.tenant_membership TO secpal_runtime;
GRANT INSERT (tenant_id, name, permissions), UPDATE (name) ON secpal.tenant_role TO secpal_runtime;
GRANT INSERT (tenant_id, membership_id, role_id, scope_tenant_id, identity_generation, valid_from, valid_until),
    UPDATE (revoked_at) ON secpal.tenant_assignment TO secpal_runtime;

CREATE FUNCTION secpal.establish_tenant(session_key bytea, process uuid, site text, first_admin uuid,
    entity_name text, entity_form text, business_name text, address_street text, address_postal text,
    address_city text, address_country text, administrator_role text)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    owner_id uuid;
    owner_generation uuid;
    tenant_id uuid;
    member_id uuid;
    role_id uuid;
BEGIN
    owner_id := secpal.active_tenant_session(session_key, process, site);
    SELECT u.installation_id, u.generation INTO installation, owner_generation
    FROM secpal.live_user_identity u
    JOIN secpal.installation_identity_authority a ON a.installation_id = u.installation_id AND a.account_id = owner_id
    JOIN secpal.tenant_hardware_assurance h ON h.account_id = u.account_id
    WHERE u.account_id = first_admin AND u.state = 'active' AND u.origin = site
        AND secpal.has_tenant_hardware_proof(session_key, owner_id, true);
    IF NOT FOUND THEN RETURN NULL; END IF;

    DELETE FROM secpal.tenant_hardware_proof p
    WHERE p.session_hash = session_key AND p.expires_at > statement_timestamp();
    IF NOT FOUND THEN RETURN NULL; END IF;

    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, trading_name, street, postal_code, city, country)
    VALUES (installation, entity_name, entity_form, business_name, address_street, address_postal, address_city, address_country)
    RETURNING id INTO tenant_id;
    INSERT INTO secpal.tenant_continuity VALUES (tenant_id);
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id) VALUES (installation, tenant_id, first_admin) RETURNING id INTO member_id;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES (tenant_id, administrator_role, 31) RETURNING id INTO role_id;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_generation, valid_from)
    VALUES (tenant_id, member_id, role_id, tenant_id, owner_generation, statement_timestamp());
    RETURN tenant_id;
END;
$$;

REVOKE ALL ON FUNCTION secpal.personal_tenants(bytea, uuid, text), secpal.select_tenant(bytea, uuid, text, uuid),
    secpal.selected_tenant(bytea, uuid, text), secpal.tenant_context(),
    secpal.establish_tenant(bytea, uuid, text, uuid, text, text, text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_tenants(bytea, uuid, text), secpal.select_tenant(bytea, uuid, text, uuid),
    secpal.selected_tenant(bytea, uuid, text), secpal.tenant_context(),
    secpal.establish_tenant(bytea, uuid, text, uuid, text, text, text, text, text, text, text, text) TO secpal_runtime;
