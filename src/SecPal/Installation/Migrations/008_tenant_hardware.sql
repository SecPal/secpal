-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Ordinary passkeys and independently attested hardware can belong to the same identity.
ALTER TABLE secpal.identity_credential DROP CONSTRAINT identity_credential_check;
ALTER TABLE secpal.identity_credential ADD CHECK (
    (aaguid IS NOT NULL AND metadata_serial IS NOT NULL AND NOT backup_eligible)
    OR (account_kind = 'user' AND aaguid IS NULL AND metadata_serial IS NULL
        AND attestation_chain_keys IS NULL AND attestation_batch_key IS NULL AND authenticator_version IS NULL)
);

ALTER VIEW secpal.eligible_identity_credential RENAME TO permitted_hardware_credential;
REVOKE SELECT ON secpal.permitted_hardware_credential FROM secpal_runtime;

CREATE VIEW secpal.eligible_identity_credential AS
SELECT h.id, h.account_id FROM secpal.permitted_hardware_credential h
JOIN secpal.identity_credential c ON c.id = h.id WHERE c.account_kind = 'administrator';

CREATE OR REPLACE VIEW secpal.administrator_assurance AS
SELECT account_id FROM secpal.eligible_identity_credential GROUP BY account_id HAVING count(*) >= 2;

CREATE OR REPLACE VIEW secpal.active_identity_credential AS
SELECT e.id, e.account_id, false AS ordinary FROM secpal.eligible_identity_credential e
UNION ALL
SELECT c.id, c.account_id, true
FROM secpal.identity_credential c JOIN secpal.live_user_identity u ON u.account_id = c.account_id
WHERE c.revoked_at IS NULL AND c.aaguid IS NULL AND u.state = 'active';

CREATE OR REPLACE VIEW secpal.live_user_session AS
SELECT s.*, u.display_name, u.origin
FROM secpal.identity_session s
JOIN secpal.live_user_identity u ON u.account_id = s.account_id AND u.generation = s.generation
JOIN secpal.identity_credential c ON c.id = s.credential_id AND c.account_id = s.account_id
WHERE u.state = 'active' AND c.aaguid IS NULL AND c.revoked_at IS NULL AND s.expires_at > clock_timestamp();

CREATE VIEW secpal.tenant_hardware_credential AS
SELECT h.id, h.account_id FROM secpal.permitted_hardware_credential h
JOIN secpal.live_user_identity u ON u.account_id = h.account_id WHERE u.state = 'active';

CREATE VIEW secpal.tenant_hardware_assurance AS
SELECT account_id FROM secpal.tenant_hardware_credential GROUP BY account_id HAVING count(*) >= 2;

CREATE VIEW secpal.tenant_hardware_metadata AS
SELECT serial, signed_blob, payload_digest FROM secpal.fido_metadata
WHERE (SELECT current FROM secpal.fido_metadata_status);

CREATE UNLOGGED TABLE secpal.tenant_hardware_challenge (
    session_hash bytea PRIMARY KEY REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish')),
    binding bytea CHECK (binding IS NULL OR octet_length(binding) = 32),
    options text NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK ((purpose = 'establish') = (binding IS NOT NULL))
);

CREATE UNLOGGED TABLE secpal.tenant_hardware_proof (
    session_hash bytea PRIMARY KEY REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    credential_id bytea NOT NULL REFERENCES secpal.identity_credential (id),
    expires_at timestamptz NOT NULL
);

CREATE FUNCTION secpal.active_tenant_session(session_key bytea, process uuid, site text)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.account_id FROM secpal.identity_session s
    JOIN secpal.active_identity_credential c ON c.id = s.credential_id AND c.account_id = s.account_id
    JOIN secpal.live_identity_generation g ON g.account_id = s.account_id AND g.generation = s.generation
    WHERE s.hash = session_key AND s.process_id = process AND g.origin = site AND s.expires_at > statement_timestamp();
$$;

CREATE FUNCTION secpal.has_tenant_hardware_proof(session_key bytea, owner_id uuid, installation_admin boolean)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM secpal.tenant_hardware_proof p
        JOIN secpal.identity_credential c ON c.id = p.credential_id AND c.account_id = owner_id
        WHERE p.session_hash = session_key AND p.expires_at > statement_timestamp()
        AND CASE WHEN installation_admin THEN
            EXISTS (SELECT 1 FROM secpal.administrator_assurance a WHERE a.account_id = owner_id)
            AND EXISTS (SELECT 1 FROM secpal.eligible_identity_credential h WHERE h.id = c.id)
        ELSE
            EXISTS (SELECT 1 FROM secpal.tenant_hardware_assurance a WHERE a.account_id = owner_id)
            AND EXISTS (SELECT 1 FROM secpal.tenant_hardware_credential h WHERE h.id = c.id)
        END
    );
$$;

CREATE FUNCTION secpal.register_tenant_hardware(session_key bytea, process uuid, site text,
    credential bytea, key_data bytea, counter bigint, model uuid, serial integer, batch text, chain text[], version bigint)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH added AS (
        INSERT INTO secpal.identity_credential (id, account_id, account_kind, public_key, signature_counter,
            aaguid, metadata_serial, attestation_batch_key, attestation_chain_keys, authenticator_version)
        SELECT credential, u.account_id, 'user', key_data, counter, model, serial, batch, chain, version
        FROM secpal.live_user_identity u
        WHERE u.account_id = secpal.active_tenant_session(session_key, process, site)
            AND NOT EXISTS (SELECT 1 FROM secpal.identity_credential c WHERE c.public_key = key_data)
            AND (SELECT count(*) FROM secpal.identity_credential c
                WHERE c.account_id = u.account_id AND c.aaguid IS NOT NULL AND c.revoked_at IS NULL) < 10
        ON CONFLICT DO NOTHING RETURNING id
    )
    SELECT EXISTS (SELECT 1 FROM added);
$$;

REVOKE ALL ON FUNCTION secpal.active_tenant_session(bytea, uuid, text),
    secpal.has_tenant_hardware_proof(bytea, uuid, boolean),
    secpal.register_tenant_hardware(bytea, uuid, text, bytea, bytea, bigint, uuid, integer, text, text[], bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.active_tenant_session(bytea, uuid, text),
    secpal.has_tenant_hardware_proof(bytea, uuid, boolean),
    secpal.register_tenant_hardware(bytea, uuid, text, bytea, bytea, bigint, uuid, integer, text, text[], bigint) TO secpal_runtime;
GRANT SELECT ON secpal.eligible_identity_credential, secpal.tenant_hardware_credential,
    secpal.tenant_hardware_assurance, secpal.tenant_hardware_metadata TO secpal_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON secpal.tenant_hardware_challenge, secpal.tenant_hardware_proof TO secpal_runtime;
GRANT SELECT ON secpal.tenant_hardware_challenge, secpal.tenant_hardware_proof TO secpal_backup;
