-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.installation_identity_authority
    ADD COLUMN generation uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD UNIQUE (installation_id, account_id);

ALTER TABLE secpal.identity_credential
    ADD COLUMN reference uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD COLUMN label text CHECK (char_length(label) BETWEEN 1 AND 80 AND label !~ '[[:cntrl:]]'),
    ADD COLUMN revoked_at timestamptz;

TRUNCATE secpal.identity_session, secpal.identity_login_challenge;
ALTER TABLE secpal.identity_session ADD COLUMN generation uuid NOT NULL;
ALTER TABLE secpal.identity_login_challenge ADD COLUMN generation uuid NOT NULL;

CREATE OR REPLACE VIEW secpal.eligible_identity_credential AS
SELECT c.id, c.account_id
FROM secpal.identity_credential c CROSS JOIN secpal.fido_metadata m
CROSS JOIN secpal.fido_metadata_status status
WHERE c.revoked_at IS NULL AND status.current AND c.aaguid = ANY(m.known_models)
    AND NOT EXISTS (
        SELECT 1 FROM jsonb_to_recordset(m.restrictions) AS r(
            model uuid, since timestamptz, batch text, certificate text, version bigint, attestation_only boolean)
        WHERE r.model = c.aaguid AND r.since <= statement_timestamp()
            AND (NOT r.attestation_only OR c.attested_at >= r.since)
            AND (r.version IS NULL OR c.authenticator_version IS NULL OR c.authenticator_version >= r.version)
            AND (r.batch IS NULL OR c.attestation_chain_keys IS NULL OR r.batch = c.attestation_batch_key
                OR r.batch = ANY(c.attestation_chain_keys))
            AND (r.certificate IS NULL OR c.attestation_chain_keys IS NULL OR r.certificate = ANY(c.attestation_chain_keys))
    );

CREATE TABLE secpal.identity_key_binding (
    installation_id uuid PRIMARY KEY REFERENCES secpal.installation (id),
    origin text NOT NULL,
    protected_binding text NOT NULL
);

GRANT SELECT ON secpal.identity_key_binding TO secpal_runtime, secpal_backup;
CREATE FUNCTION secpal.bind_identity_key_ring(installation uuid, site text, binding text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH bound AS (
        INSERT INTO secpal.identity_key_binding (installation_id, origin, protected_binding)
        SELECT id, origin, binding FROM secpal.live_installation_identity
        WHERE id = installation AND origin = site AND char_length(binding) BETWEEN 1 AND 2048
        ON CONFLICT DO NOTHING RETURNING installation_id
    )
    SELECT EXISTS (SELECT 1 FROM bound);
$$;
REVOKE ALL ON FUNCTION secpal.bind_identity_key_ring(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.bind_identity_key_ring(uuid, text, text) TO secpal_runtime;

CREATE UNLOGGED TABLE secpal.identity_management_challenge (
    session_hash bytea PRIMARY KEY CHECK (octet_length(session_hash) = 32),
    process_id uuid NOT NULL,
    options text NOT NULL,
    action text NOT NULL CHECK (action IN ('rename', 'revoke', 'add')),
    target uuid REFERENCES secpal.identity_credential (reference),
    label text CHECK (char_length(label) BETWEEN 1 AND 80 AND label !~ '[[:cntrl:]]'),
    expires_at timestamptz NOT NULL,
    CHECK ((target IS NULL) = (action = 'add')),
    CHECK ((label IS NOT NULL) = (action = 'rename'))
);

CREATE UNLOGGED TABLE secpal.identity_recovery (
    installation_id uuid PRIMARY KEY,
    account_id uuid NOT NULL,
    id uuid NOT NULL UNIQUE,
    origin text NOT NULL,
    generation uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('add', 'quorum', 'full', 'restore')),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    code_hash bytea UNIQUE CHECK (octet_length(code_hash) = 32),
    browser_hash bytea UNIQUE CHECK (octet_length(browser_hash) = 32),
    process_id uuid,
    survivor bytea,
    proof_at timestamptz,
    options text,
    options_expires_at timestamptz,
    FOREIGN KEY (installation_id, account_id)
        REFERENCES secpal.installation_identity_authority (installation_id, account_id),
    FOREIGN KEY (survivor, account_id) REFERENCES secpal.identity_credential (id, account_id),
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '15 minutes 1 second'),
    CHECK ((code_hash IS NULL) <> (browser_hash IS NULL)),
    CHECK ((browser_hash IS NULL) = (process_id IS NULL)),
    CHECK ((survivor IS NOT NULL) = (purpose IN ('add', 'quorum'))),
    CHECK (proof_at IS NULL OR survivor IS NOT NULL),
    CHECK ((options IS NULL AND options_expires_at IS NULL)
        OR (options IS NOT NULL AND options_expires_at IS NOT NULL AND browser_hash IS NOT NULL
            AND options_expires_at <= expires_at))
);

CREATE UNLOGGED TABLE secpal.identity_recovery_credential (
    recovery_id uuid NOT NULL REFERENCES secpal.identity_recovery (id) ON DELETE CASCADE,
    slot integer NOT NULL CHECK (slot IN (1, 2)),
    id bytea NOT NULL CHECK (octet_length(id) BETWEEN 1 AND 1023),
    public_key bytea NOT NULL,
    registration_options text NOT NULL,
    registration_response text NOT NULL,
    PRIMARY KEY (recovery_id, slot),
    UNIQUE (recovery_id, id),
    UNIQUE (recovery_id, public_key)
);

CREATE UNLOGGED TABLE secpal.identity_recovery_completion (
    browser_hash bytea PRIMARY KEY CHECK (octet_length(browser_hash) = 32),
    process_id uuid NOT NULL,
    origin text NOT NULL,
    id uuid NOT NULL UNIQUE,
    purpose text NOT NULL CHECK (purpose IN ('add', 'quorum', 'full', 'restore')),
    expires_at timestamptz NOT NULL
);
GRANT SELECT ON secpal.identity_recovery_completion TO secpal_runtime;
-- Permit the backup role to take schema locks. Production dumps omit these rows.
GRANT SELECT ON secpal.identity_management_challenge, secpal.identity_recovery,
    secpal.identity_recovery_credential, secpal.identity_recovery_completion TO secpal_backup;

CREATE TABLE secpal.identity_security_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES secpal.installation (id),
    account_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    event text NOT NULL CHECK (event IN ('renamed', 'revoked', 'issued', 'discarded', 'expired', 'activated')),
    purpose text CHECK (purpose IN ('add', 'quorum', 'full', 'restore')),
    transaction_id uuid,
    credential_reference uuid REFERENCES secpal.identity_credential (reference),
    credential_set text CHECK (credential_set ~ '^[0-9a-f]{64}$'),
    generation uuid NOT NULL
);

GRANT SELECT ON secpal.identity_security_event TO secpal_backup;
GRANT SELECT, INSERT, UPDATE, DELETE ON secpal.identity_management_challenge TO secpal_runtime;
GRANT SELECT (installation_id, account_id, id, origin, generation, purpose, issued_at, expires_at,
    browser_hash, process_id, survivor, proof_at, options, options_expires_at) ON secpal.identity_recovery TO secpal_runtime;
GRANT UPDATE (proof_at, options, options_expires_at) ON secpal.identity_recovery TO secpal_runtime;
GRANT SELECT, INSERT ON secpal.identity_recovery_credential TO secpal_runtime;
CREATE FUNCTION secpal.redeem_identity_recovery(code bytea, browser bytea, process uuid, site text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH redeemed AS (
        UPDATE secpal.identity_recovery r SET code_hash = NULL, browser_hash = browser, process_id = process
        FROM secpal.installation_identity_authority a
        WHERE r.code_hash = code AND r.origin = site AND r.expires_at > clock_timestamp()
            AND r.installation_id = a.installation_id AND r.account_id = a.account_id AND r.generation = a.generation
            AND (r.purpose = 'restore') = NOT EXISTS (
                SELECT 1 FROM secpal.live_installation_identity i WHERE i.id = r.installation_id AND i.origin = r.origin)
        RETURNING r.id
    )
    SELECT EXISTS (SELECT 1 FROM redeemed);
$$;
REVOKE ALL ON FUNCTION secpal.redeem_identity_recovery(bytea, bytea, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.redeem_identity_recovery(bytea, bytea, uuid, text) TO secpal_runtime;

-- The web role can stage an addition only. Local recovery issuance and credential
-- activation remain with the deployment authority.
CREATE FUNCTION secpal.stage_authenticator_addition(browser bytea, process uuid, proof bytea, site text)
RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH issued AS (
        INSERT INTO secpal.identity_recovery (installation_id, account_id, id, origin, generation, purpose,
            expires_at, browser_hash, process_id, survivor, proof_at)
        SELECT i.id, a.account_id, gen_random_uuid(), site, a.generation, 'add',
            statement_timestamp() + interval '15 minutes', browser, process, proof, statement_timestamp()
        FROM secpal.live_installation_identity i
        JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
        JOIN secpal.administrator_assurance q ON q.account_id = a.account_id
        JOIN secpal.eligible_identity_credential e ON e.account_id = a.account_id
        WHERE i.origin = site AND e.id = proof
        ON CONFLICT DO NOTHING RETURNING *
    ), logged AS (
        INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation)
        SELECT installation_id, account_id, 'issued', purpose, id, generation FROM issued
    )
    SELECT id FROM issued;
$$;
REVOKE ALL ON FUNCTION secpal.stage_authenticator_addition(bytea, uuid, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.stage_authenticator_addition(bytea, uuid, bytea, text) TO secpal_runtime;

CREATE FUNCTION secpal.change_authenticator(owner_id uuid, proof bytea, target uuid, new_label text, site text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    authority_generation uuid;
BEGIN
    SELECT i.id, a.generation INTO installation, authority_generation
    FROM secpal.live_installation_identity i
    JOIN secpal.installation_identity_authority a ON a.installation_id = i.id
    JOIN secpal.administrator_assurance q ON q.account_id = a.account_id
    JOIN secpal.eligible_identity_credential e ON e.account_id = a.account_id
    WHERE a.account_id = owner_id AND i.origin = site AND e.id = proof;
    IF NOT FOUND THEN RETURN false; END IF;

    IF new_label IS NOT NULL THEN
        UPDATE secpal.identity_credential SET label = new_label
        WHERE reference = target AND account_id = owner_id AND revoked_at IS NULL;
    ELSE
        UPDATE secpal.identity_credential SET revoked_at = clock_timestamp()
        WHERE reference = target AND account_id = owner_id AND id <> proof AND revoked_at IS NULL;
    END IF;
    IF NOT FOUND THEN RETURN false; END IF;

    IF new_label IS NULL THEN
        UPDATE secpal.installation_identity_authority SET generation = gen_random_uuid()
        WHERE installation_id = installation RETURNING generation INTO authority_generation;
        DELETE FROM secpal.identity_session WHERE account_id = owner_id;
    END IF;
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, credential_reference, generation)
    VALUES (installation, owner_id, CASE WHEN new_label IS NULL THEN 'revoked' ELSE 'renamed' END,
        target, authority_generation);
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION secpal.change_authenticator(uuid, bytea, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.change_authenticator(uuid, bytea, uuid, text, text) TO secpal_runtime;

CREATE FUNCTION secpal.prune_identity_recovery()
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH receipts AS (
        DELETE FROM secpal.identity_recovery_completion WHERE expires_at <= clock_timestamp()
    ), expired AS (
        DELETE FROM secpal.identity_recovery r USING secpal.installation_identity_authority a
        WHERE r.installation_id = a.installation_id
            AND (r.expires_at <= clock_timestamp() OR r.generation <> a.generation)
        RETURNING r.*
    )
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation)
    SELECT installation_id, account_id, 'expired', purpose, id, generation FROM expired;
$$;
REVOKE ALL ON FUNCTION secpal.prune_identity_recovery() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.prune_identity_recovery() TO secpal_runtime;
