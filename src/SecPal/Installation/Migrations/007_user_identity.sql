-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.identity_account
    ALTER COLUMN activated_at DROP NOT NULL,
    ADD COLUMN kind text NOT NULL DEFAULT 'administrator' CHECK (kind IN ('administrator', 'user')),
    ADD CHECK (kind = 'user' OR activated_at IS NOT NULL),
    ADD UNIQUE (id, kind);

ALTER TABLE secpal.installation_identity_authority
    ADD COLUMN account_kind text GENERATED ALWAYS AS ('administrator'::text) STORED,
    ADD FOREIGN KEY (account_id, account_kind) REFERENCES secpal.identity_account (id, kind);

ALTER TABLE secpal.identity_credential
    ALTER COLUMN aaguid DROP NOT NULL,
    ALTER COLUMN metadata_serial DROP NOT NULL,
    ADD COLUMN account_kind text NOT NULL DEFAULT 'administrator',
    ADD COLUMN backup_eligible boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (account_id, account_kind) REFERENCES secpal.identity_account (id, kind),
    ADD CHECK (
        (account_kind = 'administrator' AND aaguid IS NOT NULL AND metadata_serial IS NOT NULL AND NOT backup_eligible)
        OR (account_kind = 'user' AND aaguid IS NULL AND metadata_serial IS NULL
            AND attestation_chain_keys IS NULL AND attestation_batch_key IS NULL AND authenticator_version IS NULL)
    );

ALTER TABLE secpal.identity_login_challenge
    ADD COLUMN issued_at timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE TABLE secpal.user_identity (
    account_id uuid PRIMARY KEY,
    account_kind text GENERATED ALWAYS AS ('user'::text) STORED,
    installation_id uuid NOT NULL REFERENCES secpal.installation (id),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 80 AND display_name !~ '[[:cntrl:]]'),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'suspended')),
    sign_in_since timestamptz NOT NULL DEFAULT clock_timestamp(),
    generation uuid NOT NULL DEFAULT gen_random_uuid(),
    FOREIGN KEY (account_id, account_kind) REFERENCES secpal.identity_account (id, kind)
);

CREATE VIEW secpal.live_user_identity AS
SELECT u.*, i.origin
FROM secpal.user_identity u JOIN secpal.live_installation_identity i ON i.id = u.installation_id;

CREATE VIEW secpal.active_identity_credential AS
SELECT e.id, e.account_id, false AS ordinary FROM secpal.eligible_identity_credential e
UNION ALL
SELECT c.id, c.account_id, true
FROM secpal.identity_credential c JOIN secpal.live_user_identity u ON u.account_id = c.account_id
WHERE c.revoked_at IS NULL AND u.state = 'active';

CREATE VIEW secpal.live_identity_generation AS
SELECT a.account_id, a.generation, i.origin, '-infinity'::timestamptz AS sign_in_since
FROM secpal.installation_identity_authority a JOIN secpal.live_installation_identity i ON i.id = a.installation_id
UNION ALL
SELECT account_id, generation, origin, sign_in_since FROM secpal.live_user_identity WHERE state = 'active';

CREATE VIEW secpal.live_user_session AS
SELECT s.*, u.display_name, u.origin
FROM secpal.identity_session s
JOIN secpal.live_user_identity u ON u.account_id = s.account_id AND u.generation = s.generation
JOIN secpal.identity_credential c ON c.id = s.credential_id AND c.account_id = s.account_id
WHERE u.state = 'active' AND c.revoked_at IS NULL AND s.expires_at > clock_timestamp();

CREATE UNLOGGED TABLE secpal.user_action_challenge (
    session_hash bytea PRIMARY KEY REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    options text NOT NULL,
    action jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE UNLOGGED TABLE secpal.user_enrollment (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES secpal.user_identity (account_id),
    generation uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('invite', 'recover', 'add')),
    expires_at timestamptz NOT NULL,
    code_hash bytea UNIQUE CHECK (octet_length(code_hash) = 32),
    browser_hash bytea UNIQUE CHECK (octet_length(browser_hash) = 32),
    process_id uuid,
    session_hash bytea REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    ceremony_id uuid,
    options text,
    options_expires_at timestamptz,
    credential_id bytea CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    public_key bytea,
    signature_counter bigint CHECK (signature_counter BETWEEN 0 AND 4294967295),
    backup_eligible boolean,
    approval text CHECK (approval ~ '^[0-9a-f]{64}$'),
    completed_at timestamptz,
    UNIQUE (account_id, purpose),
    CHECK ((code_hash IS NULL) <> (browser_hash IS NULL)),
    CHECK ((browser_hash IS NULL) = (process_id IS NULL)),
    CHECK ((purpose = 'add') = (session_hash IS NOT NULL)),
    CHECK ((options IS NULL) = (options_expires_at IS NULL)),
    CHECK ((credential_id IS NULL AND public_key IS NULL AND signature_counter IS NULL
                AND backup_eligible IS NULL AND approval IS NULL)
        OR (credential_id IS NOT NULL AND public_key IS NOT NULL AND signature_counter IS NOT NULL
                AND backup_eligible IS NOT NULL AND approval IS NOT NULL AND purpose <> 'add' AND completed_at IS NULL))
);

CREATE VIEW secpal.live_user_enrollment AS
SELECT r.id, r.account_id, r.purpose, r.expires_at, r.completed_at, r.browser_hash, r.process_id,
    r.options, r.options_expires_at, r.approval, r.generation, r.session_hash, r.ceremony_id,
    u.display_name, u.origin, u.state
FROM secpal.user_enrollment r
JOIN secpal.live_user_identity u ON u.account_id = r.account_id AND u.generation = r.generation
WHERE r.expires_at > clock_timestamp()
    AND (r.session_hash IS NULL OR EXISTS (SELECT 1 FROM secpal.live_user_session s WHERE s.hash = r.session_hash));

ALTER TABLE secpal.identity_security_event
    DROP CONSTRAINT identity_security_event_event_check,
    DROP CONSTRAINT identity_security_event_purpose_check,
    ADD CHECK (event IN ('renamed', 'revoked', 'issued', 'discarded', 'expired', 'activated', 'suspended', 'reactivated')),
    ADD CHECK (purpose IN ('add', 'quorum', 'full', 'restore', 'invite', 'recover')),
    ADD COLUMN actor_id uuid REFERENCES secpal.identity_account (id);

GRANT SELECT ON secpal.user_identity TO secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.live_user_identity, secpal.active_identity_credential, secpal.live_identity_generation,
    secpal.live_user_session, secpal.live_user_enrollment TO secpal_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON secpal.user_action_challenge TO secpal_runtime;
GRANT SELECT (id, account_id, generation, purpose, expires_at, completed_at, browser_hash, process_id, session_hash,
    ceremony_id, options, options_expires_at, approval) ON secpal.user_enrollment TO secpal_runtime;
GRANT UPDATE (ceremony_id, options, options_expires_at) ON secpal.user_enrollment TO secpal_runtime;
GRANT SELECT ON secpal.user_action_challenge, secpal.user_enrollment TO secpal_backup;

CREATE FUNCTION secpal.issue_user_enrollment(owner_id uuid, name text, operation text, code bytea,
    browser bytea, process uuid, session_key bytea, site text, actor uuid)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    owner_generation uuid;
    request_id uuid;
BEGIN
    SELECT id INTO installation FROM secpal.live_installation_identity WHERE origin = site;
    IF NOT FOUND OR operation NOT IN ('invite', 'recover', 'add') THEN RETURN NULL; END IF;
    IF operation = 'invite' AND owner_id IS NULL THEN
        owner_id := gen_random_uuid();
        INSERT INTO secpal.identity_account (id, kind, activated_at) VALUES (owner_id, 'user', NULL);
        INSERT INTO secpal.user_identity (account_id, installation_id, display_name) VALUES (owner_id, installation, name);
    END IF;
    SELECT generation INTO owner_generation FROM secpal.live_user_identity
    WHERE account_id = owner_id AND installation_id = installation
        AND CASE operation WHEN 'invite' THEN state = 'pending'
            WHEN 'recover' THEN state IN ('active', 'suspended') ELSE state = 'active' END;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF operation = 'add' AND NOT EXISTS (SELECT 1 FROM secpal.live_user_session s
        WHERE s.hash = session_key AND s.account_id = owner_id AND s.process_id = process AND s.origin = site)
    THEN RETURN NULL; END IF;

    WITH discarded AS (
        DELETE FROM secpal.user_enrollment
        WHERE account_id = owner_id AND purpose = operation RETURNING id, completed_at, expires_at
    )
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation, actor_id)
    SELECT installation, owner_id, CASE WHEN expires_at <= clock_timestamp() THEN 'expired' ELSE 'discarded' END,
        operation, id, owner_generation, actor
    FROM discarded WHERE completed_at IS NULL;

    INSERT INTO secpal.user_enrollment (account_id, generation, purpose, expires_at, code_hash, browser_hash, process_id, session_hash)
    VALUES (owner_id, owner_generation, operation, clock_timestamp() + interval '15 minutes', code, browser, process, session_key)
    RETURNING id INTO request_id;
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, purpose, transaction_id, generation, actor_id)
    VALUES (installation, owner_id, 'issued', operation, request_id, owner_generation, actor);
    RETURN request_id;
END;
$$;

CREATE FUNCTION secpal.redeem_user_enrollment(operation text, code bytea, browser bytea, process uuid, site text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH redeemed AS (
        UPDATE secpal.user_enrollment r SET code_hash = NULL, browser_hash = browser, process_id = process
        FROM secpal.live_user_enrollment u
        WHERE u.id = r.id AND r.code_hash = code AND r.purpose = operation AND operation IN ('invite', 'recover')
            AND u.origin = site AND r.expires_at > clock_timestamp()
        RETURNING r.id
    )
    SELECT EXISTS (SELECT 1 FROM redeemed);
$$;

CREATE FUNCTION secpal.stage_user_passkey(browser bytea, process uuid, ceremony uuid, site text, session_key bytea,
    credential bytea, key_data bytea, counter bigint, sync_eligible boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    enrollment secpal.user_enrollment%ROWTYPE;
    installation uuid;
    credential_reference uuid;
BEGIN
    SELECT r.* INTO enrollment FROM secpal.user_enrollment r
        JOIN secpal.live_user_enrollment v ON v.id = r.id
    WHERE v.browser_hash = browser AND v.process_id = process AND v.origin = site
        AND r.ceremony_id = ceremony AND r.options IS NULL
        AND r.session_hash IS NOT DISTINCT FROM session_key AND r.completed_at IS NULL
        AND r.credential_id IS NULL AND r.expires_at > clock_timestamp()
    FOR UPDATE OF r;
    IF NOT FOUND OR EXISTS (SELECT 1 FROM secpal.identity_credential c WHERE c.id = credential OR c.public_key = key_data)
    THEN RETURN false; END IF;
    SELECT installation_id INTO installation FROM secpal.user_identity WHERE account_id = enrollment.account_id;
    IF enrollment.purpose = 'add' THEN
        INSERT INTO secpal.identity_credential (id, account_id, account_kind, public_key, signature_counter, backup_eligible)
        VALUES (credential, enrollment.account_id, 'user', key_data, counter, sync_eligible)
        ON CONFLICT DO NOTHING RETURNING reference INTO credential_reference;
        IF NOT FOUND THEN RETURN false; END IF;
        UPDATE secpal.user_enrollment SET completed_at = clock_timestamp() WHERE id = enrollment.id;
        INSERT INTO secpal.identity_security_event
            (installation_id, account_id, event, purpose, transaction_id, credential_reference, generation, actor_id)
        VALUES (installation, enrollment.account_id, 'activated', 'add', enrollment.id,
            credential_reference, enrollment.generation, enrollment.account_id);
    ELSE
        UPDATE secpal.user_enrollment SET credential_id = credential, public_key = key_data,
            signature_counter = counter, backup_eligible = sync_eligible,
            approval = encode(sha256(convert_to(jsonb_build_array(
                installation, site, enrollment.account_id, enrollment.generation, enrollment.purpose, enrollment.id,
                encode(credential, 'hex'), encode(key_data, 'hex'), counter, sync_eligible
            )::text, 'UTF8')), 'hex')
        WHERE id = enrollment.id;
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.approve_user_enrollment(owner_id uuid, request_id uuid, fingerprint text, site text, actor uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    enrollment secpal.user_enrollment%ROWTYPE;
    installation uuid;
    new_generation uuid;
    credential_reference uuid;
BEGIN
    SELECT r.* INTO enrollment FROM secpal.user_enrollment r JOIN secpal.live_user_enrollment v ON v.id = r.id
    WHERE r.id = request_id AND r.account_id = owner_id AND v.origin = site AND r.approval = fingerprint
        AND r.purpose IN ('invite', 'recover') AND r.expires_at > clock_timestamp()
    FOR UPDATE OF r;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO secpal.identity_credential (id, account_id, account_kind, public_key, signature_counter, backup_eligible)
    VALUES (enrollment.credential_id, owner_id, 'user', enrollment.public_key, enrollment.signature_counter,
        enrollment.backup_eligible)
    ON CONFLICT DO NOTHING RETURNING reference INTO credential_reference;
    IF NOT FOUND THEN RETURN false; END IF;

    UPDATE secpal.user_identity SET generation = gen_random_uuid(), sign_in_since = clock_timestamp(),
        state = CASE WHEN enrollment.purpose = 'invite' THEN 'active' ELSE state END
    WHERE account_id = owner_id RETURNING installation_id, generation INTO installation, new_generation;
    IF enrollment.purpose = 'invite' THEN
        UPDATE secpal.identity_account SET activated_at = clock_timestamp() WHERE id = owner_id AND kind = 'user';
    ELSE
        UPDATE secpal.identity_credential SET revoked_at = clock_timestamp()
        WHERE account_id = owner_id AND id <> enrollment.credential_id AND revoked_at IS NULL;
        DELETE FROM secpal.identity_session WHERE account_id = owner_id;
    END IF;
    UPDATE secpal.user_enrollment SET completed_at = clock_timestamp(), generation = new_generation,
        credential_id = NULL, public_key = NULL, signature_counter = NULL, backup_eligible = NULL, approval = NULL
    WHERE id = enrollment.id;
    INSERT INTO secpal.identity_security_event
        (installation_id, account_id, event, purpose, transaction_id, credential_reference, credential_set, generation, actor_id)
    VALUES (installation, owner_id, 'activated', enrollment.purpose, enrollment.id, credential_reference,
        fingerprint, new_generation, actor);
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.change_user_state(owner_id uuid, desired text, site text, actor uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    new_generation uuid;
BEGIN
    UPDATE secpal.user_identity u SET state = desired, generation = gen_random_uuid(), sign_in_since = clock_timestamp()
    FROM secpal.live_installation_identity i
    WHERE u.account_id = owner_id AND u.installation_id = i.id AND i.origin = site
        AND (desired = 'suspended' AND u.state = 'active'
            OR desired = 'active' AND u.state = 'suspended' AND EXISTS (
                SELECT 1 FROM secpal.identity_credential c WHERE c.account_id = owner_id AND c.revoked_at IS NULL))
    RETURNING u.installation_id, u.generation INTO installation, new_generation;
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM secpal.identity_session WHERE account_id = owner_id;
    DELETE FROM secpal.user_enrollment WHERE account_id = owner_id;
    INSERT INTO secpal.identity_security_event (installation_id, account_id, event, generation, actor_id)
    VALUES (installation, owner_id, CASE desired WHEN 'active' THEN 'reactivated' ELSE 'suspended' END, new_generation, actor);
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.change_user_passkey(owner_id uuid, proof bytea, target uuid, new_label text, site text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    installation uuid;
    owner_generation uuid;
BEGIN
    SELECT u.installation_id, u.generation INTO installation, owner_generation
    FROM secpal.live_user_identity u JOIN secpal.identity_credential c ON c.account_id = u.account_id
    WHERE u.account_id = owner_id AND u.origin = site AND u.state = 'active' AND c.id = proof AND c.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN false; END IF;

    IF new_label IS NOT NULL THEN
        UPDATE secpal.identity_credential SET label = new_label
        WHERE account_id = owner_id AND reference = target AND revoked_at IS NULL;
    ELSE
        UPDATE secpal.identity_credential SET revoked_at = clock_timestamp()
        WHERE account_id = owner_id AND reference = target AND id <> proof AND revoked_at IS NULL;
    END IF;
    IF NOT FOUND THEN RETURN false; END IF;
    IF new_label IS NULL THEN
        UPDATE secpal.user_identity SET generation = gen_random_uuid(), sign_in_since = clock_timestamp()
        WHERE account_id = owner_id RETURNING generation INTO owner_generation;
        DELETE FROM secpal.identity_session WHERE account_id = owner_id;
        DELETE FROM secpal.user_enrollment WHERE account_id = owner_id;
    END IF;
    INSERT INTO secpal.identity_security_event
        (installation_id, account_id, event, credential_reference, generation, actor_id)
    VALUES (installation, owner_id, CASE WHEN new_label IS NULL THEN 'revoked' ELSE 'renamed' END,
        target, owner_generation, owner_id);
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION
    secpal.issue_user_enrollment(uuid, text, text, bytea, bytea, uuid, bytea, text, uuid),
    secpal.redeem_user_enrollment(text, bytea, bytea, uuid, text),
    secpal.stage_user_passkey(bytea, uuid, uuid, text, bytea, bytea, bytea, bigint, boolean),
    secpal.approve_user_enrollment(uuid, uuid, text, text, uuid),
    secpal.change_user_state(uuid, text, text, uuid),
    secpal.change_user_passkey(uuid, bytea, uuid, text, text)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    secpal.issue_user_enrollment(uuid, text, text, bytea, bytea, uuid, bytea, text, uuid),
    secpal.redeem_user_enrollment(text, bytea, bytea, uuid, text),
    secpal.stage_user_passkey(bytea, uuid, uuid, text, bytea, bytea, bytea, bigint, boolean),
    secpal.approve_user_enrollment(uuid, uuid, text, text, uuid),
    secpal.change_user_state(uuid, text, text, uuid),
    secpal.change_user_passkey(uuid, bytea, uuid, text, text)
TO secpal_runtime;
