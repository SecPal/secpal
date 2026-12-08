-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Ordinary passkey changes rotate the session generation. Only full personal
-- identity recovery calls for reconciliation of previously granted authority.
ALTER TABLE secpal.user_identity ADD COLUMN authority_epoch uuid NOT NULL DEFAULT gen_random_uuid();

CREATE OR REPLACE VIEW secpal.live_user_identity AS
SELECT u.account_id, u.account_kind, u.installation_id, u.display_name, u.state, u.sign_in_since, u.generation,
    i.origin, u.authority_epoch
FROM secpal.user_identity u JOIN secpal.live_installation_identity i ON i.id = u.installation_id;

CREATE FUNCTION secpal.invalidate_recovered_user_authority()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.user_identity SET authority_epoch = gen_random_uuid() WHERE account_id = NEW.account_id;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.invalidate_recovered_user_authority() FROM PUBLIC;

CREATE TRIGGER reconcile_recovered_user_authority
AFTER UPDATE OF completed_at ON secpal.user_enrollment FOR EACH ROW
WHEN (OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL AND NEW.purpose = 'recover')
EXECUTE FUNCTION secpal.invalidate_recovered_user_authority();

CREATE TABLE secpal.tenant_hardware_set (
    account_id uuid PRIMARY KEY REFERENCES secpal.user_identity (account_id),
    id uuid NOT NULL UNIQUE,
    first_key bytea NOT NULL,
    second_key bytea NOT NULL CHECK (first_key <> second_key),
    FOREIGN KEY (first_key, account_id) REFERENCES secpal.identity_credential (id, account_id),
    FOREIGN KEY (second_key, account_id) REFERENCES secpal.identity_credential (id, account_id)
);

CREATE OR REPLACE VIEW secpal.tenant_hardware_assurance AS
SELECT s.account_id
FROM secpal.tenant_hardware_set s
JOIN secpal.tenant_hardware_credential a ON (a.account_id, a.id) = (s.account_id, s.first_key)
JOIN secpal.tenant_hardware_credential b ON (b.account_id, b.id) = (s.account_id, s.second_key);

CREATE VIEW secpal.approved_tenant_hardware_key AS
SELECT h.id, h.account_id, s.id AS set_id
FROM secpal.tenant_hardware_set s
JOIN secpal.tenant_hardware_assurance established ON established.account_id = s.account_id
JOIN secpal.tenant_hardware_credential h ON h.account_id = s.account_id AND h.id IN (s.first_key, s.second_key);

CREATE UNLOGGED TABLE secpal.tenant_hardware_set_request (
    account_id uuid PRIMARY KEY REFERENCES secpal.user_identity (account_id),
    id uuid NOT NULL UNIQUE,
    session_hash bytea NOT NULL REFERENCES secpal.identity_session (hash) ON DELETE CASCADE,
    previous_set uuid,
    first_key bytea NOT NULL,
    second_key bytea NOT NULL CHECK (first_key <> second_key),
    kind text NOT NULL CHECK (kind IN ('initial', 'replacement', 'recovery')),
    approval text NOT NULL CHECK (approval ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    survivor_verified_at timestamptz,
    FOREIGN KEY (first_key, account_id) REFERENCES secpal.identity_credential (id, account_id),
    FOREIGN KEY (second_key, account_id) REFERENCES secpal.identity_credential (id, account_id)
);

ALTER TABLE secpal.tenant_hardware_proof ADD COLUMN set_id uuid;
DELETE FROM secpal.tenant_hardware_proof;
ALTER TABLE secpal.tenant_hardware_challenge DROP CONSTRAINT tenant_hardware_challenge_purpose_check,
    DROP CONSTRAINT tenant_hardware_challenge_check,
    ADD CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish', 'approve-set',
        'approve-replacement', 'verify-replacement-survivor', 'request-tenant-recovery', 'approve-tenant-recovery')),
    ADD CHECK ((purpose NOT IN ('enroll-proof', 'register', 'prove')) = (binding IS NOT NULL));
DELETE FROM secpal.tenant_hardware_challenge;

CREATE OR REPLACE FUNCTION secpal.has_tenant_hardware_proof(session_key bytea, owner_id uuid, installation_admin boolean)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM secpal.tenant_hardware_proof p
        JOIN secpal.identity_credential c ON c.id = p.credential_id AND c.account_id = owner_id
        WHERE p.session_hash = session_key AND p.expires_at > statement_timestamp()
        AND CASE WHEN installation_admin THEN p.set_id IS NULL
            AND EXISTS (SELECT 1 FROM secpal.administrator_assurance a WHERE a.account_id = owner_id)
            AND EXISTS (SELECT 1 FROM secpal.eligible_identity_credential h WHERE h.id = c.id)
        ELSE EXISTS (SELECT 1 FROM secpal.approved_tenant_hardware_key h WHERE (h.id, h.set_id) = (c.id, p.set_id)) END
    );
$$;

ALTER TABLE secpal.identity_security_event DROP CONSTRAINT identity_security_event_purpose_check,
    ADD CHECK (purpose IN ('add', 'quorum', 'full', 'restore', 'invite', 'recover',
        'tenant-hardware-initial', 'tenant-hardware-replacement', 'tenant-hardware-recovery'));

CREATE FUNCTION secpal.stage_tenant_hardware_set(session_key bytea, process uuid, site text, first_ref uuid, second_ref uuid)
RETURNS TABLE (request_id uuid, fingerprint text, purpose text, identity_id uuid, first_reference uuid, second_reference uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    owner_id uuid := secpal.active_tenant_session(session_key, process, site);
    request uuid := gen_random_uuid();
    prior secpal.tenant_hardware_set%ROWTYPE;
    first_device secpal.identity_credential%ROWTYPE;
    second_device secpal.identity_credential%ROWTYPE;
    kind text;
    digest text;
BEGIN
    SELECT c.* INTO first_device FROM secpal.identity_credential c
    JOIN secpal.tenant_hardware_credential h ON h.id = c.id
    WHERE c.reference = first_ref AND c.account_id = owner_id;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT c.* INTO second_device FROM secpal.identity_credential c
    JOIN secpal.tenant_hardware_credential h ON h.id = c.id
    WHERE c.reference = second_ref AND c.account_id = owner_id AND c.id <> first_device.id
        AND c.public_key <> first_device.public_key;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT * INTO prior FROM secpal.tenant_hardware_set WHERE account_id = owner_id;
    IF prior.id IS NULL THEN
        kind := 'initial';
    ELSIF EXISTS (SELECT 1 FROM secpal.tenant_hardware_assurance a WHERE a.account_id = owner_id) THEN
        IF (first_device.id IN (prior.first_key, prior.second_key)) =
            (second_device.id IN (prior.first_key, prior.second_key)) THEN RETURN; END IF;
        kind := 'replacement';
    ELSE
        kind := 'recovery';
    END IF;

    digest := encode(sha256(convert_to(jsonb_build_array('SecPal tenant hardware approval v1', request, site, owner_id,
        kind, prior.id, encode(first_device.id, 'hex'), encode(first_device.public_key, 'hex'),
        encode(second_device.id, 'hex'), encode(second_device.public_key, 'hex'))::text, 'UTF8')), 'hex');
    INSERT INTO secpal.tenant_hardware_set_request
        (account_id, id, session_hash, previous_set, first_key, second_key, kind, approval, expires_at)
    VALUES (owner_id, request, session_key, prior.id, first_device.id, second_device.id, kind, digest,
        statement_timestamp() + interval '15 minutes')
    ON CONFLICT (account_id) DO UPDATE SET id = excluded.id, session_hash = excluded.session_hash,
        previous_set = excluded.previous_set, first_key = excluded.first_key, second_key = excluded.second_key,
        kind = excluded.kind, approval = excluded.approval, expires_at = excluded.expires_at, survivor_verified_at = NULL;
    RETURN QUERY SELECT request, digest, kind, owner_id, first_device.reference, second_device.reference;
END;
$$;

CREATE FUNCTION secpal.tenant_hardware_replacement_key(session_key bytea, process uuid, site text,
    request uuid, fingerprint text, retained boolean)
RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT h.id FROM secpal.tenant_hardware_set_request r
    JOIN secpal.approved_tenant_hardware_key h ON h.account_id = r.account_id AND h.set_id = r.previous_set
    WHERE r.id = request AND r.approval = fingerprint AND r.kind = 'replacement' AND r.session_hash = session_key
        AND r.account_id = secpal.active_tenant_session(session_key, process, site)
        AND r.expires_at > statement_timestamp() AND retained = (h.id IN (r.first_key, r.second_key));
$$;

CREATE FUNCTION secpal.verify_tenant_hardware_survivor(session_key bytea, process uuid, site text, request uuid, fingerprint text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid := secpal.active_tenant_session(session_key, process, site);
BEGIN
    IF NOT secpal.has_tenant_hardware_proof(session_key, actor, false) THEN RETURN false; END IF;
    UPDATE secpal.tenant_hardware_set_request r SET survivor_verified_at = statement_timestamp()
    FROM secpal.tenant_hardware_proof p
    WHERE r.id = request AND r.approval = fingerprint AND r.kind = 'replacement' AND r.account_id = actor
        AND r.session_hash = session_key AND r.expires_at > statement_timestamp() AND p.session_hash = session_key
        AND p.set_id = r.previous_set AND p.credential_id IN (r.first_key, r.second_key);
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM secpal.tenant_hardware_proof WHERE session_hash = session_key;
    RETURN true;
END;
$$;

CREATE FUNCTION secpal.approve_tenant_hardware_set(session_key bytea, process uuid, site text,
    request uuid, fingerprint text, routine boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor uuid := secpal.active_tenant_session(session_key, process, site);
    pending secpal.tenant_hardware_set_request%ROWTYPE;
    prior secpal.tenant_hardware_set%ROWTYPE;
    quorum boolean;
    installation uuid;
BEGIN
    SELECT * INTO pending FROM secpal.tenant_hardware_set_request
    WHERE id = request AND approval = fingerprint AND expires_at > statement_timestamp() FOR UPDATE;
    IF NOT FOUND OR routine <> (pending.kind = 'replacement')
        OR secpal.active_tenant_session(pending.session_hash, process, site) IS DISTINCT FROM pending.account_id
        OR NOT secpal.has_tenant_hardware_proof(session_key, actor, NOT routine) THEN RETURN false; END IF;

    SELECT u.installation_id INTO installation FROM secpal.live_user_identity u WHERE u.account_id = pending.account_id;
    SELECT * INTO prior FROM secpal.tenant_hardware_set WHERE account_id = pending.account_id;
    SELECT EXISTS (SELECT 1 FROM secpal.tenant_hardware_assurance a WHERE a.account_id = pending.account_id) INTO quorum;
    IF pending.previous_set IS DISTINCT FROM prior.id OR quorum <> routine
        OR (SELECT count(*) FROM secpal.tenant_hardware_credential h
            WHERE h.account_id = pending.account_id AND h.id IN (pending.first_key, pending.second_key)) <> 2
        THEN RETURN false; END IF;

    IF routine THEN
        IF actor IS DISTINCT FROM pending.account_id OR session_key <> pending.session_hash
            OR pending.survivor_verified_at IS NULL
            OR pending.survivor_verified_at <= statement_timestamp() - interval '5 minutes'
            OR NOT EXISTS (SELECT 1 FROM secpal.tenant_hardware_proof p
                WHERE p.session_hash = session_key AND p.set_id = prior.id AND p.credential_id NOT IN (pending.first_key, pending.second_key))
        THEN RETURN false; END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM secpal.installation_identity_authority a
        WHERE a.installation_id = installation AND a.account_id = actor) THEN RETURN false;
    END IF;

    INSERT INTO secpal.tenant_hardware_set VALUES (pending.account_id, pending.id, pending.first_key, pending.second_key)
    ON CONFLICT (account_id) DO UPDATE SET id = excluded.id, first_key = excluded.first_key, second_key = excluded.second_key;

    UPDATE secpal.identity_credential SET revoked_at = statement_timestamp()
    WHERE account_id = pending.account_id AND id IN (prior.first_key, prior.second_key)
        AND id NOT IN (pending.first_key, pending.second_key) AND revoked_at IS NULL;
    DELETE FROM secpal.tenant_hardware_proof p
    WHERE p.session_hash = session_key OR p.set_id = prior.id;
    DELETE FROM secpal.tenant_hardware_set_request WHERE account_id = pending.account_id;

    INSERT INTO secpal.identity_security_event
        (installation_id, account_id, event, purpose, transaction_id, credential_set, generation, actor_id)
    SELECT installation, u.account_id, 'activated', 'tenant-hardware-' || pending.kind, pending.id, pending.approval, u.generation, actor
    FROM secpal.user_identity u WHERE u.account_id = pending.account_id;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION secpal.stage_tenant_hardware_set(bytea, uuid, text, uuid, uuid),
    secpal.tenant_hardware_replacement_key(bytea, uuid, text, uuid, text, boolean),
    secpal.verify_tenant_hardware_survivor(bytea, uuid, text, uuid, text),
    secpal.approve_tenant_hardware_set(bytea, uuid, text, uuid, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.stage_tenant_hardware_set(bytea, uuid, text, uuid, uuid),
    secpal.tenant_hardware_replacement_key(bytea, uuid, text, uuid, text, boolean),
    secpal.verify_tenant_hardware_survivor(bytea, uuid, text, uuid, text),
    secpal.approve_tenant_hardware_set(bytea, uuid, text, uuid, text, boolean) TO secpal_runtime;
GRANT SELECT ON secpal.approved_tenant_hardware_key TO secpal_runtime;
GRANT SELECT ON secpal.tenant_hardware_set, secpal.tenant_hardware_set_request TO secpal_backup;
