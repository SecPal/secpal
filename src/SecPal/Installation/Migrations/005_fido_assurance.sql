-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

GRANT USAGE ON SCHEMA secpal TO secpal_fido_updater;
REVOKE ALL ON secpal.fido_metadata FROM secpal_runtime;
REVOKE UPDATE (attempted_at, refresh_failed) ON secpal.fido_metadata FROM secpal_runtime;
DROP FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date);

ALTER TABLE secpal.fido_metadata
    ADD COLUMN known_models uuid[],
    ADD COLUMN restrictions jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN retry_at timestamptz,
    ADD COLUMN outcome text NOT NULL DEFAULT 'pending'
        CHECK (outcome IN ('pending', 'accepted', 'unchanged', 'fetch_failed', 'validation_failed'));
-- The previous release allowed the web role to assert freshness. Require a verified check
-- under the new authority before using the retained serial floor or granting access.
UPDATE secpal.fido_metadata SET attempted_at = NULL, outcome = 'pending';

ALTER TABLE secpal.identity_credential
    ADD COLUMN attestation_batch_key text,
    ADD COLUMN attestation_chain_keys text[],
    ADD COLUMN authenticator_version bigint CHECK (authenticator_version >= 0);
ALTER TABLE secpal.identity_credential ADD UNIQUE (id, account_id);
-- These transient sessions predate credential binding and cannot be carried forward.
TRUNCATE secpal.identity_session;
ALTER TABLE secpal.identity_session ADD COLUMN credential_id bytea NOT NULL;
ALTER TABLE secpal.identity_session ADD FOREIGN KEY (credential_id, account_id)
    REFERENCES secpal.identity_credential (id, account_id);

CREATE VIEW secpal.fido_metadata_status AS
SELECT outcome, checked_at, retry_at,
    CASE WHEN retry_at > clock_timestamp() THEN 'retry_deferred'
        WHEN attempted_at > clock_timestamp() - interval '1 hour' THEN 'schedule_skipped'
        WHEN known_models IS NOT NULL AND outcome IN ('accepted', 'unchanged')
            AND checked_at > clock_timestamp() - interval '24 hours'
            AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
            AND database_oid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
        THEN 'schedule_skipped' ELSE 'due' END AS schedule,
    COALESCE(known_models IS NOT NULL AND checked_at > clock_timestamp() - interval '48 hours'
        AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
        AND database_oid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()), false) AS current
FROM secpal.fido_metadata WHERE singleton;

CREATE VIEW secpal.eligible_identity_credential AS
SELECT c.id, c.account_id
FROM secpal.identity_credential c CROSS JOIN secpal.fido_metadata m
CROSS JOIN secpal.fido_metadata_status status
WHERE status.current AND c.aaguid = ANY(m.known_models)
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

CREATE VIEW secpal.administrator_assurance AS
SELECT account_id FROM secpal.eligible_identity_credential GROUP BY account_id HAVING count(*) >= 2;

CREATE FUNCTION secpal.accept_fido_metadata(number integer, blob text, digest bytea, update_date date,
    models uuid[], rules jsonb, refresh_outcome text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(50500847412);
    UPDATE secpal.fido_metadata
    SET serial = number, signed_blob = blob, payload_digest = digest, next_update = update_date,
        checked_at = clock_timestamp(), refresh_failed = false, retry_at = NULL, outcome = refresh_outcome,
        database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()), known_models = models,
        restrictions = (
            SELECT coalesce(jsonb_agg(DISTINCT restriction), '[]'::jsonb)
            FROM jsonb_array_elements(restrictions || rules) AS restriction
            WHERE (restriction->>'since')::timestamptz <= statement_timestamp()
                OR rules @> jsonb_build_array(restriction)
        )
    WHERE singleton AND (serial IS NULL OR serial < number OR (serial = number AND payload_digest = digest))
        AND refresh_outcome IN ('accepted', 'unchanged');
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date, uuid[], jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date, uuid[], jsonb, text) TO secpal_fido_updater;
GRANT SELECT ON secpal.fido_metadata, secpal.fido_metadata_status TO secpal_fido_updater;
GRANT UPDATE (attempted_at, refresh_failed, retry_at, outcome) ON secpal.fido_metadata TO secpal_fido_updater;
GRANT SELECT ON secpal.fido_metadata_status, secpal.eligible_identity_credential, secpal.administrator_assurance TO secpal_runtime;
