-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Only the isolated qualification build. Do not convert an existing cache.
DROP FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date, uuid[], jsonb, text);
REVOKE UPDATE (attempted_at, refresh_failed, retry_at, outcome) ON secpal.fido_metadata FROM secpal_fido_updater;
DROP VIEW secpal.tenant_hardware_metadata;
ALTER TABLE secpal.fido_metadata
    DROP CONSTRAINT fido_metadata_check,
    DROP COLUMN signed_blob,
    ADD COLUMN source_digest bytea CHECK (octet_length(source_digest) = 32),
    ADD COLUMN source_outcome text CHECK (source_outcome IN ('accepted', 'unchanged')),
    ADD CHECK (num_nonnulls(serial, payload_digest, next_update, checked_at, database_oid,
        source_digest, source_outcome) IN (0, 7));

-- All existing credential, assurance and proof views still depend on this
-- view. A failed verification closes eligibility but never clears the floor.
CREATE OR REPLACE VIEW secpal.fido_metadata_status AS
SELECT outcome, checked_at, retry_at, 'local'::text AS schedule,
    coalesce(known_models IS NOT NULL AND NOT refresh_failed AND outcome = source_outcome
        AND checked_at <= clock_timestamp() AND checked_at > clock_timestamp() - interval '48 hours'
        AND next_update >= (clock_timestamp() AT TIME ZONE 'UTC')::date
        AND database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()), false) AS current
FROM secpal.fido_metadata WHERE singleton;

CREATE VIEW secpal.nfc64_fido_revision AS
SELECT encode(source_digest, 'hex') AS source, outcome, checked_at, serial, encode(payload_digest, 'hex') AS digest, next_update
FROM secpal.fido_metadata WHERE singleton AND (SELECT current FROM secpal.fido_metadata_status);
GRANT SELECT ON secpal.nfc64_fido_revision TO secpal_runtime;

CREATE FUNCTION secpal.nfc64_project_fido(source bytea, confirmed timestamptz, number integer,
    digest bytea, update_date date, models uuid[], rules jsonb, result text)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(50500847412);
    UPDATE secpal.fido_metadata
    SET serial = number, payload_digest = digest, next_update = update_date, checked_at = confirmed,
        source_digest = source, source_outcome = result, refresh_failed = false, retry_at = NULL, outcome = result,
        database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()), known_models = models,
        restrictions = (
            SELECT coalesce(jsonb_agg(DISTINCT restriction), '[]'::jsonb)
            FROM jsonb_array_elements(restrictions || rules) AS restriction
            WHERE (restriction->>'since')::timestamptz <= statement_timestamp()
                OR rules @> jsonb_build_array(restriction)
        )
    WHERE singleton AND result IN ('accepted', 'unchanged') AND isfinite(confirmed) AND isfinite(update_date)
        AND confirmed <= clock_timestamp() AND confirmed > clock_timestamp() - interval '48 hours'
        AND update_date >= (clock_timestamp() AT TIME ZONE 'UTC')::date
        AND EXISTS (SELECT FROM secpal.nfc64_installation n JOIN secpal.installation i ON i.id = n.installation_id
            WHERE n.database_oid = (SELECT oid FROM pg_database WHERE datname = current_database()))
        AND (serial IS NULL OR (source_digest = source AND checked_at <= confirmed
            AND (checked_at < confirmed OR (serial = number AND source_outcome = result))
            AND (serial < number OR (serial = number AND payload_digest = digest AND next_update = update_date))));
    RETURN FOUND;
END;
$$;

CREATE FUNCTION secpal.nfc64_reject_fido() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE secpal.fido_metadata SET refresh_failed = true, outcome = 'validation_failed' WHERE singleton;
$$;
REVOKE ALL ON FUNCTION secpal.nfc64_project_fido(bytea, timestamptz, integer, bytea, date, uuid[], jsonb, text),
    secpal.nfc64_reject_fido() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.nfc64_project_fido(bytea, timestamptz, integer, bytea, date, uuid[], jsonb, text),
    secpal.nfc64_reject_fido() TO secpal_fido_updater;
