-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.fido_metadata (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    serial integer CHECK (serial > 0),
    signed_blob text CHECK (octet_length(signed_blob) BETWEEN 1 AND 16777216),
    payload_digest bytea CHECK (octet_length(payload_digest) = 32),
    next_update date,
    checked_at timestamptz,
    database_oid oid,
    attempted_at timestamptz,
    refresh_failed boolean NOT NULL DEFAULT false,
    CHECK (num_nonnulls(serial, signed_blob, payload_digest, next_update, checked_at, database_oid) IN (0, 6))
);
INSERT INTO secpal.fido_metadata DEFAULT VALUES;

GRANT SELECT ON secpal.fido_metadata TO secpal_runtime, secpal_backup;
-- Keep the serial floor outside the runtime role's direct UPDATE authority.
CREATE FUNCTION secpal.accept_fido_metadata(number integer, blob text, digest bytea, update_date date)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH accepted AS (
        UPDATE secpal.fido_metadata
        SET serial = number, signed_blob = blob, payload_digest = digest, next_update = update_date,
            checked_at = clock_timestamp(), refresh_failed = false,
            database_oid = (SELECT oid FROM pg_database WHERE datname = current_database())
        WHERE singleton AND (serial IS NULL OR serial < number OR (serial = number AND payload_digest = digest))
        RETURNING singleton
    )
    SELECT EXISTS (SELECT 1 FROM accepted);
$$;

REVOKE ALL ON FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.accept_fido_metadata(integer, text, bytea, date) TO secpal_runtime;
GRANT UPDATE (attempted_at, refresh_failed) ON secpal.fido_metadata TO secpal_runtime;
