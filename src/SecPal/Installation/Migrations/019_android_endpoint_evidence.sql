-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.work_endpoint
    ADD COLUMN application_id text CHECK (application_id = 'io.secpal'),
    ADD COLUMN attestation_security_level text CHECK (attestation_security_level IN ('TRUSTED_ENVIRONMENT', 'STRONG_BOX')),
    ADD COLUMN keymint_security_level text CHECK (keymint_security_level = attestation_security_level),
    ADD COLUMN key_origin text CHECK (key_origin = 'GENERATED'),
    ADD COLUMN verified_boot_state text CHECK (verified_boot_state IN ('VERIFIED', 'SELF_SIGNED')),
    ADD COLUMN device_locked boolean CHECK (device_locked),
    ADD CHECK (num_nonnulls(application_id, attestation_security_level, keymint_security_level,
        key_origin, verified_boot_state, device_locked) IN (0, 6));

-- Historical evidence lacks the inputs for the new policy. Preserve the records
-- and approval history, but require a new key and enrollment for online authority.
DELETE FROM secpal.work_endpoint_live;

DROP FUNCTION secpal.register_work_endpoint(uuid, text, bytea, bytea, bytea, bigint, bytea, integer,
    integer, integer, integer, text[], timestamptz);

CREATE FUNCTION secpal.register_work_endpoint(installation uuid, site text, key_hash bytea, cert_hash bytea,
    signer bytea, version bigint, os_key bytea, android_version integer, system_patch integer,
    firmware_patch integer, kernel_patch integer, serials text[], expires timestamptz,
    package_name text, attestation_level text, keymint_level text, origin_of_key text, boot_state text, locked boolean)
RETURNS uuid
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH added AS (
        INSERT INTO secpal.work_endpoint (installation_id, public_key_hash, certificate_hash, application_signer,
            application_version, boot_key, os_version, os_patch, vendor_patch, boot_patch,
            attestation_serials, evidence_expires_at, application_id, attestation_security_level,
            keymint_security_level, key_origin, verified_boot_state, device_locked)
        SELECT i.id, key_hash, cert_hash, signer, version, os_key, android_version, system_patch,
            firmware_patch, kernel_patch, serials, expires, package_name, attestation_level, keymint_level,
            origin_of_key, boot_state, locked
        FROM secpal.live_installation_identity i WHERE i.id = installation AND i.origin = site
        ON CONFLICT DO NOTHING
        RETURNING id
    )
    INSERT INTO secpal.work_endpoint_live (endpoint_id) SELECT id FROM added RETURNING endpoint_id;
$$;

REVOKE ALL ON FUNCTION secpal.register_work_endpoint(uuid, text, bytea, bytea, bytea, bigint, bytea, integer,
    integer, integer, integer, text[], timestamptz, text, text, text, text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.register_work_endpoint(uuid, text, bytea, bytea, bytea, bigint, bytea, integer,
    integer, integer, integer, text[], timestamptz, text, text, text, text, text, boolean) TO secpal_runtime;
