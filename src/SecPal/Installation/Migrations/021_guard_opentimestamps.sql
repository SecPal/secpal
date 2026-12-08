-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The primary holds only a replaceable export copy. The independent
-- custodian keeps the authoritative openings, timestamps and verification.
CREATE TABLE secpal.guard_ots_export (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    event_id uuid NOT NULL,
    checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) = 32),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    proof bytea NOT NULL CHECK (octet_length(proof) BETWEEN 64 AND 16384),
    PRIMARY KEY (tenant_id, site_id, entry_id, event_id),
    FOREIGN KEY (tenant_id, site_id, entry_id, event_id)
        REFERENCES secpal.guard_evidence(tenant_id, site_id, entry_id, id) ON DELETE CASCADE
);

ALTER TABLE secpal.guard_ots_export ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_ots_export FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.guard_ots_export FROM PUBLIC, secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.guard_ots_export TO secpal_runtime, secpal_backup;
CREATE POLICY guard_ots_migration ON secpal.guard_ots_export TO secpal_migration USING (true);
CREATE POLICY guard_ots_backup ON secpal.guard_ots_export FOR SELECT TO secpal_backup USING (true);
CREATE POLICY guard_ots_runtime ON secpal.guard_ots_export FOR SELECT TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND EXISTS (
        SELECT FROM secpal.guard_evidence e WHERE (e.tenant_id, e.site_id, e.entry_id, e.id, e.checkpoint)
            = (guard_ots_export.tenant_id, guard_ots_export.site_id, guard_ots_export.entry_id,
               guard_ots_export.event_id, guard_ots_export.checkpoint)));

CREATE FUNCTION secpal.guard_publish_ots(organization uuid, admitted jsonb, copies jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE item jsonb;
DECLARE evidence secpal.guard_evidence%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(organization), 'hex'), 0));
    IF admitted IS NULL OR secpal.guard_custody_authority(organization) IS DISTINCT FROM admitted
        OR copies IS NULL OR jsonb_typeof(copies) <> 'array' OR jsonb_array_length(copies) NOT BETWEEN 1 AND 8
    THEN
        RAISE insufficient_privilege USING MESSAGE = 'OpenTimestamps publication unavailable';
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(copies) LOOP
        SELECT e.* INTO evidence FROM secpal.guard_evidence e
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id, e.checkpoint) =
            (organization, (item->>0)::uuid, (item->>1)::uuid, (item->>2)::uuid, decode(item->>3, 'hex'));
        IF NOT FOUND OR evidence.document->>11 IS DISTINCT FROM 'synthetic-browser-work' THEN
            RAISE insufficient_privilege USING MESSAGE = 'OpenTimestamps publication unavailable';
        END IF;
        IF item->>5 IS NULL THEN
            DELETE FROM secpal.guard_ots_export
            WHERE (tenant_id, site_id, entry_id, event_id) = (organization, evidence.site_id, evidence.entry_id, evidence.id);
        ELSE
            INSERT INTO secpal.guard_ots_export (tenant_id, site_id, entry_id, event_id, checkpoint, nonce, proof)
            VALUES (organization, evidence.site_id, evidence.entry_id, evidence.id, evidence.checkpoint,
                decode(item->>4, 'hex'), decode(item->>5, 'base64'))
            ON CONFLICT (tenant_id, site_id, entry_id, event_id) DO UPDATE
                SET checkpoint = EXCLUDED.checkpoint, nonce = EXCLUDED.nonce, proof = EXCLUDED.proof;
        END IF;
    END LOOP;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION secpal.guard_publish_ots(uuid, jsonb, jsonb) FROM PUBLIC, secpal_runtime, secpal_backup;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'secpal_guard_ots_publisher') THEN
        GRANT USAGE ON SCHEMA secpal TO secpal_guard_ots_publisher;
        GRANT EXECUTE ON FUNCTION secpal.guard_publish_ots(uuid, jsonb, jsonb) TO secpal_guard_ots_publisher;
    END IF;
END;
$$;
