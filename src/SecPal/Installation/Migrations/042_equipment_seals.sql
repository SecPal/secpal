-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A place uses its own ID for evidence and identification. It cannot be lent.
INSERT INTO secpal.equipment_item(tenant_id,site_id,id,home,details,revision,rules,projection)
SELECT tenant_id,site_id,id,id,jsonb_build_object('kind','place','home',id,'name',name,'owner','','managedBy',''),
    gen_random_uuid(),'{"mode":"closed","allowed":[]}','{"status":"unchecked","condition":"unchecked","usable":false}'
FROM secpal.equipment_place;
ALTER TABLE secpal.equipment_item ADD CHECK (details->>'kind'<>'place' OR (home=id AND latest IS NULL));

-- One lifetime for a particular disposable seal. The protected projection
-- includes the exact number and the last observation, independently of custody.
CREATE TABLE secpal.equipment_seal (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, item_id uuid NOT NULL, id uuid NOT NULL,
    starts bigint NOT NULL CHECK (starts>0), ends bigint, expires timestamptz,
    kind text CHECK (kind IN ('qr','barcode','ean13','ean8','nfc')),
    digest text CHECK (digest ~ '^[0-9a-f]{64}$'), proof bytea NOT NULL,
    CHECK ((kind IS NULL)=(digest IS NULL)),
    CHECK ((ends IS NULL AND expires IS NULL) OR
        (ends IS NOT NULL AND ends>=starts AND expires IS NOT NULL
            AND expires>=to_timestamp(ends/1000.0)+interval '24 hours')),
    PRIMARY KEY (tenant_id,site_id,id), UNIQUE (tenant_id,site_id,item_id,id),
    UNIQUE (tenant_id,site_id,kind,digest),
    FOREIGN KEY (tenant_id,site_id,item_id) REFERENCES secpal.equipment_item(tenant_id,site_id,id)
);
CREATE UNIQUE INDEX equipment_active_seal ON secpal.equipment_seal(tenant_id,site_id,item_id) WHERE ends IS NULL;
ALTER TABLE secpal.equipment_seal ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.equipment_seal FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.equipment_seal TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.equipment_seal FOR SELECT TO secpal_backup USING (true);
CREATE POLICY scoped_read ON secpal.equipment_seal FOR SELECT TO secpal_runtime
    USING (secpal.equipment_scope(tenant_id,site_id));
CREATE POLICY register ON secpal.equipment_seal FOR INSERT TO secpal_runtime
    WITH CHECK (ends IS NULL AND secpal.equipment_scope(tenant_id,site_id));
CREATE POLICY observe ON secpal.equipment_seal FOR UPDATE TO secpal_runtime
    USING (ends IS NULL AND secpal.equipment_scope(tenant_id,site_id))
    WITH CHECK (secpal.equipment_scope(tenant_id,site_id));
GRANT SELECT ON secpal.equipment_seal TO secpal_backup;
GRANT SELECT, INSERT, UPDATE (proof,ends,expires) ON secpal.equipment_seal TO secpal_runtime;

ALTER TABLE secpal.equipment_event ADD COLUMN seal_id uuid,
    ADD CHECK (seal_id IS NOT DISTINCT FROM (document->>'sealId')::uuid),
    ADD FOREIGN KEY (tenant_id,site_id,item_id,seal_id)
        REFERENCES secpal.equipment_seal(tenant_id,site_id,item_id,id);
CREATE INDEX equipment_seal_history ON secpal.equipment_event(tenant_id,site_id,item_id,seal_id)
    WHERE seal_id IS NOT NULL;

CREATE INDEX equipment_seal_disputes ON secpal.equipment_event(tenant_id,site_id,item_id)
    WHERE state='withheld' AND document->>'hold'='seal-conflict';
CREATE INDEX equipment_declined ON secpal.equipment_event(tenant_id,site_id,(document->>'target'))
    WHERE state='accepted' AND document->>'kind'='decline';

ALTER FUNCTION secpal.expire_equipment(uuid,uuid) RENAME TO expire_equipment_sets;
CREATE FUNCTION secpal.expire_equipment(org uuid, location uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM secpal.expire_equipment_sets(org,location);
    -- Keep only a domain-separated spent marker for a retired medium.
    WITH gone AS (DELETE FROM secpal.equipment_seal s WHERE (s.tenant_id,s.site_id)=(org,location)
        AND s.expires<=statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id,e.item_id)=(org,location,s.item_id)
             AND (e.seal_id=s.id OR e.id=s.id)) RETURNING digest)
    INSERT INTO secpal.equipment_spent SELECT org,location,sha256(convert_to('seal/' || digest,'UTF8'))
        FROM gone WHERE digest IS NOT NULL ON CONFLICT DO NOTHING;
END;
$$;
REVOKE ALL ON FUNCTION secpal.expire_equipment(uuid,uuid) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        REVOKE EXECUTE ON FUNCTION secpal.expire_equipment_sets(uuid,uuid) FROM secpal_guard_retention;
        GRANT EXECUTE ON FUNCTION secpal.expire_equipment(uuid,uuid) TO secpal_guard_retention;
    END IF;
END;
$$;
