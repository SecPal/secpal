-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- One lifetime per assignment. Identity and custody never follow a label.
CREATE TABLE secpal.equipment_label (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, item_id uuid NOT NULL, id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('qr','barcode','ean13','ean8','nfc')),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    starts bigint NOT NULL CHECK (starts > 0),
    registration bytea NOT NULL,
    ends bigint, retirement bytea, expires timestamptz,
    CHECK ((ends IS NULL AND retirement IS NULL AND expires IS NULL)
        OR (ends IS NOT NULL AND ends > starts AND retirement IS NOT NULL AND expires IS NOT NULL
            AND expires >= to_timestamp(ends / 1000.0) + interval '24 hours')),
    PRIMARY KEY (tenant_id, site_id, id),
    UNIQUE (tenant_id, site_id, item_id, id),
    FOREIGN KEY (tenant_id, site_id, item_id) REFERENCES secpal.equipment_item(tenant_id,site_id,id)
);
CREATE UNIQUE INDEX equipment_active_label ON secpal.equipment_label(tenant_id,site_id,kind,digest)
    WHERE ends IS NULL;
ALTER TABLE secpal.equipment_label ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.equipment_label FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.equipment_label TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.equipment_label FOR SELECT TO secpal_backup USING (true);
CREATE POLICY scoped_read ON secpal.equipment_label FOR SELECT TO secpal_runtime
    USING (secpal.equipment_scope(tenant_id,site_id));
CREATE POLICY register ON secpal.equipment_label FOR INSERT TO secpal_runtime
    WITH CHECK (ends IS NULL AND secpal.equipment_scope(tenant_id,site_id));
CREATE POLICY retire ON secpal.equipment_label FOR UPDATE TO secpal_runtime
    USING (ends IS NULL AND secpal.equipment_scope(tenant_id,site_id))
    WITH CHECK (ends IS NOT NULL AND secpal.equipment_scope(tenant_id,site_id));
GRANT SELECT ON secpal.equipment_label TO secpal_backup;
GRANT SELECT, INSERT, UPDATE (ends,retirement,expires) ON secpal.equipment_label TO secpal_runtime;

ALTER TABLE secpal.equipment_event ADD COLUMN label_id uuid,
    ADD FOREIGN KEY (tenant_id,site_id,item_id,label_id)
        REFERENCES secpal.equipment_label(tenant_id,site_id,item_id,id);
CREATE INDEX equipment_label_evidence ON secpal.equipment_event(tenant_id,site_id,item_id,label_id)
    WHERE label_id IS NOT NULL;

-- Keep a retired link while a surviving movement (including a hold) needs it.
ALTER FUNCTION secpal.expire_equipment(uuid,uuid) RENAME TO expire_equipment_events;
CREATE FUNCTION secpal.expire_equipment(org uuid, location uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM secpal.expire_equipment_events(org,location);
    DELETE FROM secpal.equipment_label l
    WHERE (l.tenant_id,l.site_id)=(org,location) AND l.expires<=statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.equipment_event e WHERE
            (e.tenant_id,e.site_id,e.item_id,e.label_id)=(org,location,l.item_id,l.id));
END;
$$;
REVOKE ALL ON FUNCTION secpal.expire_equipment(uuid,uuid) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        REVOKE EXECUTE ON FUNCTION secpal.expire_equipment_events(uuid,uuid) FROM secpal_guard_retention;
        GRANT EXECUTE ON FUNCTION secpal.expire_equipment(uuid,uuid) TO secpal_guard_retention;
    END IF;
END;
$$;
