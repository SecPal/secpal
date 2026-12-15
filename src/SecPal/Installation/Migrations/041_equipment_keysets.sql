-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Closing the interval also closes its memberships. The runtime cannot edit
-- the component list, even indirectly by changing a stock identity.
CREATE TABLE secpal.equipment_composition (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, item_id uuid NOT NULL,
    id uuid NOT NULL, place_id uuid NOT NULL, starts bigint NOT NULL CHECK (starts > 0),
    registration bytea NOT NULL, operator_proof bytea, forget_after timestamptz NOT NULL,
    active boolean NOT NULL DEFAULT true, ends bigint, retirement bytea, expires timestamptz,
    CHECK ((active AND ends IS NULL AND retirement IS NULL AND expires IS NULL)
        OR (NOT active AND ends IS NOT NULL AND ends > starts AND retirement IS NOT NULL
            AND expires IS NOT NULL AND expires >= to_timestamp(ends / 1000.0) + interval '24 hours')),
    PRIMARY KEY (tenant_id,site_id,id),
    UNIQUE (tenant_id,site_id,item_id,id,active),
    UNIQUE (tenant_id,site_id,item_id,id),
    FOREIGN KEY (tenant_id,site_id,item_id) REFERENCES secpal.equipment_item(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,site_id,place_id) REFERENCES secpal.equipment_place(tenant_id,site_id,id)
);
CREATE UNIQUE INDEX equipment_current_composition ON secpal.equipment_composition(tenant_id,site_id,item_id) WHERE active;
CREATE TABLE secpal.equipment_component (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, item_id uuid NOT NULL,
    composition_id uuid NOT NULL, key_id uuid NOT NULL, active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id,site_id,composition_id,key_id),
    CHECK (key_id <> item_id),
    FOREIGN KEY (tenant_id,site_id,item_id,composition_id,active)
        REFERENCES secpal.equipment_composition(tenant_id,site_id,item_id,id,active) ON UPDATE CASCADE ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,site_id,key_id) REFERENCES secpal.equipment_item(tenant_id,site_id,id)
);
CREATE UNIQUE INDEX equipment_one_set ON secpal.equipment_component(tenant_id,site_id,key_id) WHERE active;

DO $$
DECLARE
    tab text;
BEGIN
    FOREACH tab IN ARRAY ARRAY['equipment_composition','equipment_component'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY',tab);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY',tab);
        EXECUTE format('CREATE POLICY migration ON secpal.%I TO secpal_migration USING (true)',tab);
        EXECUTE format('CREATE POLICY backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)',tab);
        EXECUTE format('CREATE POLICY scoped_read ON secpal.%I FOR SELECT TO secpal_runtime USING (secpal.equipment_scope(tenant_id,site_id))',tab);
        EXECUTE format('CREATE POLICY register ON secpal.%I FOR INSERT TO secpal_runtime WITH CHECK (active AND secpal.equipment_scope(tenant_id,site_id))',tab);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup',tab);
        EXECUTE format('GRANT SELECT, INSERT ON secpal.%I TO secpal_runtime',tab);
    END LOOP;
END;
$$;
CREATE POLICY close_composition ON secpal.equipment_composition FOR UPDATE TO secpal_runtime
    USING (active AND secpal.equipment_scope(tenant_id,site_id))
    WITH CHECK (NOT active AND secpal.equipment_scope(tenant_id,site_id));
GRANT UPDATE (active,ends,retirement,expires) ON secpal.equipment_composition TO secpal_runtime;

CREATE POLICY set_only ON secpal.equipment_composition AS RESTRICTIVE FOR INSERT TO secpal_runtime
    WITH CHECK (EXISTS (SELECT FROM secpal.equipment_item i WHERE (i.tenant_id,i.site_id,i.id)=
        (equipment_composition.tenant_id,equipment_composition.site_id,equipment_composition.item_id)
        AND i.details->>'kind'='keyset'));
CREATE POLICY key_only ON secpal.equipment_component AS RESTRICTIVE FOR INSERT TO secpal_runtime
    WITH CHECK (EXISTS (SELECT FROM secpal.equipment_item i WHERE (i.tenant_id,i.site_id,i.id)=
        (equipment_component.tenant_id,equipment_component.site_id,equipment_component.key_id)
        AND i.details->>'kind'='key'));

ALTER TABLE secpal.equipment_event ADD COLUMN composition_id uuid,
    ADD CHECK (composition_id IS NOT DISTINCT FROM (document->>'composition')::uuid),
    ADD FOREIGN KEY (tenant_id,site_id,item_id,composition_id)
        REFERENCES secpal.equipment_composition(tenant_id,site_id,item_id,id);
CREATE INDEX equipment_set_history ON secpal.equipment_event(tenant_id,site_id,item_id,composition_id)
    WHERE composition_id IS NOT NULL;

ALTER FUNCTION secpal.expire_equipment(uuid,uuid) RENAME TO expire_equipment_labels;
CREATE FUNCTION secpal.expire_equipment(org uuid, location uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM secpal.expire_equipment_labels(org,location);
    UPDATE secpal.equipment_composition SET operator_proof=NULL
        WHERE (tenant_id,site_id)=(org,location) AND operator_proof IS NOT NULL AND forget_after<=statement_timestamp();
    DELETE FROM secpal.equipment_composition c WHERE (c.tenant_id,c.site_id)=(org,location)
        AND NOT active AND c.expires<=statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id)=(org,location)
            AND e.item_id=c.item_id AND e.composition_id=c.id);
END;
$$;
REVOKE ALL ON FUNCTION secpal.expire_equipment(uuid,uuid) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        REVOKE EXECUTE ON FUNCTION secpal.expire_equipment_labels(uuid,uuid) FROM secpal_guard_retention;
        GRANT EXECUTE ON FUNCTION secpal.expire_equipment(uuid,uuid) TO secpal_guard_retention;
    END IF;
END;
$$;
