-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The first event holds the single receipt and signed capture. The FK
-- keeps the checkpoint reachable even if only a later loan is still open.
ALTER TABLE secpal.equipment_event ADD COLUMN batch_id uuid,
    ADD CHECK (batch_id IS NOT DISTINCT FROM (document->>'batch')::uuid),
    ADD FOREIGN KEY (tenant_id,site_id,batch_id) REFERENCES secpal.equipment_event(tenant_id,site_id,id);
CREATE UNIQUE INDEX equipment_batch_unit ON secpal.equipment_event(tenant_id,site_id,batch_id,item_id)
    WHERE batch_id IS NOT NULL;
CREATE UNIQUE INDEX equipment_batch_journal ON secpal.equipment_event(tenant_id,site_id,batch_id)
    WHERE batch_id IS NOT NULL AND journal IS NOT NULL;
ALTER TABLE secpal.equipment_item ADD CHECK (projection->>'personal' IS DISTINCT FROM 'true'
    OR projection->>'loan' IS NOT NULL);

-- Keep a shared original while any participant has an active hold. Retain
-- only each open loan's own person part beyond the normal expiry.
CREATE OR REPLACE FUNCTION secpal.expire_equipment_events(org uuid, location uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(org), 'hex'), 0));
    IF secpal.guard_custody_authority(org) IS NULL
        THEN RAISE insufficient_privilege; END IF;
    WITH held AS (
        SELECT DISTINCT ON (event_id) event_id,until_at FROM secpal.equipment_hold
        WHERE (tenant_id,site_id)=(org,location) ORDER BY event_id,created DESC,id DESC
    ), protected AS (
        SELECT e.id,e.batch_id FROM held h JOIN secpal.equipment_event e
        ON (e.tenant_id,e.site_id,e.id)=(org,location,h.event_id) WHERE h.until_at>statement_timestamp()
    )
    DELETE FROM secpal.equipment_part p USING secpal.equipment_event e, secpal.equipment_item i
    WHERE (p.tenant_id,p.site_id)=(org,location) AND p.expires<=statement_timestamp()
        AND (e.tenant_id,e.site_id,e.id)=(org,location,p.event_id)
        AND (i.tenant_id,i.site_id,i.id)=(org,location,e.item_id)
        AND (p.kind<>'person' OR i.projection->>'loan' IS DISTINCT FROM p.event_id::text)
        AND NOT EXISTS (SELECT FROM protected h WHERE h.id=e.id OR (h.batch_id=e.id AND p.kind IN ('signature','proof')));
    WITH gone AS (DELETE FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id)=(org,location)
        AND NOT EXISTS (SELECT FROM secpal.equipment_part p WHERE (p.tenant_id,p.site_id,p.event_id)=(org,location,e.id))
        AND NOT EXISTS (SELECT FROM secpal.equipment_event child WHERE
            (child.tenant_id,child.site_id,child.batch_id)=(org,location,e.id) AND child.id<>e.id
            AND (child.received>=statement_timestamp()-interval '1 day' OR EXISTS (
                SELECT FROM secpal.equipment_part p WHERE (p.tenant_id,p.site_id,p.event_id)=(org,location,child.id))))
        AND e.received < statement_timestamp()-interval '1 day' RETURNING e.id)
    INSERT INTO secpal.equipment_spent SELECT org,location,sha256(uuid_send(id)) FROM gone;
END;
$$;
