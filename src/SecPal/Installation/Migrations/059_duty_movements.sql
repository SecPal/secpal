-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- One ordinary journal entry can cover several accepted movement lines.
-- Return the actual movement and entry versions without receipt contents,
-- signatories, recipients, personnel data or the rest of the batch.
CREATE FUNCTION secpal.duty_movements(org uuid, location uuid, ids uuid[])
RETURNS TABLE (movement uuid, item uuid, book uuid, entry uuid, version uuid, occurred timestamptz)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id,e.item_id,g.book_id,g.id,g.last_event,g.occurred_at
    FROM secpal.equipment_event e
    JOIN secpal.equipment_event j ON (j.tenant_id,j.site_id)=(e.tenant_id,e.site_id)
        AND (j.id=e.id OR (j.batch_id=e.batch_id AND e.batch_id IS NOT NULL)) AND j.journal IS NOT NULL
    JOIN secpal.guard_entry g ON (g.tenant_id,g.site_id,g.id)=(j.tenant_id,j.site_id,j.journal)
    JOIN secpal.guard_book b ON (b.tenant_id,b.site_id,b.id)=(g.tenant_id,g.site_id,g.book_id)
    WHERE (e.tenant_id,e.site_id)=(org,location) AND e.id=ANY(ids)
        AND e.state='accepted' AND j.state='accepted'
        AND NOT coalesce((e.document->>'historical')::boolean,false)
        AND NOT coalesce((j.document->>'historical')::boolean,false)
        AND b.archived_at IS NULL AND NOT g.cancelled
        AND g.recipient_membership IS NULL AND g.offline_review IS NULL
$$;
REVOKE ALL ON FUNCTION secpal.duty_movements(uuid,uuid,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_movements(uuid,uuid,uuid[]) TO secpal_runtime;

CREATE FUNCTION secpal.offline_duty_movements(ids uuid[])
RETURNS TABLE (movement uuid, item uuid, book uuid, entry uuid, version uuid, occurred timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.* FROM secpal.work_offline_context() c
    CROSS JOIN LATERAL secpal.duty_movements(c.tenant_id,c.site_id,ids) m
    WHERE c.can_snapshot AND current_setting('secpal.offline_member',true)=''
        AND secpal.equipment_scope(c.tenant_id,c.site_id)
        AND EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
            decode(current_setting('secpal.offline_certificate',true),'hex'),false,true))
        AND EXISTS (SELECT FROM secpal.offline_duty_brief() a WHERE a.book=m.book)
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_movements(uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_movements(uuid[]) TO secpal_runtime;
