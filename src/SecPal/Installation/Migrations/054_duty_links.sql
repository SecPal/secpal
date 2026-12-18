-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Read only explicit references from declarations that still stand.
-- Never project a worker's text, decision, identity, media or activity counts.
CREATE FUNCTION secpal.duty_point_links(org uuid, location uuid, book uuid)
RETURNS TABLE (entry_id uuid, point_id uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT e.id,(answer->>'point')::uuid
    FROM secpal.duty_event d
    CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') answer
    JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.book_id,e.id)=
        (d.tenant_id,d.site_id,d.book_id,(answer->>'source')::uuid)
    WHERE (d.tenant_id,d.site_id,d.book_id)=(org,location,book)
      AND d.kind IN ('accepted','refused') AND answer->>'state'='exception'
      AND e.matter_state='open' AND e.recipient_membership IS NULL AND e.offline_review IS NULL AND NOT e.cancelled
      AND NOT EXISTS (SELECT FROM secpal.duty_event c WHERE
          (c.tenant_id,c.site_id,c.target)=(d.tenant_id,d.site_id,d.id) AND c.kind='cancelled')
$$;
REVOKE ALL ON FUNCTION secpal.duty_point_links(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_point_links(uuid,uuid,uuid) TO secpal_runtime;

-- Only the already authorized ordinary sources of an approved snapshot
-- can carry point references across a change of worker.
CREATE FUNCTION secpal.offline_duty_links()
RETURNS TABLE (entry_id uuid, point_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT l.entry_id,l.point_id FROM secpal.work_offline_context() c
    CROSS JOIN secpal.offline_duty_brief() a
    CROSS JOIN LATERAL secpal.duty_point_links(c.tenant_id,c.site_id,a.book) l
    WHERE c.can_snapshot AND a.sources @> jsonb_build_array(jsonb_build_object('entry',l.entry_id,'open',true))
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_links() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_links() TO secpal_runtime;
