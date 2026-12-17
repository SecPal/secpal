-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Apply scope and visibility before ranking. A private entry, a withdrawn
-- event or a contribution to a closed matter cannot displace an ordinary
-- event. Never use an activity cutoff for open matters or their history.
CREATE FUNCTION secpal.duty_sources(org uuid, location uuid, area uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    WITH visible AS (
        SELECT e.id,e.last_event,e.matter_id,e.occurred_at,e.matter_state IS NOT NULL AS root,
               e.matter_id IS NULL AS standalone,v.document,
               row_number() OVER (PARTITION BY e.category_id,e.matter_id IS NULL
                   ORDER BY e.occurred_at DESC,v.received_at DESC,e.id) AS ordinal
        FROM secpal.guard_entry e
        JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=
            (e.tenant_id,e.site_id,e.id,e.last_change)
        WHERE (e.tenant_id,e.site_id,e.book_id)=(org,location,area)
          AND e.recipient_membership IS NULL AND v.recipient_membership IS NULL
          AND e.offline_review IS NULL AND NOT e.cancelled
          AND (e.matter_id IS NULL OR EXISTS (
              SELECT FROM secpal.guard_entry r WHERE (r.tenant_id,r.site_id,r.book_id,r.id)=
                  (e.tenant_id,e.site_id,e.book_id,e.matter_id)
                AND r.recipient_membership IS NULL AND r.offline_review IS NULL
                AND NOT r.cancelled AND r.matter_state='open'))
    )
    SELECT coalesce(jsonb_agg(jsonb_build_object('entry',id,'version',last_event,
        'title',document->21->>'title','occurred',document->>12,'open',root,
        'category',document->22->'label') ||
        CASE WHEN NOT root AND NOT standalone THEN jsonb_build_object('parent',matter_id) ELSE '{}'::jsonb END ||
        CASE WHEN standalone THEN '{"standalone":true}'::jsonb ELSE '{}'::jsonb END
        ORDER BY standalone,occurred_at DESC,id),'[]'::jsonb)
    FROM visible WHERE NOT standalone OR ordinal=1
$$;
REVOKE ALL ON FUNCTION secpal.duty_sources(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_sources(uuid,uuid,uuid) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.offline_duty_brief()
RETURNS TABLE (book uuid, label text, company text, sources jsonb, notices jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT c.tenant_id,c.site_id,t.legal_name
        FROM secpal.work_offline_context() c JOIN secpal.tenant t ON t.id=c.tenant_id
        WHERE c.can_snapshot AND current_setting('secpal.offline_member',true)=''
          AND (EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
            decode(current_setting('secpal.offline_certificate',true),'hex')))
            OR EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
                decode(current_setting('secpal.offline_certificate',true),'hex'),false,false,true)))
    )
    SELECT b.id,b.name,s.legal_name,
      secpal.duty_sources(s.tenant_id,s.site_id,b.id),
      coalesce((SELECT jsonb_agg(jsonb_build_object('id',n.id,'text',n.document::jsonb->'statement'->>'note',
               'published',n.received,'until',expiry.until_at) ORDER BY n.position DESC)
        FROM secpal.duty_event n CROSS JOIN LATERAL (
          SELECT secpal.duty_notice_until(n.document,n.received) AS until_at
        ) expiry
        WHERE (n.tenant_id,n.site_id)=(s.tenant_id,s.site_id) AND n.book_id IS NOT DISTINCT FROM b.id
          AND n.kind='notice' AND (expiry.until_at IS NULL OR expiry.until_at>statement_timestamp())
          AND NOT EXISTS (SELECT FROM secpal.duty_event v WHERE (v.tenant_id,v.site_id,v.target)=(n.tenant_id,n.site_id,n.id)
              AND v.kind IN ('notice','withdrawn'))), '[]')
    FROM scope s LEFT JOIN secpal.guard_book b ON (b.tenant_id,b.site_id)=(s.tenant_id,s.site_id) AND b.archived_at IS NULL
    ORDER BY b.general DESC,b.name,b.id
$$;
