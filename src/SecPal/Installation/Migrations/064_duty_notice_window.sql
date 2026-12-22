-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The approved grant and the device signature bind the prepared snapshot
-- and capture interval. Transport latency cannot shorten that interval.
-- A competing edit or a changed area still requires clarification.
CREATE FUNCTION secpal.offline_notice_source(area uuid, prior uuid, prepared timestamptz, latest timestamptz)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.offline_notice_current(area,NULL) AND (prior IS NULL OR EXISTS (
        SELECT FROM secpal.work_offline_custody() c
        JOIN secpal.duty_event e ON (e.tenant_id,e.site_id,e.id)=(c.tenant_id,c.site_id,prior)
        WHERE e.book_id IS NOT DISTINCT FROM area AND e.kind='notice'
            AND isfinite(prepared) AND isfinite(latest) AND prepared<=latest
            AND date_trunc('milliseconds',e.received)<=prepared
            AND coalesce(date_trunc('milliseconds',secpal.duty_notice_until(e.document,e.received))>latest,true)
            AND NOT EXISTS (SELECT FROM secpal.duty_event v
                WHERE (v.tenant_id,v.site_id,v.target)=(e.tenant_id,e.site_id,e.id)
                    AND v.kind IN ('notice','withdrawn'))))
$$;
REVOKE ALL ON FUNCTION secpal.offline_notice_source(uuid,uuid,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_notice_source(uuid,uuid,timestamptz,timestamptz) TO secpal_runtime;

ALTER POLICY offline_notice_append ON secpal.duty_event WITH CHECK (
    (kind='notice' OR (kind='withdrawn' AND target IS NOT NULL)) AND request_id=id
    AND (tenant_id,site_id,membership_id) IN (SELECT c.tenant_id,c.site_id,c.membership_id FROM secpal.work_offline_custody() c)
    AND secpal.offline_notice_source(book_id,target,(document::jsonb->'capture'->>'prepared')::timestamptz,
        (document::jsonb->'capture'->>'latest')::timestamptz));
