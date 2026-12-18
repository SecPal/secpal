-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- No implicit deadline. Each edit appends a version for just one scope.
CREATE TABLE secpal.duty_period (
    tenant_id uuid NOT NULL,
    site_id uuid,
    purpose text NOT NULL CHECK (purpose IN ('all','declaration','notice','photo','report','movement','proof')),
    ordinal integer NOT NULL CHECK (ordinal>0),
    days integer CHECK (days BETWEEN 1 AND 36500),
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    effective timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,request_id),
    UNIQUE NULLS NOT DISTINCT (tenant_id,site_id,purpose,ordinal),
    CHECK (days IS NOT NULL OR site_id IS NOT NULL OR purpose<>'all'),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
ALTER TABLE secpal.duty_period ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_period FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_period TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_period FOR SELECT TO secpal_backup USING (true);
CREATE POLICY period_read ON secpal.duty_period FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND
    (site_id IS NULL OR site_id::text=current_setting('secpal.duty_site',true)));

-- Check the proposed version against every affected site under the tenant
-- lock. The editor only learns whether an explicit combined rule is needed.
CREATE FUNCTION secpal.duty_period_compatible(location uuid, category text, duration integer)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH chosen AS (
        SELECT DISTINCT ON (site_id,purpose) site_id,purpose,days FROM secpal.duty_period
        WHERE tenant_id=secpal.guard_tenant() AND (site_id IS DISTINCT FROM location OR purpose<>category)
        ORDER BY site_id,purpose,ordinal DESC
    ), proposed AS (
        SELECT * FROM chosen WHERE days IS NOT NULL
        UNION ALL SELECT location,category,duration WHERE duration IS NOT NULL
    )
    SELECT NOT EXISTS (
        SELECT FROM proposed s CROSS JOIN proposed c
        WHERE s.site_id IS NOT NULL AND s.purpose='all' AND c.site_id IS NULL AND c.purpose<>'all'
            AND s.days<>c.days AND NOT EXISTS (
                SELECT FROM proposed x WHERE x.site_id=s.site_id AND x.purpose=c.purpose))
$$;
REVOKE ALL ON FUNCTION secpal.duty_period_compatible(uuid,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_period_compatible(uuid,text,integer) TO secpal_runtime;
CREATE POLICY period_write ON secpal.duty_period FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND (site_id IS NULL OR site_id::text=current_setting('secpal.duty_site',true))
    AND secpal.duty_period_compatible(site_id,purpose,days));

-- Holds apply to the original and its dependent confirmations. Their reasons
-- stay in protected custody. A release must cite the exact current version.
CREATE TABLE secpal.duty_hold (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    declaration uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal>0),
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    recorded timestamptz NOT NULL,
    review_at timestamptz,
    proof text NOT NULL CHECK (proof<>''),
    CHECK (review_at IS NULL OR review_at>recorded),
    PRIMARY KEY (tenant_id,site_id,declaration,ordinal),
    UNIQUE (tenant_id,site_id,membership_id,request_id),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
ALTER TABLE secpal.duty_hold ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_hold FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_hold TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_hold FOR SELECT TO secpal_backup USING (true);
CREATE POLICY hold_read ON secpal.duty_hold FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_retention',true));
CREATE POLICY hold_write ON secpal.duty_hold FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_retention',true)
    AND EXISTS (SELECT FROM secpal.duty_event d WHERE (d.tenant_id,d.site_id,d.id)=
        (duty_hold.tenant_id,duty_hold.site_id,duty_hold.declaration) AND d.target IS NULL));
GRANT SELECT ON secpal.duty_period,secpal.duty_hold TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_period,secpal.duty_hold TO secpal_runtime;

-- Changes share the original's retention group. Only the relationship to
-- stock movements belongs here. The inventory ledger has its own lifecycle.
CREATE FUNCTION secpal.duty_groups(organization uuid)
RETURNS TABLE (location uuid, area uuid, original uuid, members uuid[], started timestamptz,
    latest timestamptz, category text, photos boolean, reports boolean, movements boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE events AS (
        SELECT site_id,book_id,id,target,received,kind,document::jsonb AS body
        FROM secpal.duty_event WHERE tenant_id=organization
    ), tree AS (
        SELECT e.site_id,e.id,e.id AS root FROM events e WHERE e.target IS NULL
        UNION ALL
        SELECT e.site_id,e.id,t.root FROM events e JOIN tree t ON e.site_id=t.site_id AND e.target=t.id
    ), facts AS (
        SELECT t.site_id,t.root,array_agg(t.id ORDER BY t.id) AS ids,max(e.received) AS last_event,
            bool_or(e.body ? 'photos') AS photos,
            bool_or(e.body @? '$.statement.checks[*] ? (@.report == true)') AS reports,
            bool_or(e.body @? '$.statement.checks[*].movement' OR e.body @? '$.brief.stock.movements[*]') AS movements
        FROM tree t JOIN events e ON (t.site_id,t.id)=(e.site_id,e.id)
        GROUP BY t.site_id,t.root
    )
    SELECT f.site_id,d.book_id,d.id,f.ids,d.received,
        greatest(f.last_event,
            (SELECT max(recorded) FROM secpal.duty_report WHERE tenant_id=organization AND site_id=f.site_id AND declaration=f.root),
            (SELECT max(posted) FROM secpal.duty_journal WHERE tenant_id=organization AND site_id=f.site_id AND declaration=f.root)),
        CASE WHEN d.kind='notice' THEN 'notice' ELSE 'declaration' END,f.photos,f.reports,f.movements
    FROM facts f JOIN events d ON (f.site_id,f.root)=(d.site_id,d.id)
$$;
REVOKE ALL ON FUNCTION secpal.duty_groups(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_groups(uuid) TO secpal_runtime;
