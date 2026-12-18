-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The destination is the ordinary WORK inbox for this site. Only report
-- coverage crosses the directory boundary. No names or recipient counts.
CREATE FUNCTION secpal.duty_report_coverage(location uuid, personal boolean)
RETURNS TABLE (senders boolean, recipients boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT t.id,t.installation_id,t.authority_epoch,
            secpal.business_date(t.business_time_zone,statement_timestamp()) AS today,
            ((1::bigint << 53) | 262144 | 16777216) AS required
        FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
        WHERE t.id=secpal.guard_tenant() AND $1::text=current_setting('secpal.duty_site',true)
            AND s.id=$1 AND s.deactivated_at IS NULL
    ), workers AS (
        SELECT m.id,bit_or(r.permissions) AS rights,bit_or(r.duty_actions) AS actions,t.required
        FROM scope t JOIN secpal.tenant_membership m ON (m.tenant_id,m.tenant_epoch)=(t.id,t.authority_epoch)
            AND m.state='active'
        JOIN secpal.live_user_identity u ON (u.installation_id,u.account_id)=(t.installation_id,m.account_id)
            AND u.state='active'
        JOIN secpal.tenant_assignment a ON (a.tenant_id,a.scope_tenant_id,a.membership_id,a.tenant_epoch,a.identity_epoch)
            = (t.id,t.id,m.id,t.authority_epoch,u.authority_epoch)
        JOIN secpal.tenant_role r ON (r.tenant_id,r.id)=(t.id,a.role_id)
        WHERE (NOT personal OR m.id=secpal.guard_membership())
            AND a.revoked_at IS NULL AND a.valid_from<=statement_timestamp()
            AND (a.valid_until IS NULL OR a.valid_until>statement_timestamp())
            AND secpal.employment_assignment_active(a,t.today)
            AND (a.site_id IS NULL OR a.site_id=$1)
            AND (a.establishment_id IS NULL OR EXISTS (
                SELECT FROM secpal.site_establishment b
                WHERE (b.tenant_id,b.site_id,b.establishment_id)=(t.id,$1,a.establishment_id)
                AND b.initial_access_boundary AND b.access_withdrawn_at IS NULL
                AND b.starts_on<=t.today AND (b.ends_before IS NULL OR t.today<b.ends_before)))
        GROUP BY m.id,t.required
    )
    SELECT coalesce(bool_or((actions & 2)<>0),false),coalesce(bool_or((actions & 1)<>0),false)
    FROM workers WHERE (rights & required)=required
$$;
REVOKE ALL ON FUNCTION secpal.duty_report_coverage(uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_report_coverage(uuid,boolean) TO secpal_runtime;

-- Creation is the signed intent on the declaration. Delivery attempts
-- and explicit acknowledgements are separate immutable receipts.
CREATE TABLE secpal.duty_report (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    declaration uuid NOT NULL,
    point uuid NOT NULL,
    request_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('failed','delivered','acknowledged')),
    recorded timestamptz NOT NULL,
    proof text NOT NULL CHECK (proof <> ''),
    PRIMARY KEY (tenant_id,site_id,membership_id,request_id),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
CREATE UNIQUE INDEX duty_report_once ON secpal.duty_report(tenant_id,site_id,declaration,point,state)
    WHERE state <> 'failed';
CREATE INDEX duty_report_history ON secpal.duty_report(tenant_id,site_id,declaration,point,recorded);
ALTER TABLE secpal.duty_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_report FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_report TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_report FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_report_read ON secpal.duty_report FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true));
CREATE POLICY duty_report_write ON secpal.duty_report FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true)
    AND membership_id=(SELECT secpal.guard_membership())
    AND EXISTS (SELECT FROM secpal.duty_report_coverage(site_id,true) auth
        WHERE CASE WHEN state='acknowledged' THEN auth.recipients ELSE auth.senders END)
    AND (state<>'delivered' OR EXISTS (
        SELECT FROM secpal.duty_report_coverage(site_id,false) target WHERE target.recipients))
    AND EXISTS (
        SELECT FROM secpal.duty_event d
        CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') a
        WHERE (d.tenant_id,d.site_id,d.id)=(duty_report.tenant_id,duty_report.site_id,duty_report.declaration)
            AND d.kind IN ('accepted','refused') AND (a->>'point')::uuid=duty_report.point
            AND a->>'state'='exception' AND a->>'source' IS NULL AND a->>'report'='true'));
GRANT SELECT ON secpal.duty_report TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_report TO secpal_runtime;
