-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- One immutable version sequence per organization default or direct duty area.
-- An explicit empty plan disables checks. An inheritance version restores
-- the live company default without modifying a historical declaration.
CREATE TABLE secpal.duty_plan (
    tenant_id uuid NOT NULL,
    site_id uuid,
    book_id uuid,
    version uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal > 0),
    membership_id uuid NOT NULL,
    effective timestamptz NOT NULL,
    inherit boolean NOT NULL,
    points jsonb NOT NULL CHECK (jsonb_typeof(points)='array' AND jsonb_array_length(points)<=32),
    PRIMARY KEY (tenant_id,version),
    UNIQUE NULLS NOT DISTINCT (tenant_id,site_id,book_id,ordinal),
    CHECK (site_id IS NOT NULL OR book_id IS NULL AND NOT inherit),
    CHECK (NOT inherit OR points='[]'),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id,book_id) REFERENCES secpal.guard_book(tenant_id,site_id,id)
);
ALTER TABLE secpal.duty_plan ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_plan FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_plan TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_plan FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_plan_read ON secpal.duty_plan FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND (site_id IS NULL OR site_id::text=current_setting('secpal.duty_site',true)));
CREATE POLICY duty_plan_write ON secpal.duty_plan FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND (site_id IS NULL OR site_id::text=current_setting('secpal.duty_site',true)));
CREATE POLICY duty_plan_prepare ON secpal.duty_plan FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.can_snapshot AND c.tenant_id=duty_plan.tenant_id
        AND (duty_plan.site_id IS NULL OR duty_plan.site_id=c.site_id))
    AND EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
        decode(current_setting('secpal.offline_certificate',true),'hex'))));
GRANT SELECT ON secpal.duty_plan TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_plan TO secpal_runtime;
