-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The adjudication never changes an upload receipt, publishes a declaration
-- or activates the requested follow-up actions.
CREATE POLICY duty_held_review ON secpal.duty_capture FOR SELECT TO secpal_runtime USING (
    declaration IS NULL AND tenant_id=(SELECT secpal.guard_tenant())
    AND membership_id<>(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_review',true));
CREATE INDEX duty_held_lookup ON secpal.duty_capture(tenant_id,site_id,payload_digest) WHERE declaration IS NULL;
CREATE TABLE secpal.duty_review (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    author uuid NOT NULL,
    original uuid NOT NULL,
    recorded timestamptz NOT NULL,
    proof text NOT NULL CHECK (proof<>''),
    CHECK (author<>membership_id),
    PRIMARY KEY (tenant_id,site_id,membership_id,request_id),
    UNIQUE (tenant_id,author,original),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,author,original) REFERENCES secpal.duty_capture(tenant_id,membership_id,request_id)
);
ALTER TABLE secpal.duty_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_review FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_review TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_review FOR SELECT TO secpal_backup USING (true);
CREATE POLICY review_read ON secpal.duty_review FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND author<>(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_review',true));
CREATE POLICY review_write ON secpal.duty_review FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_review',true)
    AND EXISTS (SELECT FROM secpal.duty_capture c WHERE c.declaration IS NULL
        AND (c.tenant_id,c.site_id,c.membership_id,c.request_id)=
          (duty_review.tenant_id,duty_review.site_id,duty_review.author,duty_review.original)));
GRANT SELECT ON secpal.duty_review TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_review TO secpal_runtime;
