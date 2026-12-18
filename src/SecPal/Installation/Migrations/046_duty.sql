-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 2305843009213693951);

-- Independent declarations. A bookless site has one site-wide context.
-- The stream is serialized under the existing tenant transaction lock.
CREATE TABLE secpal.duty_event (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    book_id uuid,
    id uuid NOT NULL,
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    received timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('accepted','refused','corrected','supplemented','cancelled','notice','withdrawn')),
    target uuid,
    position bigint NOT NULL CHECK (position > 0),
    nonce bytea NOT NULL CHECK (octet_length(nonce)=32),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint)=32),
    predecessor bytea NOT NULL CHECK (octet_length(predecessor)=32),
    checkpoint bytea NOT NULL CHECK (octet_length(checkpoint)=32),
    document text NOT NULL CHECK (document IS JSON OBJECT),
    PRIMARY KEY (tenant_id,site_id,id),
    UNIQUE (tenant_id,membership_id,request_id),
    UNIQUE (tenant_id,site_id,position),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id,book_id) REFERENCES secpal.guard_book(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id,target) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    CHECK (target IS NULL OR target <> id)
);
CREATE INDEX duty_context ON secpal.duty_event(tenant_id,site_id,book_id,position DESC);
ALTER TABLE secpal.duty_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_event FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_event TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_event FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_read ON secpal.duty_event FOR SELECT TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND site_id::text = current_setting('secpal.duty_site',true));
CREATE POLICY duty_append ON secpal.duty_event FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id = (SELECT secpal.guard_tenant()) AND site_id::text = current_setting('secpal.duty_site',true)
    AND membership_id = (SELECT secpal.guard_membership()));
GRANT SELECT ON secpal.duty_event TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_event TO secpal_runtime;
