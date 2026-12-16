-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Keep the encrypted bytes, wrapped key and original commitment in the same
-- transaction. Held photos have no personal-history disclosure.
ALTER TABLE secpal.duty_event ADD UNIQUE (tenant_id,site_id,membership_id,id);
ALTER TABLE secpal.duty_capture ADD UNIQUE (tenant_id,site_id,membership_id,request_id);
CREATE TABLE secpal.duty_photo (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    id uuid NOT NULL,
    declaration uuid,
    held_request uuid,
    original jsonb NOT NULL CHECK (jsonb_typeof(original)='object'),
    wrapped_key bytea NOT NULL,
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 29 AND 4194332),
    PRIMARY KEY (tenant_id,site_id,id),
    CHECK (num_nonnulls(declaration,held_request)=1),
    FOREIGN KEY (tenant_id,site_id,membership_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,membership_id,id),
    FOREIGN KEY (tenant_id,site_id,membership_id,held_request) REFERENCES secpal.duty_capture(tenant_id,site_id,membership_id,request_id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
ALTER TABLE secpal.duty_photo ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_photo FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_photo TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_photo FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_photo_append ON secpal.duty_photo FOR INSERT TO secpal_runtime WITH CHECK (
    (declaration IS NOT NULL AND tenant_id=(SELECT secpal.guard_tenant())
        AND membership_id=(SELECT secpal.guard_membership()) AND site_id::text=current_setting('secpal.duty_site',true))
    OR (tenant_id,site_id,membership_id) IN (SELECT c.tenant_id,c.site_id,c.membership_id FROM secpal.work_offline_custody() c));
CREATE POLICY duty_photo_view ON secpal.duty_photo FOR SELECT TO secpal_runtime USING (
    declaration IS NOT NULL AND tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_site',true) AND id::text=current_setting('secpal.duty_photo',true));
GRANT SELECT ON secpal.duty_photo TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_photo TO secpal_runtime;
