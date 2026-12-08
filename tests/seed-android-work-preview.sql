-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Use psql -v ON_ERROR_STOP=1 -v membership='...' in the isolated Android preview.
BEGIN;
SELECT set_config('secpal.qualification_member', :'membership', true);

DO $$
DECLARE
    recipient record;
    customer uuid;
    allowed_site uuid;
    reader_role uuid;
BEGIN
    SELECT m.id, m.tenant_id, t.authority_epoch AS tenant_epoch, u.authority_epoch AS identity_epoch
    INTO STRICT recipient
    FROM secpal.tenant_membership m
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity l ON l.tenant_id = t.id
    JOIN secpal.live_user_identity u ON (u.installation_id, u.account_id) = (m.installation_id, m.account_id)
    WHERE m.id = current_setting('secpal.qualification_member')::uuid AND m.state = 'active'
        AND u.state = 'active' AND u.origin = 'https://android.product.preview.secpal.dev';

    INSERT INTO secpal.customer (tenant_id, reference, legal_name, street, postal_code, city, country)
    VALUES (recipient.tenant_id, 'ANDROID-QUALIFICATION', 'Synthetic WORK customer', 'Teststraße 1', '10115', 'Berlin', 'DE')
    RETURNING id INTO customer;
    INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, street, postal_code, city, country)
    VALUES (recipient.tenant_id, customer, 'ANDROID-ALLOW', 'Synthetic allowed site', 'Teststraße 1', '10115', 'Berlin', 'DE')
    RETURNING id INTO allowed_site;
    INSERT INTO secpal.customer_site (tenant_id, customer_id, reference, name, street, postal_code, city, country)
    VALUES (recipient.tenant_id, customer, 'ANDROID-DENY', 'Synthetic restricted site', 'Teststraße 2', '10115', 'Berlin', 'DE');
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
    VALUES (recipient.tenant_id, 'Android qualification site reader', 262144) RETURNING id INTO reader_role;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch,
        tenant_epoch, site_id, valid_from)
    VALUES (recipient.tenant_id, recipient.id, reader_role, recipient.tenant_id, recipient.identity_epoch,
        recipient.tenant_epoch, allowed_site, statement_timestamp());
END;
$$;

COMMIT;
