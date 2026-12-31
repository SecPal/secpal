-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- One externally assigned qualification request. No runtime issuance, updates,
-- arbitrary personnel reads, or user-chosen recipient, retention or purpose.
CREATE TABLE secpal.personal_document_request (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    employee_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    link_id uuid NOT NULL,
    period_id uuid NOT NULL,
    tenant_epoch uuid NOT NULL,
    identity_epoch uuid NOT NULL,
    delete_at timestamptz NOT NULL CHECK (isfinite(delete_at)),
    FOREIGN KEY (tenant_id, link_id, employee_id, membership_id)
        REFERENCES secpal.employee_membership (tenant_id, id, employee_id, membership_id),
    FOREIGN KEY (tenant_id, employee_id, period_id)
        REFERENCES secpal.employment_period (tenant_id, employee_id, id)
);
CREATE INDEX ON secpal.personal_document_request (tenant_id, membership_id, delete_at);
ALTER TABLE secpal.personal_document_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.personal_document_request FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_migration ON secpal.personal_document_request TO secpal_migration USING (true);
CREATE POLICY tenant_backup ON secpal.personal_document_request FOR SELECT TO secpal_backup USING (true);
GRANT SELECT ON secpal.personal_document_request TO secpal_backup;

CREATE FUNCTION secpal.personal_document_requests(session_key bytea, process uuid, site text,
    owner_id uuid, requested uuid)
RETURNS TABLE (id uuid, tenant_id uuid, link_id uuid, period_id uuid, delete_at timestamptz, employer text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.id, r.tenant_id, r.link_id, r.period_id, r.delete_at, t.legal_name
    FROM secpal.personal_document_request r
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (r.tenant_id, r.tenant_epoch)
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (r.tenant_id, r.membership_id)
    JOIN secpal.user_identity u ON (u.account_id, u.authority_epoch) = (m.account_id, r.identity_epoch)
    WHERE m.account_id = owner_id AND (requested IS NULL OR r.id = requested)
        AND r.delete_at > statement_timestamp()
        AND secpal.personal_document_access(session_key, process, site, owner_id, r.tenant_id, r.link_id, r.period_id)
    ORDER BY r.delete_at, r.id;
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_requests(bytea, uuid, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_requests(bytea, uuid, text, uuid, uuid) TO secpal_runtime;
