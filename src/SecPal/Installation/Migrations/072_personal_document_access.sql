-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Deliberately narrower than personal_employments: no former employment,
-- onboarding, WORK selection, tenant-wide personnel grant or recovered link.
CREATE FUNCTION secpal.personal_document_access(session_key bytea, process uuid, site text,
    owner_id uuid, organization uuid, binding uuid, employment uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM secpal.employee_membership link
        JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (link.tenant_id, link.employee_id)
        JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (link.tenant_id, link.membership_id)
        JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
        JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
        WHERE m.account_id = secpal.active_tenant_session(session_key, process, site)
            AND m.account_id = owner_id AND m.state = 'active'
            AND (link.tenant_id, link.id, p.id) = (organization, binding, employment)
            AND link.unlinked_at IS NULL AND p.personal_access AND p.personal_access_epoch = t.authority_epoch
            AND secpal.personal_employment_visible(p.starts_on, p.ends_before,
                secpal.business_date(t.business_time_zone, statement_timestamp()))
    );
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_access(bytea, uuid, text, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_access(bytea, uuid, text, uuid, uuid, uuid, uuid) TO secpal_runtime;
