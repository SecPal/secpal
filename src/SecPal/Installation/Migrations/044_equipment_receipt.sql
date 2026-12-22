-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Evaluate this under the issuing operator's existing tenant and stock RLS.
-- A recipient needs current employment and a personal credential, no stock role.
CREATE FUNCTION secpal.equipment_receipt_recipient(org uuid, location uuid, party uuid)
RETURNS TABLE (account_id uuid, version bytea)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.account_id, sha256(convert_to(jsonb_build_array(
        t.authority_epoch, m.id, m.xmin::text, u.authority_epoch, u.generation, u.sign_in_since,
        link.id, period.id, period.ends_before, p.employee_id, standard.xmin::text,
        array_agg(sha256(c.id) ORDER BY c.id))::text, 'UTF8'))
    FROM secpal.equipment_party p
    JOIN secpal.employee employee ON (employee.tenant_id,employee.id)=(p.tenant_id,p.employee_id)
    JOIN secpal.employee_membership link ON (link.tenant_id,link.employee_id)=(p.tenant_id,p.employee_id)
        AND link.unlinked_at IS NULL
    JOIN secpal.employment_period period ON (period.tenant_id,period.employee_id)=(p.tenant_id,p.employee_id)
    JOIN secpal.tenant t ON t.id=p.tenant_id
    JOIN secpal.equipment_standard standard ON standard.tenant_id=t.id
    JOIN secpal.tenant_membership m ON (m.tenant_id,m.id,m.tenant_epoch)=(t.id,link.membership_id,t.authority_epoch)
        AND m.state='active'
    JOIN secpal.live_user_identity u ON (u.installation_id,u.account_id)=(t.installation_id,m.account_id)
        AND u.state='active'
    JOIN secpal.active_identity_credential c ON c.account_id=u.account_id AND c.ordinary
    WHERE (p.tenant_id,p.site_id,p.id)=(org,location,party) AND p.kind='employee'
        AND p.name=employee.given_name || ' ' || employee.family_name
        AND secpal.business_date(t.business_time_zone,statement_timestamp()) <@ daterange(period.starts_on,period.ends_before)
    GROUP BY u.account_id,t.authority_epoch,m.id,m.xmin::text,u.authority_epoch,u.generation,u.sign_in_since,
        link.id,period.id,period.ends_before,p.employee_id,standard.xmin::text;
$$;
REVOKE ALL ON FUNCTION secpal.equipment_receipt_recipient(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.equipment_receipt_recipient(uuid,uuid,uuid) TO secpal_runtime;
