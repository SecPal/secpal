-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Called after the bound tenant hardware ceremony and site permission check.
CREATE FUNCTION secpal.work_nfc_enable_policy(session_key bytea, process_id uuid, origin text,
    endpoint uuid, target_site uuid, actor_member uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH enabled AS (
        INSERT INTO secpal.work_nfc_policy AS old
            (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, enabled, decided_by)
        SELECT e.id, e.installation_id, t.id, t.authority_epoch, s.id, true, selected.membership_id
        FROM secpal.selected_tenant(session_key, process_id, origin) selected
        JOIN secpal.tenant t ON t.id = selected.tenant_id
        JOIN secpal.customer_site s ON (s.tenant_id, s.id) = (t.id, target_site)
        JOIN secpal.work_endpoint_by_id(origin, endpoint) e ON e.installation_id = t.installation_id
        WHERE t.id = secpal.tenant_context() AND selected.membership_id = actor_member AND s.deactivated_at IS NULL
            AND secpal.active_tenant_session(session_key, process_id, origin) IS NOT NULL
            AND EXISTS (
                SELECT FROM secpal.work_endpoint_approval approval
                JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (approval.tenant_id, approval.membership_id)
                WHERE (approval.installation_id, approval.tenant_id, approval.endpoint_id) = (e.installation_id, t.id, e.id)
                    AND approval.state = 'approved' AND m.state = 'active' AND m.tenant_epoch = t.authority_epoch
            )
        ON CONFLICT (endpoint_id) DO UPDATE SET site_id = excluded.site_id, tenant_epoch = excluded.tenant_epoch,
            enabled = true, authority = gen_random_uuid(), decided_by = excluded.decided_by,
            decided_at = statement_timestamp()
        WHERE old.tenant_id = excluded.tenant_id
            AND (old.site_id = excluded.site_id OR NOT EXISTS (
                SELECT FROM secpal.work_nfc_credential credential
                JOIN secpal.work_endpoint_approval approval
                    ON (approval.tenant_id, approval.membership_id) = (credential.tenant_id, credential.membership_id)
                WHERE credential.tenant_id = old.tenant_id AND credential.revoked_at IS NULL
                    AND (approval.installation_id, approval.endpoint_id) = (old.installation_id, old.endpoint_id)
                    AND approval.state = 'approved'
            ))
        RETURNING 1
    )
    SELECT EXISTS (SELECT FROM enabled);
$$;

REVOKE ALL ON FUNCTION secpal.work_nfc_enable_policy(bytea, uuid, text, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_nfc_enable_policy(bytea, uuid, text, uuid, uuid, uuid) TO secpal_runtime;
REVOKE INSERT ON secpal.work_nfc_policy FROM secpal_runtime;
