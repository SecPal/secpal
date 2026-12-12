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
        JOIN secpal.live_user_identity actor ON actor.account_id = secpal.active_tenant_session(session_key, process_id, origin)
            AND actor.state = 'active'
        CROSS JOIN LATERAL (SELECT secpal.business_date(t.business_time_zone, statement_timestamp()) AS today) clock
        CROSS JOIN LATERAL (
            SELECT bool_or((r.permissions & 4) <> 0 AND a.site_id IS NULL AND a.establishment_id IS NULL) AS manages_members,
                bool_or((r.permissions & 524288) <> 0 AND (a.site_id = s.id OR (a.site_id IS NULL
                    AND (a.establishment_id IS NULL OR EXISTS (
                        SELECT FROM secpal.site_establishment boundary
                        WHERE (boundary.tenant_id, boundary.site_id, boundary.establishment_id) = (t.id, s.id, a.establishment_id)
                            AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
                            AND boundary.starts_on <= clock.today
                            AND (boundary.ends_before IS NULL OR boundary.ends_before > clock.today)
                    ))))) AS manages_site
            FROM secpal.tenant_assignment a
            JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            WHERE (a.tenant_id, a.scope_tenant_id, a.membership_id, a.tenant_epoch, a.identity_epoch)
                = (t.id, t.id, selected.membership_id, t.authority_epoch, actor.authority_epoch)
                AND a.revoked_at IS NULL AND a.valid_from <= statement_timestamp()
                AND (a.valid_until IS NULL OR a.valid_until > statement_timestamp())
                AND secpal.employment_assignment_active(a, clock.today)
        ) permissions
        WHERE t.id = secpal.tenant_context() AND selected.membership_id = actor_member AND s.deactivated_at IS NULL
            AND permissions.manages_members AND permissions.manages_site
            AND secpal.has_tenant_hardware_proof(session_key, actor.account_id, false)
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
