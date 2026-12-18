-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Reuse the same employment, assignment, credential and historical
-- authority checks. Reading a receipt or amending it never grants a
-- declaration, notice, inventory movement or proof export.
CREATE FUNCTION secpal.work_offline_duty_people(origin text, certificate_digest bytea, sharing boolean, stock boolean, notice boolean, purpose text)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH binding AS (
        SELECT nullif(current_setting('secpal.duty_capture',true),'')::jsonb AS claim
    ), site AS (
        SELECT approved.*, claim, coalesce((claim->>'issued')::timestamptz,approved.issued_at) AS evaluated,
            secpal.business_date(approved.business_zone,coalesce((claim->>'issued')::timestamptz,approved.issued_at)) AS business_on,
            (((CASE WHEN purpose='history' THEN 1 WHEN purpose='amend' THEN 17 WHEN notice THEN 5 WHEN sharing THEN 7 ELSE 3 END)::bigint << 53) | 17039360 | CASE WHEN stock THEN 2199023255552 ELSE 0 END) AS permissions_mask
        FROM secpal.work_offline_site(origin, certificate_digest) approved CROSS JOIN binding
        WHERE claim IS NULL OR (
            (approved.installation_id,approved.endpoint_id,approved.tenant_id,approved.site_id,approved.policy_id,approved.admission_id)
                = ((claim->>'installation')::uuid,(claim->>'endpoint')::uuid,(claim->>'tenant')::uuid,
                   (claim->>'site')::uuid,(claim->>'policy')::uuid,(claim->>'admission')::uuid)
            AND claim->>'membership'=current_setting('secpal.offline_member',true)
            AND claim->>'membership'=current_setting('secpal.offline_custodian_author',true)
            AND current_setting('secpal.offline_custody_recovery',true)=''
            AND secpal.tenant_context() IS NULL
            AND (claim->>'issued')::timestamptz <= (claim->>'earliest')::timestamptz
            AND (claim->>'earliest')::timestamptz <= (claim->>'latest')::timestamptz
            AND (claim->>'latest')::timestamptz < (claim->>'deadline')::timestamptz
            AND (claim->>'deadline')::timestamptz <= (claim->>'issued')::timestamptz + interval '24 hours'
            AND (claim->>'deadline')::timestamptz <= approved.issued_at)
    ), active AS (
        SELECT u.account_id, m.id AS membership_id, u.authority_epoch, site.expires_at, site.claim,
            bit_or(r.permissions) & site.permissions_mask AS permissions,
            min(least(a.valid_until, employment.ends_before::timestamp AT TIME ZONE site.business_zone,
                CASE WHEN a.establishment_id IS NOT NULL THEN
                    least(boundary.ends_before, placement.ends_before)::timestamp AT TIME ZONE site.business_zone END)) AS next_end,
            encode(sha256(convert_to(string_agg(
                jsonb_build_array(u.generation, extract(epoch FROM u.sign_in_since),
                    a.id, r.permissions & site.permissions_mask, employee.id, employment.id, employment.ends_before,
                    extract(epoch FROM a.valid_until), boundary.starts_on, boundary.ends_before, placement.ends_before)::text,
                ',' ORDER BY a.id), 'UTF8')), 'hex') AS revision
        FROM site
        JOIN secpal.tenant t ON t.id = site.tenant_id
        JOIN secpal.tenant_membership m ON m.tenant_id = t.id AND m.tenant_epoch = t.authority_epoch AND (
            m.state = 'active' OR (site.claim IS NOT NULL AND m.state='suspended'
                AND m.suspended_since >= (site.claim->>'deadline')::timestamptz))
        JOIN secpal.live_user_identity u ON u.account_id = m.account_id AND u.installation_id = site.installation_id
            AND u.state = 'active'
        JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.membership_id) = (t.id, m.id)
            AND employee.unlinked_at IS NULL
        JOIN secpal.employment_period employment ON (employment.tenant_id, employment.employee_id) = (t.id, employee.employee_id)
            AND employment.starts_on <= site.business_on AND (employment.ends_before IS NULL OR employment.ends_before > site.business_on)
        JOIN secpal.tenant_assignment a ON (a.tenant_id, a.membership_id, a.tenant_epoch, a.identity_epoch) =
            (t.id, m.id, t.authority_epoch, u.authority_epoch) AND a.scope_tenant_id = t.id
        JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (t.id, a.role_id)
        LEFT JOIN secpal.site_establishment boundary ON (boundary.tenant_id, boundary.site_id) = (t.id, site.site_id)
            AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
            AND boundary.starts_on <= site.business_on AND (boundary.ends_before IS NULL OR boundary.ends_before > site.business_on)
        LEFT JOIN secpal.employee_placement placement ON (placement.tenant_id, placement.employee_id, placement.establishment_id) =
            (t.id, employee.employee_id, a.establishment_id)
            AND placement.starts_on <= site.business_on AND (placement.ends_before IS NULL OR placement.ends_before > site.business_on)
        WHERE (site.claim IS NULL OR (u.account_id,m.id,u.authority_epoch) =
            ((site.claim->>'account')::uuid,(site.claim->>'membership')::uuid,(site.claim->>'identityEpoch')::uuid))
            AND (r.permissions & site.permissions_mask) <> 0 AND a.revoked_at IS NULL AND a.valid_from <= site.evaluated
            AND (a.valid_until IS NULL OR a.valid_until > site.evaluated)
            AND (a.site_id = site.site_id OR (a.site_id IS NULL AND
                (a.establishment_id IS NULL OR a.establishment_id = boundary.establishment_id)))
            AND secpal.employment_assignment_active(a, site.business_on)
        GROUP BY u.account_id, m.id, u.authority_epoch, site.expires_at, site.claim, site.permissions_mask
    )
    SELECT active.account_id, active.membership_id, active.authority_epoch, c.id, c.public_key,
        active.permissions >> 53, least(active.expires_at, active.next_end, (active.claim->>'deadline')::timestamptz), active.revision
    FROM active JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (purpose='shared' AND NOT (notice AND (sharing OR stock))
        OR purpose IN ('history','amend') AND NOT notice AND NOT sharing)
        AND active.permissions = (((CASE WHEN purpose='history' THEN 1 WHEN purpose='amend' THEN 17 WHEN notice THEN 5 WHEN sharing THEN 7 ELSE 3 END)::bigint << 53) | 17039360 | CASE WHEN stock THEN 2199023255552 ELSE 0 END)
        AND (active.claim IS NULL OR (
            encode(sha256(c.id),'hex')=active.claim->>'credentialFingerprint'
            AND (active.next_end IS NULL OR active.next_end >= (active.claim->>'deadline')::timestamptz)
            AND active.revision = active.claim->>'authorityRevision'))
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_duty_people(text,bytea,boolean,boolean,boolean,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_duty_people(text,bytea,boolean,boolean,boolean,text) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.work_offline_duty_people(origin text, certificate_digest bytea, sharing boolean, stock boolean, notice boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.work_offline_duty_people(origin,certificate_digest,sharing,stock,notice,'shared')
$$;

-- The server prepares a bounded personal projection per authorized credential.
-- No foreign row can consume another member's private history allowance.
CREATE FUNCTION secpal.offline_duty_history(fingerprint text)
RETURNS TABLE (document text, head uuid, cancelled boolean, closed timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH readers AS (
        SELECT p.membership_id,access.stock
        FROM (VALUES(false),(true)) access(stock)
        CROSS JOIN LATERAL secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
            decode(current_setting('secpal.offline_certificate',true),'hex'),false,access.stock,false,'history') p
        WHERE encode(sha256(p.credential_id),'hex')=fingerprint
    )
    SELECT d.document,coalesce(a.id,d.id),coalesce(a.kind='cancelled',false),p.erased
    FROM secpal.work_offline_context() c
    JOIN secpal.duty_event d ON (d.tenant_id,d.site_id)=(c.tenant_id,c.site_id)
    JOIN readers r ON r.membership_id=d.membership_id AND r.stock=(d.document::jsonb->'brief'->'stock' IS NOT NULL)
    LEFT JOIN LATERAL (
        SELECT v.id,v.kind FROM secpal.duty_event v WHERE
            (v.tenant_id,v.site_id,v.membership_id,v.target)=(d.tenant_id,d.site_id,d.membership_id,d.id)
        ORDER BY v.position DESC LIMIT 1
    ) a ON true
    LEFT JOIN secpal.duty_photo_closure p ON (p.tenant_id,p.site_id,p.declaration)=(d.tenant_id,d.site_id,d.id)
    WHERE c.can_snapshot AND current_setting('secpal.offline_member',true)=''
    ORDER BY d.position DESC LIMIT 51
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_history(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_history(text) TO secpal_runtime;

-- Match the immutable source and the amendment head presented on this device.
-- An intervening amendment, erasure or cancellation requires clarification.
CREATE FUNCTION secpal.offline_duty_change_source(area uuid, original uuid, last_seen uuid, digest text, stock boolean)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT d.document
    FROM secpal.work_offline_custody() c
    JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.membership_id,d.id)=
        (c.tenant_id,c.site_id,c.membership_id,original)
    WHERE d.kind IN ('accepted','refused') AND d.book_id IS NOT DISTINCT FROM area
      AND (d.document::jsonb->'brief'->'stock' IS NOT NULL)=stock
      AND upper(encode(sha256(convert_to(d.document,'UTF8')),'hex'))=digest
      AND EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
          decode(current_setting('secpal.offline_certificate',true),'hex'),false,stock,false,'amend') a
          WHERE a.membership_id=c.membership_id)
      AND NOT EXISTS (SELECT FROM secpal.duty_event v
          WHERE (v.tenant_id,v.site_id,v.target)=(d.tenant_id,d.site_id,d.id) AND v.kind='cancelled')
      AND last_seen=coalesce((SELECT v.id FROM secpal.duty_event v
          WHERE (v.tenant_id,v.site_id,v.target)=(d.tenant_id,d.site_id,d.id)
          ORDER BY v.position DESC LIMIT 1),d.id)
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_change_source(uuid,uuid,uuid,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_change_source(uuid,uuid,uuid,text,boolean) TO secpal_runtime;

CREATE POLICY offline_duty_change_append ON secpal.duty_event FOR INSERT TO secpal_runtime WITH CHECK (
    kind IN ('corrected','supplemented','cancelled') AND target IS NOT NULL AND request_id=id
    AND (tenant_id,site_id,membership_id) IN (SELECT c.tenant_id,c.site_id,c.membership_id FROM secpal.work_offline_custody() c)
    AND (document::jsonb->'statement'->>'target')::uuid=target
    AND document::jsonb->'brief'=secpal.offline_duty_change_source(book_id,target,
        (document::jsonb#>>'{capture,change,head}')::uuid,document::jsonb#>>'{capture,change,digest}',
        (document::jsonb#>>'{capture,change,stock}')::boolean)::jsonb->'brief');
