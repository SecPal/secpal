-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Only the submit transaction sets offline_capture, after verification of
-- the protected grant, personal proof and signed envelope. Reconstruct the
-- roster at issuance, but keep revocation, identity, credential, policy and
-- endpoint checks live. No new grant, session or snapshot can use this row.
CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean, matters boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH binding AS (
        SELECT nullif(current_setting('secpal.offline_capture',true),'')::jsonb AS claim
    ), site AS (
        SELECT approved.*, claim, coalesce((claim->>'issued')::timestamptz,approved.issued_at) AS evaluated,
            secpal.business_date(approved.business_zone,coalesce((claim->>'issued')::timestamptz,approved.issued_at)) AS business_on,
            CASE WHEN confidential AND matters THEN 7550009344::bigint
                WHEN matters THEN 1124335616::bigint WHEN confidential AND amendments THEN 5301862400::bigint
                WHEN confidential THEN 2198077440::bigint WHEN amendments THEN 1023672320::bigint ELSE 50593792::bigint END AS permissions_mask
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
            bool_or(a.site_id=site.site_id AND (r.permissions & 4295229440::bigint)=4295229440::bigint) AS named_reader,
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
        JOIN secpal.tenant_membership m ON m.tenant_id = t.id AND m.tenant_epoch = t.authority_epoch AND m.state = 'active'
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
        active.permissions, least(active.expires_at, active.next_end, (active.claim->>'deadline')::timestamptz), active.revision
    FROM active JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (active.permissions & 262144) <> 0 AND CASE WHEN confidential AND matters THEN active.named_reader
        WHEN matters THEN (active.permissions & 1073741824)<>0 AND (active.permissions & 50331648)<>0
        WHEN confidential AND amendments
        THEN active.named_reader AND (active.permissions & 1006632960)<>0
        ELSE (active.permissions & 50331648)<>0 END
        AND (active.claim IS NULL OR (
            encode(sha256(c.id),'hex')=active.claim->>'credentialFingerprint'
            AND (active.next_end IS NULL OR active.next_end >= (active.claim->>'deadline')::timestamptz)
            AND active.revision = CASE WHEN matters OR amendments THEN active.claim->>'changeRevision'
                WHEN confidential THEN active.claim->>'authorRevision' ELSE active.claim->>'authorityRevision' END))
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;


-- An append using the historical actor must be the one immutable request.
CREATE OR REPLACE FUNCTION secpal.guard_capture_binding() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    claim jsonb := nullif(current_setting('secpal.offline_capture',true),'')::jsonb;
BEGIN
    IF claim IS NOT NULL AND (
        NEW.document->>11 IS DISTINCT FROM 'android-work-offline'
        OR (NEW.tenant_id::text,NEW.site_id::text,NEW.document->>8,NEW.document->>9,NEW.document->>10,
            NEW.document->>23,NEW.document->24->>'grant',NEW.document->24->>'endpointPayloadDigest')
        IS DISTINCT FROM (claim->>'tenant',claim->>'site',claim->>'account',claim->>'membership',claim->>'endpoint',
            claim->>'request',claim->>'grant',claim->>'digest'))
    THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_capture_binding() FROM PUBLIC;
CREATE OR REPLACE TRIGGER guard_capture_binding BEFORE INSERT ON secpal.guard_evidence
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_capture_binding();
