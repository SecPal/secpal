-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Suspension is distinct from irrevocable withdrawal. An existing suspension
-- without a recorded boundary cannot establish historical eligibility.
ALTER TABLE secpal.tenant_membership ADD COLUMN suspended_since timestamptz;
CREATE FUNCTION secpal.membership_pause_time() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.suspended_since := CASE
        WHEN NEW.state <> 'suspended' THEN NULL
        WHEN TG_OP='UPDATE' AND OLD.state='suspended' THEN OLD.suspended_since
        ELSE statement_timestamp() END;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.membership_pause_time() FROM PUBLIC;
CREATE TRIGGER membership_pause BEFORE INSERT OR UPDATE OF state,suspended_since ON secpal.tenant_membership
    FOR EACH ROW EXECUTE FUNCTION secpal.membership_pause_time();

-- A separate revision and deadline for ReadSites, ReadGuardLog, ReadDuty and
-- DeclareDuty. Only the shifted duty mask crosses the offline contract.
CREATE FUNCTION secpal.work_offline_duty_people(origin text, certificate_digest bytea)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH binding AS (
        SELECT nullif(current_setting('secpal.duty_capture',true),'')::jsonb AS claim
    ), site AS (
        SELECT approved.*, claim, coalesce((claim->>'issued')::timestamptz,approved.issued_at) AS evaluated,
            secpal.business_date(approved.business_zone,coalesce((claim->>'issued')::timestamptz,approved.issued_at)) AS business_on,
            ((3::bigint << 53) | 17039360) AS permissions_mask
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
    WHERE active.permissions = ((3::bigint << 53) | 17039360)
        AND (active.claim IS NULL OR (
            encode(sha256(c.id),'hex')=active.claim->>'credentialFingerprint'
            AND (active.next_end IS NULL OR active.next_end >= (active.claim->>'deadline')::timestamptz)
            AND active.revision = active.claim->>'authorityRevision'))
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_duty_people(text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_duty_people(text,bytea) TO secpal_runtime;

-- Only the approved shared site snapshot may include this projection.
-- Personal receipts and private journal content never enter the roster.
CREATE FUNCTION secpal.offline_duty_brief()
RETURNS TABLE (book uuid, label text, company text, sources jsonb, notices jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT c.tenant_id,c.site_id,t.legal_name
        FROM secpal.work_offline_context() c JOIN secpal.tenant t ON t.id=c.tenant_id
        WHERE c.can_snapshot AND current_setting('secpal.offline_member',true)=''
          AND EXISTS (SELECT FROM secpal.work_offline_duty_people(current_setting('secpal.offline_origin',true),
            decode(current_setting('secpal.offline_certificate',true),'hex')))
    )
    SELECT b.id,b.name,s.legal_name,
      coalesce((SELECT jsonb_agg(jsonb_build_object('entry',e.id,'version',e.last_event,
               'title',v.document->21->>'title','occurred',v.document->>12,'open',e.matter_state IS NOT NULL)
               ORDER BY e.occurred_at DESC,e.id)
        FROM secpal.guard_entry e
        JOIN secpal.guard_entry r ON (r.tenant_id,r.site_id,r.book_id,r.id)=(e.tenant_id,e.site_id,e.book_id,e.matter_id)
        JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
        WHERE (e.tenant_id,e.site_id,e.book_id)=(s.tenant_id,s.site_id,b.id)
          AND e.recipient_membership IS NULL AND r.recipient_membership IS NULL AND v.recipient_membership IS NULL
          AND e.offline_review IS NULL AND r.offline_review IS NULL AND NOT e.cancelled AND NOT r.cancelled
          AND r.matter_state='open'), '[]'),
      coalesce((SELECT jsonb_agg(jsonb_build_object('id',n.id,'text',n.document::jsonb->'statement'->>'note',
               'published',n.received,'until',expiry.until_at) ORDER BY n.position DESC)
        FROM secpal.duty_event n CROSS JOIN LATERAL (
          SELECT n.received + (n.document::jsonb->'statement'->>'minutes')::int * interval '1 minute' AS until_at
        ) expiry
        WHERE (n.tenant_id,n.site_id)=(s.tenant_id,s.site_id) AND n.book_id IS NOT DISTINCT FROM b.id
          AND n.kind='notice' AND (expiry.until_at IS NULL OR expiry.until_at>statement_timestamp())
          AND NOT EXISTS (SELECT FROM secpal.duty_event v WHERE (v.tenant_id,v.site_id,v.target)=(n.tenant_id,n.site_id,n.id)
              AND v.kind IN ('notice','withdrawn'))), '[]')
    FROM scope s LEFT JOIN secpal.guard_book b ON (b.tenant_id,b.site_id)=(s.tenant_id,s.site_id) AND b.archived_at IS NULL
    ORDER BY b.general DESC,b.name,b.id
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_brief() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_brief() TO secpal_runtime;

-- Signed device originals are separated from the personal history API.
CREATE TABLE secpal.duty_capture (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    request_id uuid NOT NULL,
    received timestamptz NOT NULL,
    payload_digest bytea NOT NULL CHECK(octet_length(payload_digest)=32),
    evidence text NOT NULL CHECK(evidence IS JSON OBJECT),
    declaration uuid,
    PRIMARY KEY (tenant_id,membership_id,request_id),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id)
);
ALTER TABLE secpal.duty_capture ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_capture FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_capture TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_capture FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_custody ON secpal.duty_capture FOR INSERT TO secpal_runtime WITH CHECK (
    (tenant_id,site_id,membership_id,endpoint_id) IN (SELECT * FROM secpal.work_offline_custody()));
GRANT SELECT ON secpal.duty_capture TO secpal_backup;
GRANT INSERT ON secpal.duty_capture TO secpal_runtime;
CREATE POLICY duty_offline_append ON secpal.duty_event FOR INSERT TO secpal_runtime WITH CHECK (
    kind IN ('accepted','refused') AND target IS NULL AND
    (tenant_id,site_id,membership_id) IN (SELECT c.tenant_id,c.site_id,c.membership_id FROM secpal.work_offline_custody() c));

CREATE FUNCTION secpal.offline_duty_receipt(request uuid)
RETURNS TABLE (ordinal bigint, checkpoint bytea, digest bytea, accepted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(h.position,0),h.checkpoint,p.payload_digest,p.declaration IS NOT NULL
    FROM secpal.work_offline_custody() c LEFT JOIN LATERAL (
        SELECT d.position,d.checkpoint FROM secpal.duty_event d
        WHERE (d.tenant_id,d.site_id)=(c.tenant_id,c.site_id) ORDER BY d.position DESC LIMIT 1
    ) h ON true LEFT JOIN secpal.duty_capture p ON
        (p.tenant_id,p.site_id,p.membership_id,p.endpoint_id,p.request_id)=(c.tenant_id,c.site_id,c.membership_id,c.endpoint_id,request)
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_receipt(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_receipt(uuid) TO secpal_runtime;
