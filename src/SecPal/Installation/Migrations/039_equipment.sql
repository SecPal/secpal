-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Only the submit transaction sets offline_capture, after verification of
-- the protected grant, personal proof and signed envelope. Reconstruct the
-- roster at issuance, but keep revocation, identity, credential, policy and
-- endpoint checks live. No new grant, session or snapshot can use this row.
CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean, matters boolean, equipment boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH binding AS (
        SELECT nullif(current_setting(CASE WHEN equipment THEN 'secpal.equipment_capture' ELSE 'secpal.offline_capture' END,true),'')::jsonb AS claim
    ), site AS (
        SELECT approved.*, claim, coalesce((claim->>'issued')::timestamptz,approved.issued_at) AS evaluated,
            secpal.business_date(approved.business_zone,coalesce((claim->>'issued')::timestamptz,approved.issued_at)) AS business_on,
            CASE WHEN equipment THEN 32985349095424::bigint WHEN confidential AND matters THEN 7550009344::bigint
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
    WHERE (active.permissions & 262144) <> 0 AND CASE WHEN equipment THEN (active.permissions & 2199023255552)<>0 WHEN confidential AND matters THEN active.named_reader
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



REVOKE ALL ON FUNCTION secpal.work_offline_people(text,bytea,boolean,boolean,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_people(text,bytea,boolean,boolean,boolean,boolean) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean, matters boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.work_offline_people(origin, certificate_digest, confidential, amendments, matters, false);
$$;

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 9007199254740991);

-- The service binds one site per transaction after checking effective scope.
-- WORK uses the same admitted site and certificate as the signed roster.
CREATE FUNCTION secpal.equipment_scope(org uuid, location uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT location::text = current_setting('secpal.equipment_site',true)
        AND org::text = current_setting('secpal.equipment_tenant',true)
        AND (org = secpal.guard_tenant() OR EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE (c.tenant_id,c.site_id)=(org,location)) OR (secpal.tenant_context() IS NULL AND EXISTS (
            SELECT FROM secpal.work_offline_site(current_setting('secpal.offline_origin',true),
                decode(current_setting('secpal.offline_certificate',true),'hex')) s
            WHERE (s.tenant_id,s.site_id) = (org,location) AND s.policy_id::text=current_setting('secpal.offline_policy',true))));
$$;
REVOKE ALL ON FUNCTION secpal.equipment_scope(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.equipment_scope(uuid,uuid) TO secpal_runtime;

CREATE TABLE secpal.equipment_standard (
    tenant_id uuid PRIMARY KEY REFERENCES secpal.tenant(id),
    settings jsonb NOT NULL
);
ALTER TABLE secpal.equipment_standard ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.equipment_standard FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.equipment_standard TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.equipment_standard FOR SELECT TO secpal_backup USING (true);
CREATE POLICY scoped ON secpal.equipment_standard TO secpal_runtime USING (tenant_id=secpal.guard_tenant());
GRANT SELECT ON secpal.equipment_standard TO secpal_backup;
GRANT SELECT,INSERT,UPDATE ON secpal.equipment_standard TO secpal_runtime;

CREATE TABLE secpal.equipment_place (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    control text NOT NULL CHECK (control IN ('exclusive','shared','partial')),
    PRIMARY KEY (tenant_id, site_id, id), UNIQUE (tenant_id, site_id, name),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
CREATE TABLE secpal.equipment_party (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('employee','person','company')),
    employee_id uuid, name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    CHECK ((kind='employee')=(employee_id IS NOT NULL)),
    PRIMARY KEY (tenant_id, site_id, id), UNIQUE (tenant_id,site_id,employee_id),
    FOREIGN KEY (tenant_id, employee_id) REFERENCES secpal.employee(tenant_id,id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
CREATE TABLE secpal.equipment_policy (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, revision uuid NOT NULL,
    configured_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id,site_id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
CREATE TABLE secpal.equipment_item (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, id uuid NOT NULL,
    home uuid NOT NULL, details jsonb NOT NULL, revision uuid NOT NULL,
    rules jsonb NOT NULL, approved_by uuid, projection jsonb NOT NULL, latest uuid, protected_projection bytea,
    PRIMARY KEY (tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,approved_by) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id, site_id, home) REFERENCES secpal.equipment_place(tenant_id,site_id,id)
);
CREATE TABLE secpal.equipment_event (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, item_id uuid NOT NULL, id uuid NOT NULL,
    received timestamptz NOT NULL DEFAULT statement_timestamp(),
    state text NOT NULL CHECK (state IN ('accepted','withheld')),
    nonce bytea NOT NULL CHECK (octet_length(nonce)=32),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint)=32),
    document jsonb NOT NULL, checkpoint bytea NOT NULL CHECK (octet_length(checkpoint)=32),
    journal uuid,
    CHECK (journal IS NULL OR state='accepted'),
    PRIMARY KEY (tenant_id, site_id, id), UNIQUE (tenant_id,site_id,item_id,id),
    UNIQUE (tenant_id,site_id,journal),
    FOREIGN KEY (tenant_id, site_id, item_id) REFERENCES secpal.equipment_item(tenant_id,site_id,id)
);
CREATE INDEX equipment_history ON secpal.equipment_event(tenant_id,site_id,item_id,received);
CREATE TABLE secpal.equipment_part (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, event_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('person','signature','proof','movement')),
    ciphertext bytea NOT NULL, expires timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,site_id,event_id,kind),
    FOREIGN KEY (tenant_id,site_id,event_id) REFERENCES secpal.equipment_event(tenant_id,site_id,id) ON DELETE CASCADE
);
CREATE TABLE secpal.equipment_hold (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, event_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(), member_id uuid NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 250),
    created timestamptz NOT NULL DEFAULT statement_timestamp(), until_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,site_id,event_id,id),
    FOREIGN KEY (tenant_id,site_id,event_id) REFERENCES secpal.equipment_event(tenant_id,site_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,member_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
DO $$
DECLARE
    tab text;
BEGIN
    FOREACH tab IN ARRAY ARRAY['equipment_place','equipment_party','equipment_policy','equipment_item',
        'equipment_event','equipment_part','equipment_hold'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY',tab);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY',tab);
        EXECUTE format('CREATE POLICY migration ON secpal.%I TO secpal_migration USING (true)',tab);
        EXECUTE format('CREATE POLICY backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)',tab);
        EXECUTE format('CREATE POLICY scoped ON secpal.%I TO secpal_runtime USING (secpal.equipment_scope(tenant_id,site_id))',tab);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup',tab);
        EXECUTE format('GRANT SELECT, INSERT ON secpal.%I TO secpal_runtime',tab);
    END LOOP;
END;
$$;
GRANT UPDATE (projection,protected_projection,latest,rules,revision,approved_by) ON secpal.equipment_item TO secpal_runtime;
GRANT UPDATE (settings,revision,configured_at) ON secpal.equipment_policy TO secpal_runtime;
GRANT DELETE ON secpal.equipment_party TO secpal_runtime;

-- A non-reversible spent request marker prevents restoration by a late retry.
CREATE TABLE secpal.equipment_spent (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, token bytea NOT NULL,
    PRIMARY KEY (tenant_id,site_id,token),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
ALTER TABLE secpal.equipment_spent ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.equipment_spent FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.equipment_spent TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.equipment_spent FOR SELECT TO secpal_backup USING (true);
CREATE POLICY scoped ON secpal.equipment_spent FOR SELECT TO secpal_runtime USING (secpal.equipment_scope(tenant_id,site_id));
GRANT SELECT ON secpal.equipment_spent TO secpal_backup, secpal_runtime;

-- Expiry is independent of the case status. An open loan needs only its recipient.
CREATE FUNCTION secpal.expire_equipment(org uuid, location uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(org), 'hex'), 0));
    IF secpal.guard_custody_authority(org) IS NULL
        THEN RAISE insufficient_privilege; END IF;
    DELETE FROM secpal.equipment_part p USING secpal.equipment_event e, secpal.equipment_item i
    WHERE (p.tenant_id,p.site_id)=(org,location) AND p.expires<=statement_timestamp()
        AND (e.tenant_id,e.site_id,e.id)=(org,location,p.event_id)
        AND (i.tenant_id,i.site_id,i.id)=(org,location,e.item_id)
        AND (p.kind<>'person' OR i.projection->>'loan' IS DISTINCT FROM p.event_id::text)
        AND NOT coalesce((SELECT h.until_at>statement_timestamp() FROM secpal.equipment_hold h
            WHERE (h.tenant_id,h.site_id,h.event_id)=(org,location,p.event_id) ORDER BY h.created DESC,h.id DESC LIMIT 1),false);
    WITH gone AS (DELETE FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id)=(org,location)
        AND NOT EXISTS (SELECT FROM secpal.equipment_part p WHERE (p.tenant_id,p.site_id,p.event_id)=(org,location,e.id))
        AND e.received < statement_timestamp()-interval '1 day' RETURNING e.id)
    INSERT INTO secpal.equipment_spent SELECT org,location,sha256(uuid_send(id)) FROM gone;
END;
$$;
REVOKE ALL ON FUNCTION secpal.expire_equipment(uuid,uuid) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        GRANT EXECUTE ON FUNCTION secpal.expire_equipment(uuid,uuid) TO secpal_guard_retention;
    END IF;
END;
$$;

CREATE POLICY equipment_standard_snapshot ON secpal.equipment_standard FOR SELECT TO secpal_runtime
    USING (secpal.equipment_scope(tenant_id,nullif(current_setting('secpal.equipment_site',true),'')::uuid));
CREATE FUNCTION secpal.equipment_zone(org uuid, location uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT business_time_zone FROM secpal.tenant WHERE id=org AND secpal.equipment_scope(org,location);
$$;
REVOKE ALL ON FUNCTION secpal.equipment_zone(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.equipment_zone(uuid,uuid) TO secpal_runtime;

-- Only the accepted source can mint its single system entry.
CREATE POLICY equipment_system_entry ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    recipient_membership IS NULL AND offline_review IS NULL AND creator_membership::text=current_setting('secpal.offline_member',true)
    AND EXISTS (SELECT FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id,e.journal)=
        (guard_entry.tenant_id,guard_entry.site_id,guard_entry.id) AND e.state='accepted'));
CREATE POLICY equipment_system_evidence ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    position=1 AND recipient_membership IS NULL AND document->>11='equipment'
    AND EXISTS (SELECT FROM secpal.equipment_event e WHERE (e.tenant_id,e.site_id,e.journal)=
        (guard_evidence.tenant_id,guard_evidence.site_id,guard_evidence.entry_id) AND e.state='accepted'));

CREATE POLICY equipment_retention_mapping ON secpal.guard_retention_policy FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE c.tenant_id=guard_retention_policy.tenant_id
        AND (guard_retention_policy.site_id IS NULL OR c.site_id=guard_retention_policy.site_id)
        AND secpal.equipment_scope(c.tenant_id,c.site_id)));
