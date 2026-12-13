-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Combined mode is for amendments by the original named recipient. Site
-- read and confidential read must coexist on a direct site assignment, as
-- online. Ordinary read and a current route for *new* reports are immaterial.

CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT approved.*, secpal.business_date(approved.business_zone, approved.issued_at) AS business_on,
            CASE WHEN confidential AND amendments THEN 5301862400::bigint
                WHEN confidential THEN 2198077440::bigint WHEN amendments THEN 1023672320::bigint ELSE 50593792::bigint END AS permissions_mask
        FROM secpal.work_offline_site(origin, certificate_digest) approved
    ), active AS (
        SELECT u.account_id, m.id AS membership_id, u.authority_epoch, site.expires_at,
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
        WHERE (r.permissions & site.permissions_mask) <> 0 AND a.revoked_at IS NULL AND a.valid_from <= site.issued_at
            AND (a.valid_until IS NULL OR a.valid_until > site.issued_at)
            AND (a.site_id = site.site_id OR (a.site_id IS NULL AND
                (a.establishment_id IS NULL OR a.establishment_id = boundary.establishment_id)))
            AND secpal.employment_assignment_active(a, site.business_on)
        GROUP BY u.account_id, m.id, u.authority_epoch, site.expires_at, site.permissions_mask
    )
    SELECT active.account_id, active.membership_id, active.authority_epoch, c.id, c.public_key,
        active.permissions, least(active.expires_at, active.next_end), active.revision
    FROM active JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (active.permissions & 262144) <> 0 AND CASE WHEN confidential AND amendments
        THEN active.named_reader AND (active.permissions & 1006632960)<>0
        ELSE (active.permissions & 50331648)<>0 END
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;

CREATE OR REPLACE FUNCTION secpal.guard_private_targets(org uuid, location uuid)
RETURNS TABLE (entry uuid, book uuid, occurred text, content jsonb, version uuid, creator_account uuid,
    category uuid, template uuid, form jsonb, recipient uuid, original_member uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, e.book_id, v.document->>12, v.document->21, e.last_event, (original.document->>8)::uuid,
        e.category_id, e.template_version, v.document->22, e.recipient_membership, e.creator_membership
    FROM secpal.guard_entry e JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
    JOIN secpal.guard_evidence original ON (original.tenant_id,original.site_id,original.entry_id,original.position)
        =(e.tenant_id,e.site_id,e.id,1)
    WHERE (e.tenant_id,e.site_id)=(org,location) AND e.matter_id IS NULL AND v.recipient_membership=e.recipient_membership
        AND secpal.guard_retention_days(e.tenant_id,e.site_id,e.category_id) IS NOT NULL
        AND original.recipient_membership=e.recipient_membership AND original.document->>9=e.creator_membership::text
        AND NOT coalesce(original.document->24 ? 'sealedArchive',false)
        AND EXISTS (SELECT FROM secpal.work_offline_people(current_setting('secpal.offline_origin',true),
            CASE WHEN current_setting('secpal.offline_certificate',true) ~ '^[0-9a-f]{64}$'
                THEN decode(current_setting('secpal.offline_certificate',true),'hex') END,true,true) p
            WHERE p.membership_id=e.recipient_membership AND (p.permissions &
                (CASE WHEN p.account_id=(original.document->>8)::uuid THEN 67108864 ELSE 671088640 END | 268435456))<>0)
        AND (e.offline_review IS NULL OR e.offline_review='accepted')
        AND NOT e.cancelled AND EXISTS (SELECT FROM secpal.work_offline_context() c
            WHERE (c.tenant_id,c.site_id)=(org,location) AND current_setting('secpal.offline_member',true)='')
    ORDER BY e.last_received DESC,e.id DESC LIMIT 100
$$;
REVOKE ALL ON FUNCTION secpal.guard_private_targets(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_private_targets(uuid,uuid) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.guard_amendable()
RETURNS TABLE (org uuid, location uuid, entry uuid, base uuid, author uuid, endpoint uuid, action text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT e.tenant_id,e.site_id,e.id,e.last_event,c.membership_id,c.endpoint_id,
        current_setting('secpal.amend_kind',true)
    FROM secpal.work_offline_custody() c JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id)=(c.tenant_id,c.site_id)
    JOIN secpal.guard_evidence original ON (original.tenant_id,original.site_id,original.entry_id,original.position)
        =(e.tenant_id,e.site_id,e.id,1)
    JOIN secpal.work_offline_people(current_setting('secpal.offline_origin',true),
        CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.offline_certificate',true),'hex') END,e.recipient_membership IS NOT NULL,true) p ON p.membership_id=c.membership_id
    WHERE current_setting('secpal.offline_custody_recovery',true)=''
        AND e.id::text=current_setting('secpal.amend_entry',true)
        AND e.last_event::text=current_setting('secpal.amend_base',true)
        AND CASE WHEN current_setting('secpal.amend_private',true)='true' THEN
            e.recipient_membership=c.membership_id AND original.recipient_membership=c.membership_id
            AND e.creator_membership::text=current_setting('secpal.amend_creator',true)
            AND original.document->>9=e.creator_membership::text
            AND NOT coalesce(original.document->24 ? 'sealedArchive',false)
            ELSE e.recipient_membership IS NULL END
        AND e.matter_id IS NULL AND NOT e.cancelled
        AND (e.offline_review IS NULL OR e.offline_review='accepted')
        AND secpal.guard_retention_days(e.tenant_id,e.site_id,e.category_id) IS NOT NULL
        AND original.document->>8 IS NOT NULL
        AND (p.permissions & CASE WHEN e.recipient_membership IS NULL THEN 16777216 ELSE 4294967296 END)<>0 AND (p.permissions & CASE
            WHEN current_setting('secpal.amend_kind',true) IN ('corrected','supplemented')
                THEN CASE WHEN (original.document->>8)::uuid=p.account_id THEN 67108864 ELSE 134217728 END
            WHEN current_setting('secpal.amend_kind',true)='cancelled' THEN 268435456
            WHEN current_setting('secpal.amend_kind',true)='flagged' AND (original.document->>8)::uuid<>p.account_id THEN 536870912
            ELSE 0 END)<>0
$$;

-- Keep the restrictive policies for requests, exports and general reads.
-- Only this exact conditional append can inspect its own history.
ALTER POLICY guard_entry_disposition_visibility ON secpal.guard_entry USING (
    secpal.guard_offline_visible(tenant_id,site_id,id)
    OR (tenant_id,site_id,id) IN (SELECT org,location,entry FROM secpal.guard_amendable()));
ALTER POLICY guard_evidence_disposition_visibility ON secpal.guard_evidence USING (
    secpal.guard_offline_visible(tenant_id,site_id,entry_id)
    OR (tenant_id,site_id,entry_id) IN (SELECT org,location,entry FROM secpal.guard_amendable()));
ALTER POLICY guard_change_history ON secpal.guard_evidence USING (
    (tenant_id,site_id,entry_id) IN (SELECT org,location,entry FROM secpal.guard_amendable()));
ALTER POLICY guard_change_append ON secpal.guard_evidence WITH CHECK (
    position>1 AND document->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
    AND (recipient_membership IS NULL OR document->24->>'originalMember'=current_setting('secpal.amend_creator',true))
    AND (tenant_id,site_id,entry_id,kind,document->>9,document->>10,document->24->'amendment'->>'expectedVersion')
        IN (SELECT org,location,entry,action,author::text,endpoint::text,base::text FROM secpal.guard_amendable()));

ALTER TABLE secpal.guard_private_transfer ADD COLUMN original_member uuid;

CREATE OR REPLACE FUNCTION secpal.guard_assert_evidence_recipient()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.position = 1 AND (NEW.document->24 ? 'sealedArchive' OR EXISTS (SELECT FROM secpal.private_upload())) THEN
        IF NOT EXISTS (
            SELECT FROM secpal.private_upload() p JOIN secpal.guard_entry e
                ON (e.tenant_id,e.site_id,e.creator_membership,e.recipient_membership)=(p.tenant_id,p.site_id,p.author,p.recipient)
            WHERE (e.tenant_id,e.site_id,e.id,e.recipient_membership)=(NEW.tenant_id,NEW.site_id,NEW.entry_id,NEW.recipient_membership)
                AND NEW.document->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
                AND (NEW.document->>9,NEW.document->>10,NEW.document->>17,NEW.document->>23)
                    =(p.author::text,p.endpoint_id::text,p.recipient::text,p.request_id::text)
                AND sha256(convert_to(jsonb_build_array(NEW.document->24->>'grant',NEW.document->24->>'endpointPayloadDigest',
                    NEW.document->24->>'endpointSignature')::text,'UTF8'))=p.binding
                AND (NEW.document->24->>'originalMember') IS NOT DISTINCT FROM p.original_member::text
                AND NEW.document->24->'sealedArchive'->>'approval'=p.id::text
                AND NEW.document->24->'sealedArchive'->>'reviewer'=p.reviewer::text
                AND NEW.document->24->'sealedArchive'->>'reason'=p.reason
                AND (NEW.document->24->'sealedArchive'->>'approvedAt')::timestamptz=p.approved
                AND secpal.guard_retention_days(p.tenant_id,p.site_id,e.category_id) IS NOT NULL)
        THEN RAISE insufficient_privilege; END IF;
    ELSIF NEW.position>1 AND EXISTS (SELECT FROM secpal.guard_evidence v WHERE
        (v.tenant_id,v.site_id,v.entry_id,v.position)=(NEW.tenant_id,NEW.site_id,NEW.entry_id,1)
            AND v.document->24 ? 'sealedArchive') THEN
        IF NEW.kind NOT IN ('held','released') OR secpal.private_officer(NEW.site_id) IS DISTINCT FROM true
            OR NEW.tenant_id IS DISTINCT FROM secpal.guard_tenant()
            OR NEW.id::text IS DISTINCT FROM current_setting('secpal.private_hold',true)
        THEN RAISE insufficient_privilege; END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM secpal.guard_entry e WHERE
        (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id)
        AND e.recipient_membership IS NOT DISTINCT FROM NEW.recipient_membership
        AND (e.recipient_membership IS NULL OR e.recipient_membership = (SELECT secpal.guard_membership())
            OR NEW.position>1 AND NEW.recipient_membership::text=NEW.document->>9
                AND (e.tenant_id,e.site_id,e.id,NEW.recipient_membership,NEW.kind) IN
                    (SELECT org,location,entry,author,action FROM secpal.guard_amendable())
            OR NEW.position = 1 AND (e.creator_membership = (SELECT secpal.guard_membership())
                OR secpal.work_offline_confidential_target(e.tenant_id, e.site_id, e.creator_membership::text, e.recipient_membership))))
    THEN
        RAISE foreign_key_violation USING MESSAGE = 'The guard evidence resource is unavailable';
    END IF;

    IF NEW.position = 1 AND (NEW.kind <> 'recorded' OR NEW.predecessor <> decode(repeat('00', 32), 'hex'))
        OR NEW.position > 1 AND (NEW.kind = 'recorded' OR NOT EXISTS (
            SELECT 1 FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id, prior.site_id, prior.entry_id, prior.position) =
                (NEW.tenant_id, NEW.site_id, NEW.entry_id, NEW.position - 1) AND prior.checkpoint = NEW.predecessor))
    THEN
        RAISE check_violation USING MESSAGE = 'The guard evidence order is invalid';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE change jsonb := e.document->24->'amendment';
BEGIN
    IF change IS NULL THEN RETURN secpal.guard_attachment_matches_capture(e); END IF;
    IF e.document->>11 IS DISTINCT FROM 'android-work-offline'
        OR e.document->>18 IS NOT NULL
        OR e.document->>17 IS DISTINCT FROM e.recipient_membership::text
        OR (CASE WHEN e.recipient_membership IS NULL THEN e.document->24 ?| ARRAY['confidentialRoute','sealedArchive','originalMember']
            ELSE e.document->>9 IS DISTINCT FROM e.recipient_membership::text
                OR e.document->24->>'originalMember' IS NULL
                OR e.document->24->'confidentialRoute' IS DISTINCT FROM jsonb_build_object(
                    'recipient',e.recipient_membership,'route','entry','revision',change->>'expectedVersion')
                OR (e.document->24 ? 'sealedArchive')<>(e.position=1)
                OR e.document->24 ?| ARRAY['custody','withholdingReason'] END)
        OR (change->>'kind' IN ('corrected','supplemented','flagged','cancelled')) IS DISTINCT FROM true
        OR change->>'entryId' IS NULL OR change->>'expectedVersion' IS NULL
    THEN RETURN false; END IF;
    IF e.position=1 AND e.recipient_membership IS NOT NULL THEN
        IF e.kind<>'recorded' OR e.entry_id::text=change->>'entryId' THEN RETURN false; END IF;
    ELSIF e.position=1 THEN
        RETURN e.document->24 ? 'withholdingReason' AND e.entry_id::text<>change->>'entryId'
            AND secpal.guard_attachment_matches_capture(e);
    ELSIF e.document->24 ?| ARRAY['custody','withholdingReason'] OR change->>'kind'<>e.kind
        OR change->>'entryId'<>e.entry_id::text OR e.document->>20 IS DISTINCT FROM change->>'reason'
        OR NOT EXISTS (SELECT FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id,prior.site_id,prior.entry_id,prior.position)=(e.tenant_id,e.site_id,e.entry_id,e.position-1)
                AND prior.id::text=change->>'expectedVersion')
    THEN RETURN false; END IF;
    IF e.document->>0='secpal-guard-evidence-v3' AND jsonb_array_length(e.document)=25 THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v1"'::jsonb);
    ELSIF e.document->>0='secpal-guard-evidence-v4' AND jsonb_array_length(e.document)=26 AND change->>'kind'='supplemented' THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v2"'::jsonb);
    ELSE RETURN false;
    END IF;
    RETURN secpal.guard_attachment_matches_online(e);
END;
$$;

CREATE TRIGGER private_amendment_replay AFTER DELETE ON secpal.guard_evidence FOR EACH ROW
    WHEN (OLD.position>1 AND OLD.recipient_membership IS NOT NULL AND OLD.document->24 ? 'amendment')
    EXECUTE FUNCTION secpal.remember_private_purge();

-- A private amendment has the same actor and recipient. Bind its original
-- author's membership too, so no involved account can act as custodian.
CREATE OR REPLACE FUNCTION secpal.private_receipt(origin text, cert bytea, org uuid, scope_site uuid, device uuid,
    member uuid, target uuid, request uuid, grant_id uuid, digest text, signature text, register boolean, creator uuid)
RETURNS TABLE (state text, approval uuid, reviewer_id uuid, decided timestamptz, rationale text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE scope record;
DECLARE prior record;
DECLARE pending secpal.guard_private_transfer;
DECLARE commitment bytea := sha256(convert_to(jsonb_build_array(grant_id,digest,signature)::text,'UTF8'));
BEGIN
    SELECT t.authority_epoch, g.authority INTO scope
    FROM secpal.tenant t JOIN secpal.work_endpoint d ON d.installation_id=t.installation_id
    JOIN secpal.guard_logbook_admission g ON g.tenant_id=t.id
    JOIN secpal.customer_site s ON s.tenant_id=t.id
    JOIN secpal.tenant_membership a ON a.tenant_id=t.id AND a.id=member
    JOIN secpal.tenant_membership b ON b.tenant_id=t.id AND b.id=target AND
        (creator IS NULL AND b.account_id<>a.account_id OR creator IS NOT NULL AND member=target AND EXISTS
            (SELECT FROM secpal.tenant_membership h WHERE (h.tenant_id,h.id)=(org,creator)))
    WHERE (t.id,s.id,d.id,d.certificate_hash)=(org,scope_site,device,cert)
        AND secpal.guard_custody_authority(org)->>'origin'=$1;
    IF NOT FOUND THEN RETURN; END IF;
    DELETE FROM secpal.guard_private_transfer p WHERE p.tenant_id=org
        AND (coalesce(p.approved,p.opened)+interval '15 minutes'<=statement_timestamp()
             OR p.epoch<>scope.authority_epoch OR p.admission<>scope.authority
             OR p.approved IS NOT NULL AND p.revision IS DISTINCT FROM secpal.private_revision(org,p.site_id,p.reviewer));
    SELECT e.document AS doc INTO prior FROM secpal.guard_request r
    JOIN secpal.guard_evidence e ON (e.tenant_id,e.site_id,e.entry_id,e.id)=(r.tenant_id,r.site_id,r.entry_id,r.event_id)
    WHERE (r.tenant_id,r.membership_id,r.request_id)=(org,member,request);
    IF FOUND THEN
        IF (prior.doc->24->>'originalMember') IS NOT DISTINCT FROM creator::text AND prior.doc->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
            AND (prior.doc->>2, prior.doc->>9, prior.doc->>10, prior.doc->>17, prior.doc->>23,
                 prior.doc->24->>'grant', prior.doc->24->>'endpointPayloadDigest', prior.doc->24->>'endpointSignature')
                =(scope_site::text, member::text, device::text, target::text, request::text, grant_id::text,digest,signature)
        THEN
            state := CASE WHEN prior.doc->24 ? 'sealedArchive' THEN 'archived' ELSE 'accepted' END;
            RETURN NEXT;
        END IF;
        RETURN;
    END IF;
    SELECT * INTO prior FROM secpal.guard_private_spent
    WHERE request_key=sha256(convert_to(jsonb_build_array(org,member,request)::text,'UTF8'));
    IF FOUND THEN
        IF prior.endpoint_id=device AND prior.proof=sha256(convert_to(
            jsonb_build_array(scope_site,target,grant_id,digest,signature)::text,'UTF8')) THEN
            state := 'purged';
            RETURN NEXT;
        END IF;
        RETURN;
    END IF;
    IF register THEN
        INSERT INTO secpal.guard_private_transfer(tenant_id,site_id,endpoint_id,author,recipient,request_id,binding,epoch,admission,original_member)
        VALUES(org,scope_site,device,member,target,request,commitment,scope.authority_epoch,scope.authority,creator)
        ON CONFLICT DO NOTHING;
    END IF;
    SELECT * INTO pending FROM secpal.guard_private_transfer p
    WHERE p.original_member IS NOT DISTINCT FROM creator AND (p.tenant_id,p.site_id,p.endpoint_id,p.author,p.recipient,p.request_id,p.binding)
         =(org,scope_site,device,member,target,request,commitment);
    IF pending.reviewer IS NOT NULL AND pending.revision=secpal.private_revision(org,scope_site,pending.reviewer) THEN
        state := 'authorized';
        approval := pending.id;
        reviewer_id := pending.reviewer;
        decided := pending.approved;
        rationale := pending.reason;
    ELSE
        state := 'unconfirmed';
    END IF;
    RETURN NEXT;
END;
$$;
REVOKE ALL ON FUNCTION secpal.private_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,text,boolean,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,text,boolean,uuid) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.private_receipt(origin text, cert bytea, org uuid, scope_site uuid, device uuid,
    member uuid, target uuid, request uuid, grant_id uuid, digest text, signature text, register boolean)
RETURNS TABLE (state text, approval uuid, reviewer_id uuid, decided timestamptz, rationale text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.private_receipt($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULL::uuid)
$$;

CREATE OR REPLACE FUNCTION secpal.authorize_private_archive(scope_site uuid, ref uuid, rationale text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.guard_private_transfer p SET reviewer=secpal.guard_membership(),
        revision=secpal.private_revision(p.tenant_id,scope_site,secpal.guard_membership()),
        approved=statement_timestamp(),reason=rationale
    WHERE (p.tenant_id,p.site_id,p.id)=(secpal.guard_tenant(),scope_site,ref)
        AND p.admission::text=secpal.guard_custody_authority(p.tenant_id)->>'authority'
        AND p.epoch=(SELECT t.authority_epoch FROM secpal.tenant t WHERE t.id=p.tenant_id)
        AND secpal.private_officer(scope_site) AND p.reviewer IS NULL AND rationale IS NOT NULL
        AND secpal.private_independent(p.tenant_id,secpal.guard_membership(),p.author,coalesce(p.original_member,p.recipient))
        AND p.opened+interval '15 minutes'>statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.guard_request r
            WHERE (r.tenant_id,r.membership_id,r.request_id)=(p.tenant_id,p.author,p.request_id));
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.eligible_private_uploads(cert bytea)
RETURNS SETOF secpal.guard_private_transfer LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.guard_private_transfer p
    JOIN secpal.work_endpoint d ON d.id=p.endpoint_id
    JOIN secpal.tenant t ON t.id=p.tenant_id AND t.installation_id=d.installation_id AND t.authority_epoch=p.epoch
    WHERE d.certificate_hash=cert
        AND p.approved+interval '15 minutes'>statement_timestamp()
        AND secpal.private_independent(p.tenant_id,p.reviewer,p.author,coalesce(p.original_member,p.recipient))
        AND p.revision=secpal.private_revision(p.tenant_id,p.site_id,p.reviewer)
        AND secpal.guard_custody_authority(t.id)->>'authority'=p.admission::text
$$;

CREATE OR REPLACE FUNCTION secpal.private_cases(scope_site uuid)
RETURNS TABLE (ref uuid, activity timestamptz, state text, version uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.id,p.opened,CASE WHEN p.approved IS NULL THEN 'pending' ELSE 'authorized' END,NULL::uuid
    FROM secpal.guard_private_transfer p
    WHERE (p.tenant_id,p.site_id)=(secpal.guard_tenant(),scope_site) AND secpal.private_officer(scope_site)
        AND secpal.private_independent(p.tenant_id,secpal.guard_membership(),p.author,coalesce(p.original_member,p.recipient))
        AND p.admission::text=secpal.guard_custody_authority(p.tenant_id)->>'authority'
        AND p.epoch=(SELECT t.authority_epoch FROM secpal.tenant t WHERE t.id=p.tenant_id)
        AND (p.approved IS NULL OR p.revision=secpal.private_revision(p.tenant_id,p.site_id,p.reviewer))
        AND coalesce(p.approved,p.opened)+interval '15 minutes'>statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.guard_request r
            WHERE (r.tenant_id,r.membership_id,r.request_id)=(p.tenant_id,p.author,p.request_id))
    UNION ALL
    SELECT (v.document->24->'sealedArchive'->>'approval')::uuid,e.last_received,
        CASE WHEN e.hold THEN 'held' ELSE 'archived' END,e.last_event
    FROM secpal.guard_entry e JOIN secpal.guard_evidence v ON
        (v.tenant_id,v.site_id,v.entry_id,v.position)=(e.tenant_id,e.site_id,e.id,1)
    WHERE (e.tenant_id,e.site_id)=(secpal.guard_tenant(),scope_site) AND secpal.private_officer(scope_site)
        AND secpal.private_independent(e.tenant_id,secpal.guard_membership(),e.creator_membership,
            coalesce((v.document->24->>'originalMember')::uuid,e.recipient_membership))
        AND v.document->24 ? 'sealedArchive'
$$;

CREATE OR REPLACE FUNCTION secpal.private_hold_context(scope_site uuid, ref uuid, expected uuid)
RETURNS TABLE (context jsonb, leaves bytea[], predecessor bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_array(e.id,e.book_id,e.category_id,e.template_version,e.recipient_membership,
        first.document->12,first.document->22,e.hold),
        ARRAY(SELECT v.leaf FROM secpal.guard_evidence v WHERE
            (v.tenant_id,v.site_id,v.entry_id)=(e.tenant_id,e.site_id,e.id) ORDER BY v.position),latest.checkpoint
    FROM secpal.guard_entry e JOIN secpal.guard_evidence first
        ON (first.tenant_id,first.site_id,first.entry_id,first.position)=(e.tenant_id,e.site_id,e.id,1)
    JOIN secpal.guard_evidence latest ON (latest.tenant_id,latest.site_id,latest.entry_id,latest.id)
        =(e.tenant_id,e.site_id,e.id,e.last_event)
    WHERE (e.tenant_id,e.site_id,e.last_event)=(secpal.guard_tenant(),scope_site,expected)
        AND first.document->24->'sealedArchive'->>'approval'=ref::text
        AND secpal.private_independent(e.tenant_id,secpal.guard_membership(),e.creator_membership,
            coalesce((first.document->24->>'originalMember')::uuid,e.recipient_membership))
        AND secpal.private_officer(scope_site) AND current_setting('secpal.private_retention',true)='verified'
$$;
