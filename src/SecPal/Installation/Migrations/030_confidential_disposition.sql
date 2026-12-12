-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 2199023255551);

-- Only live transfer coordination. The signed capture and the consumed decision
-- go into guard_evidence, subject to normal independent verification and purge.
CREATE UNLOGGED TABLE secpal.guard_private_transfer (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    author uuid NOT NULL,
    recipient uuid NOT NULL,
    request_id uuid NOT NULL,
    binding bytea NOT NULL CHECK (octet_length(binding) = 32),
    epoch uuid NOT NULL,
    admission uuid NOT NULL,
    opened timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewer uuid,
    revision bytea,
    approved timestamptz,
    reason text CHECK (length(btrim(reason)) BETWEEN 1 AND 1000),
    UNIQUE (tenant_id, author, request_id),
    CHECK (reviewer IS NULL OR reviewer NOT IN (author, recipient))
);
ALTER TABLE secpal.guard_private_transfer ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_private_transfer FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.guard_private_transfer FROM PUBLIC, secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.guard_private_transfer TO secpal_backup;
CREATE POLICY private_migration ON secpal.guard_private_transfer TO secpal_migration USING (true);

-- Explicit direct site assignment, including ReadSites, independent of the
-- original parties. Recheck the assignment and identity at consumption.
CREATE FUNCTION secpal.private_revision(org uuid, scope_site uuid, member uuid)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT sha256(convert_to(jsonb_build_array(u.generation, u.authority_epoch, a.id, a.valid_until)::text,'UTF8'))
    FROM secpal.tenant t JOIN secpal.tenant_membership m ON m.tenant_id=t.id AND m.tenant_epoch=t.authority_epoch
    JOIN secpal.live_user_identity u ON u.account_id=m.account_id AND u.state='active'
    JOIN secpal.customer_site s ON s.tenant_id=t.id AND s.id=scope_site AND s.deactivated_at IS NULL
    JOIN secpal.tenant_assignment a ON (a.tenant_id,a.scope_tenant_id,a.membership_id,a.identity_epoch,a.tenant_epoch)
        = (t.id,t.id,m.id,u.authority_epoch,t.authority_epoch)
    JOIN secpal.tenant_role r ON (r.tenant_id,r.id)=(t.id,a.role_id)
    WHERE t.id=org AND m.id=member AND m.state='active' AND a.site_id=scope_site
        AND (r.permissions & 1099511889920)=1099511889920 AND a.revoked_at IS NULL
        AND a.valid_from<=statement_timestamp() AND (a.valid_until IS NULL OR a.valid_until>statement_timestamp())
        AND secpal.employment_assignment_active(a,secpal.business_date(t.business_time_zone,statement_timestamp()))
    ORDER BY a.id LIMIT 1
$$;

-- Reject replay after a controlled purge, even if an endpoint missed the
-- commit response. No original, personal IDs, clear request or timestamps.
-- Forget the replay guard with the historical endpoint that can present it.
CREATE TABLE secpal.guard_private_spent (
    endpoint_id uuid REFERENCES secpal.work_endpoint(id) ON DELETE CASCADE,
    request_key bytea PRIMARY KEY,
    proof bytea NOT NULL
);
ALTER TABLE secpal.guard_private_spent ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_private_spent FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.guard_private_spent FROM PUBLIC, secpal_runtime;
GRANT SELECT ON secpal.guard_private_spent TO secpal_backup;
CREATE POLICY spent_migration ON secpal.guard_private_spent TO secpal_migration USING (true);
CREATE POLICY spent_backup ON secpal.guard_private_spent FOR SELECT TO secpal_backup USING (true);

CREATE FUNCTION secpal.remember_private_purge()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO secpal.guard_private_spent(endpoint_id,request_key,proof)
    VALUES ((OLD.document->>10)::uuid,
        sha256(convert_to(jsonb_build_array(OLD.tenant_id,OLD.document->>9,OLD.document->>23)::text,'UTF8')),
        sha256(convert_to(jsonb_build_array(OLD.site_id,OLD.recipient_membership,OLD.document->24->>'grant',
            OLD.document->24->>'endpointPayloadDigest',OLD.document->24->>'endpointSignature')::text,'UTF8')));
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION secpal.remember_private_purge() FROM PUBLIC;
CREATE TRIGGER private_replay_guard AFTER DELETE ON secpal.guard_evidence FOR EACH ROW
    WHEN (OLD.position=1 AND OLD.recipient_membership IS NOT NULL AND OLD.document->24 ? 'confidentialRoute')
    EXECUTE FUNCTION secpal.remember_private_purge();

-- The caller has verified the protected grant and signature over the exact
-- capture digest. A historical certificate conveys no operational session.
CREATE FUNCTION secpal.private_receipt(origin text, cert bytea, org uuid, scope_site uuid, device uuid,
    member uuid, target uuid, request uuid, grant_id uuid, digest text, signature text, register boolean)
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
    JOIN secpal.tenant_membership b ON b.tenant_id=t.id AND b.id=target AND b.account_id<>a.account_id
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
        IF prior.doc->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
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
        INSERT INTO secpal.guard_private_transfer(tenant_id,site_id,endpoint_id,author,recipient,request_id,binding,epoch,admission)
        VALUES(org,scope_site,device,member,target,request,commitment,scope.authority_epoch,scope.authority)
        ON CONFLICT DO NOTHING;
    END IF;
    SELECT * INTO pending FROM secpal.guard_private_transfer p
    WHERE (p.tenant_id,p.site_id,p.endpoint_id,p.author,p.recipient,p.request_id,p.binding)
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

CREATE FUNCTION secpal.private_officer(scope_site uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT scope_site::text=current_setting('secpal.private_site',true)
        AND secpal.private_revision(secpal.guard_tenant(),scope_site,secpal.guard_membership()) IS NOT NULL
$$;

CREATE FUNCTION secpal.authorize_private_archive(scope_site uuid, ref uuid, rationale text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.guard_private_transfer p SET reviewer=secpal.guard_membership(),
        revision=secpal.private_revision(p.tenant_id,scope_site,secpal.guard_membership()),
        approved=statement_timestamp(),reason=rationale
    WHERE (p.tenant_id,p.site_id,p.id)=(secpal.guard_tenant(),scope_site,ref)
        AND p.admission::text=secpal.guard_custody_authority(p.tenant_id)->>'authority'
        AND p.epoch=(SELECT t.authority_epoch FROM secpal.tenant t WHERE t.id=p.tenant_id)
        AND secpal.private_officer(scope_site) AND p.reviewer IS NULL AND rationale IS NOT NULL
        AND secpal.guard_membership() NOT IN (p.author,p.recipient)
        AND p.opened+interval '15 minutes'>statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.guard_request r
            WHERE (r.tenant_id,r.membership_id,r.request_id)=(p.tenant_id,p.author,p.request_id));
    RETURN FOUND;
END;
$$;

CREATE FUNCTION secpal.private_upload()
RETURNS SETOF secpal.guard_private_transfer LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.guard_private_transfer p
    JOIN secpal.work_endpoint d ON d.id=p.endpoint_id
    JOIN secpal.tenant t ON t.id=p.tenant_id AND t.installation_id=d.installation_id AND t.authority_epoch=p.epoch
    WHERE p.id::text=current_setting('secpal.private_approval',true)
        AND encode(d.certificate_hash,'hex')=current_setting('secpal.offline_certificate',true)
        AND p.approved+interval '15 minutes'>statement_timestamp()
        AND p.revision=secpal.private_revision(p.tenant_id,p.site_id,p.reviewer)
        AND secpal.guard_custody_authority(t.id)->>'authority'=p.admission::text
$$;

-- Run after all files have been written and before the enclosing commit.
CREATE FUNCTION secpal.finish_private_archive()
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM secpal.guard_private_transfer p USING secpal.private_upload() a, secpal.guard_request r,
        secpal.guard_evidence v
    WHERE p.id=a.id AND (r.tenant_id,r.membership_id,r.request_id)=(a.tenant_id,a.author,a.request_id)
        AND (v.tenant_id,v.site_id,v.entry_id,v.id)=(r.tenant_id,r.site_id,r.entry_id,r.event_id)
        AND v.document->24->'sealedArchive'->>'approval'=p.id::text;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION secpal.finish_private_archive() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.finish_private_archive() TO secpal_runtime;

CREATE POLICY private_entry ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    offline_review IS NULL AND matter_id IS NULL AND (tenant_id,site_id,creator_membership,recipient_membership)
    IN (SELECT p.tenant_id,p.site_id,p.author,p.recipient FROM secpal.private_upload() p));
CREATE POLICY private_evidence ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    position=1 AND kind='recorded' AND (tenant_id,site_id,recipient_membership,document->>23)
    IN (SELECT p.tenant_id,p.site_id,p.recipient,p.request_id::text FROM secpal.private_upload() p));
CREATE POLICY private_request ON secpal.guard_request FOR INSERT TO secpal_runtime WITH CHECK (
    (tenant_id,site_id,membership_id,request_id)
    IN (SELECT p.tenant_id,p.site_id,p.author,p.request_id FROM secpal.private_upload() p));
CREATE POLICY private_book ON secpal.guard_book FOR SELECT TO secpal_runtime USING (
    (tenant_id,site_id) IN (SELECT p.tenant_id,p.site_id FROM secpal.private_upload() p));
CREATE POLICY guard_category_private ON secpal.guard_category FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.private_upload() c WHERE c.tenant_id = guard_category.tenant_id
        AND (guard_category.site_id IS NULL OR c.site_id = guard_category.site_id)));
CREATE POLICY guard_template_private ON secpal.guard_template FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.private_upload() c WHERE c.tenant_id = guard_template.tenant_id
        AND (guard_template.site_id IS NULL OR c.site_id = guard_template.site_id)));
CREATE POLICY guard_retention_private ON secpal.guard_retention_policy FOR SELECT TO secpal_runtime USING (
    EXISTS (SELECT FROM secpal.private_upload() c WHERE c.tenant_id = guard_retention_policy.tenant_id
        AND (guard_retention_policy.site_id IS NULL OR c.site_id = guard_retention_policy.site_id)));
CREATE OR REPLACE FUNCTION secpal.guard_offline_visible(organization uuid, site uuid, entry uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM secpal.guard_entry e
        WHERE (e.tenant_id, e.site_id, e.id) = (organization, site, entry)
            AND NOT EXISTS (SELECT FROM secpal.guard_evidence v
                WHERE (v.tenant_id,v.site_id,v.entry_id,v.position)=(organization,site,entry,1)
                    AND v.document->24 ? 'sealedArchive')
            AND (organization = secpal.guard_tenant()
                    AND (e.recipient_membership IS NULL OR e.recipient_membership = secpal.guard_membership())
                    AND (e.offline_review IS NULL OR e.offline_review = 'accepted'
                        OR site::text = current_setting('secpal.guard_offline_review_site', true))
                OR (e.offline_review IS NULL OR e.offline_review = 'accepted') AND e.recipient_membership IS NULL
                    AND (organization, site) IN (SELECT c.tenant_id, c.site_id FROM secpal.work_offline_context() c)));
$$;
CREATE OR REPLACE FUNCTION secpal.guard_offline_receipt(request uuid)
RETURNS TABLE (site_id uuid, entry_id uuid, event_id uuid, nonce bytea, fingerprint bytea, review text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.site_id, r.entry_id, r.event_id, r.nonce, r.fingerprint, e.offline_review
    FROM secpal.work_offline_custody() c
    JOIN secpal.guard_request r ON (r.tenant_id, r.site_id, r.membership_id) = (c.tenant_id, c.site_id, c.membership_id)
    JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id) = (r.tenant_id, r.site_id, r.entry_id)
    JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
    WHERE NOT coalesce(first.document->24 ? 'sealedArchive',false) AND r.request_id = request AND r.event_id = first.id AND first.document->>10 = c.endpoint_id::text
        AND (e.recipient_membership IS NULL OR secpal.work_offline_confidential_target(
            e.tenant_id, e.site_id, e.creator_membership::text, e.recipient_membership))
        AND first.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4');
$$;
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
CREATE OR REPLACE FUNCTION secpal.guard_offline_attachment_append(organization uuid, site uuid, entry uuid, event uuid, original uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM secpal.private_upload() p JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id)=(p.tenant_id,p.site_id)
        WHERE (v.tenant_id,v.site_id,v.entry_id,v.id)=(organization,site,entry,event)
            AND v.document->24->'sealedArchive'->>'approval'=p.id::text
            AND (v.document->25) @> jsonb_build_array(jsonb_build_object('id',original::text)))
        OR EXISTS (SELECT FROM secpal.work_offline_custody() c
        JOIN secpal.guard_evidence e ON (e.tenant_id, e.site_id) = (c.tenant_id, c.site_id)
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) = (organization, site, entry, event)
            AND e.position = 1 AND e.kind = 'recorded' AND (e.recipient_membership IS NULL OR secpal.work_offline_confidential_target(
                e.tenant_id, e.site_id, c.membership_id::text, e.recipient_membership))
            AND e.document->>0 = 'secpal-guard-evidence-v4'
            AND e.document->>9 = c.membership_id::text AND e.document->>10 = c.endpoint_id::text
            AND (e.document->25) @> jsonb_build_array(jsonb_build_object('id', original::text)));
$$;

-- No report titles, principals, category, destination, attachment metadata
-- or proof bodies in the officer's queue. The case reference survives transfer.
CREATE FUNCTION secpal.private_cases(scope_site uuid)
RETURNS TABLE (ref uuid, activity timestamptz, state text, version uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.id,p.opened,CASE WHEN p.approved IS NULL THEN 'pending' ELSE 'authorized' END,NULL::uuid
    FROM secpal.guard_private_transfer p
    WHERE (p.tenant_id,p.site_id)=(secpal.guard_tenant(),scope_site) AND secpal.private_officer(scope_site)
        AND secpal.guard_membership() NOT IN (p.author,p.recipient)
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
        AND secpal.guard_membership() NOT IN (e.creator_membership,e.recipient_membership)
        AND v.document->24 ? 'sealedArchive'
$$;

-- Prepare only the immutable stream context needed by the existing Merkle
-- implementation. The runtime never receives the original content or files.
CREATE FUNCTION secpal.private_hold_context(scope_site uuid, ref uuid, expected uuid)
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
        AND secpal.guard_membership() NOT IN (e.creator_membership,e.recipient_membership)
        AND secpal.private_officer(scope_site) AND current_setting('secpal.private_retention',true)='verified'
$$;

CREATE FUNCTION secpal.private_hold(scope_site uuid, ref uuid, expected uuid, doc jsonb, salt bytea,
    commitment bytea, tree bytea, head bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE prior record;
DECLARE event uuid := (doc->>5)::uuid;
DECLARE received timestamptz := (doc->>14)::timestamptz;
BEGIN
    SELECT * INTO prior FROM secpal.private_hold_context(scope_site,ref,expected);
    IF NOT FOUND THEN RETURN false; END IF;
    IF (doc->>0='secpal-guard-evidence-v1' AND doc->>1=secpal.guard_tenant()::text AND doc->>2=scope_site::text
        AND doc->>3=prior.context->>1 AND doc->>4=prior.context->>0 AND doc->>9=secpal.guard_membership()::text
        AND doc->>7=CASE WHEN (prior.context->>7)::boolean THEN 'released' ELSE 'held' END
        AND doc->>17=prior.context->>4 AND doc->21='null'::jsonb AND doc->22=prior.context->6
        AND length(btrim(doc->>20)) BETWEEN 1 AND 1000) IS DISTINCT FROM true THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('secpal.private_hold',event::text,true);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,recipient_membership,position,received_at,
        kind,document,nonce,leaf,root,predecessor,checkpoint)
    VALUES (secpal.guard_tenant(),scope_site,(doc->>4)::uuid,event,(doc->>17)::uuid,cardinality(prior.leaves)+1,
        received,doc->>7,doc,salt,commitment,tree,prior.predecessor,head);
    UPDATE secpal.guard_entry SET last_event=event,last_received=received,hold=(doc->>7='held')
        WHERE (tenant_id,site_id,id,last_event)=(secpal.guard_tenant(),scope_site,(doc->>4)::uuid,expected);
    IF NOT FOUND THEN RAISE serialization_failure; END IF;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION secpal.private_revision(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION secpal.private_receipt(text, bytea, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_receipt(text, bytea, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, text, boolean) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.private_officer(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_officer(uuid) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.authorize_private_archive(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.authorize_private_archive(uuid, uuid, text) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.private_upload() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_upload() TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.private_cases(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_cases(uuid) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.private_hold_context(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_hold_context(uuid, uuid, uuid) TO secpal_runtime;
REVOKE ALL ON FUNCTION secpal.private_hold(uuid, uuid, uuid, jsonb, bytea, bytea, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.private_hold(uuid, uuid, uuid, jsonb, bytea, bytea, bytea, bytea) TO secpal_runtime;
