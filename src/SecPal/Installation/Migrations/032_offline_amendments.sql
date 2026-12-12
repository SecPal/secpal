-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Keep the previous ordinary and confidential revisions stable. Only amendment
-- grants additionally depend on the assignment boundaries of bits 26-29.
CREATE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT approved.*, secpal.business_date(approved.business_zone, approved.issued_at) AS business_on,
            CASE WHEN confidential THEN 2198077440::bigint WHEN amendments THEN 1023672320::bigint ELSE 50593792::bigint END AS permissions_mask
        FROM secpal.work_offline_site(origin, certificate_digest) approved
    ), active AS (
        SELECT u.account_id, m.id AS membership_id, u.authority_epoch, site.expires_at,
            -- ReadSites and the selected operational permissions.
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
    WHERE (active.permissions & 262144) <> 0 AND (active.permissions & 50331648) <> 0
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_people(text,bytea,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_people(text,bytea,boolean,boolean) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.work_offline_people(origin, certificate_digest, confidential, false);
$$;

-- Project current ordinary text and its historical form only. No file catalog,
-- original bytes, previous versions, review records or confidential resources.
CREATE FUNCTION secpal.guard_offline_targets(org uuid, location uuid)
RETURNS TABLE (entry uuid, book uuid, occurred text, content jsonb, version uuid, creator_account uuid,
    category uuid, template uuid, form jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, e.book_id, v.document->>12, v.document->21, e.last_event, (original.document->>8)::uuid,
        e.category_id, e.template_version, v.document->22
    FROM secpal.guard_entry e JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
    JOIN secpal.guard_evidence original ON (original.tenant_id,original.site_id,original.entry_id,original.position)
        =(e.tenant_id,e.site_id,e.id,1)
    WHERE (e.tenant_id,e.site_id)=(org,location) AND e.matter_id IS NULL AND e.recipient_membership IS NULL
        AND v.recipient_membership IS NULL AND (e.offline_review IS NULL OR e.offline_review='accepted')
        AND NOT e.cancelled AND EXISTS (SELECT FROM secpal.work_offline_context() c
            WHERE (c.tenant_id,c.site_id)=(org,location) AND c.can_snapshot)
    ORDER BY e.last_received DESC,e.id DESC LIMIT 100
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_targets(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_offline_targets(uuid,uuid) TO secpal_runtime;

-- A withdrawn-device receipt or recovery lease can never authorize an edit.
CREATE FUNCTION secpal.guard_amendable()
RETURNS TABLE (org uuid, location uuid, entry uuid, base uuid, author uuid, endpoint uuid, action text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT e.tenant_id,e.site_id,e.id,e.last_event,c.membership_id,c.endpoint_id,
        current_setting('secpal.amend_kind',true)
    FROM secpal.work_offline_custody() c JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id)=(c.tenant_id,c.site_id)
    JOIN secpal.guard_evidence original ON (original.tenant_id,original.site_id,original.entry_id,original.position)
        =(e.tenant_id,e.site_id,e.id,1)
    JOIN secpal.work_offline_people(current_setting('secpal.offline_origin',true),
        CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.offline_certificate',true),'hex') END,false,true) p ON p.membership_id=c.membership_id
    WHERE current_setting('secpal.offline_custody_recovery',true)=''
        AND e.id::text=current_setting('secpal.amend_entry',true)
        AND e.last_event::text=current_setting('secpal.amend_base',true)
        AND e.recipient_membership IS NULL AND e.matter_id IS NULL AND NOT e.cancelled
        AND (e.offline_review IS NULL OR e.offline_review='accepted')
        AND secpal.guard_retention_days(e.tenant_id,e.site_id,e.category_id) IS NOT NULL
        AND original.document->>8 IS NOT NULL
        AND (p.permissions & 16777216)<>0 AND (p.permissions & CASE
            WHEN current_setting('secpal.amend_kind',true) IN ('corrected','supplemented')
                THEN CASE WHEN (original.document->>8)::uuid=p.account_id THEN 67108864 ELSE 134217728 END
            WHEN current_setting('secpal.amend_kind',true)='cancelled' THEN 268435456
            WHEN current_setting('secpal.amend_kind',true)='flagged' AND (original.document->>8)::uuid<>p.account_id THEN 536870912
            ELSE 0 END)<>0
$$;
REVOKE ALL ON FUNCTION secpal.guard_amendable() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_amendable() TO secpal_runtime;

CREATE POLICY guard_change_target ON secpal.guard_entry FOR SELECT TO secpal_runtime USING (
    (tenant_id,site_id,id) IN (SELECT org,location,entry FROM secpal.guard_amendable()));
CREATE POLICY guard_change_history ON secpal.guard_evidence FOR SELECT TO secpal_runtime USING (
    recipient_membership IS NULL AND (tenant_id,site_id,entry_id) IN (SELECT org,location,entry FROM secpal.guard_amendable()));
CREATE POLICY guard_change_append ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    recipient_membership IS NULL AND position>1 AND document->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
    AND (tenant_id,site_id,entry_id,kind,document->>9,document->>10,document->24->'amendment'->>'expectedVersion')
        IN (SELECT org,location,entry,action,author::text,endpoint::text,base::text FROM secpal.guard_amendable()));
CREATE POLICY guard_change_file ON secpal.guard_attachment FOR INSERT TO secpal_runtime WITH CHECK (
    (tenant_id,site_id,entry_id,event_id) IN
        (SELECT a.org,a.location,a.entry,v.id FROM secpal.guard_amendable() a JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id,v.entry_id)=(a.org,a.location,a.entry)
        WHERE a.action='supplemented' AND v.kind=a.action AND v.document->24->'amendment'->>'expectedVersion'=a.base::text
            AND (v.document->25) @> jsonb_build_array(jsonb_build_object('id',guard_attachment.id))));

-- Advance precisely the version used by the signed change. No general UPDATE
-- grant, no return of an earlier document to the endpoint.
CREATE FUNCTION secpal.guard_finish_amendment(event uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.guard_entry e SET last_event=v.id, last_received=v.received_at,
        last_change=CASE WHEN v.kind IN ('corrected','supplemented') THEN v.id ELSE e.last_change END,
        occurred_at=(v.document->>12)::timestamptz,cancelled=v.kind='cancelled'
    FROM secpal.guard_amendable() a JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(a.org,a.location,a.entry,event)
    JOIN secpal.guard_evidence prior ON (prior.tenant_id,prior.site_id,prior.entry_id,prior.id)=(a.org,a.location,a.entry,a.base)
    WHERE (e.tenant_id,e.site_id,e.id,e.last_event)=(a.org,a.location,a.entry,a.base)
        AND v.position=prior.position+1 AND v.predecessor=prior.checkpoint AND v.kind=a.action
        AND v.document->24->'amendment'->>'expectedVersion'=a.base::text
        AND v.document->>9=a.author::text AND v.document->>10=a.endpoint::text;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_finish_amendment(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_finish_amendment(uuid) TO secpal_runtime;

-- Keep the original format tags and manifest layout. Only signed ordinary
-- amendments may occur later in a stream. A withheld proposal starts a
-- distinct, unpublished stream that can be clarified or declined only.
ALTER FUNCTION secpal.guard_attachment_matches(secpal.guard_evidence) RENAME TO guard_attachment_matches_capture;
CREATE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE change jsonb := e.document->24->'amendment';
BEGIN
    IF change IS NULL THEN RETURN secpal.guard_attachment_matches_capture(e); END IF;
    IF e.recipient_membership IS NOT NULL OR e.document->>11 IS DISTINCT FROM 'android-work-offline'
        OR e.document->>17 IS NOT NULL OR e.document->>18 IS NOT NULL OR e.document->24 ?| ARRAY['confidentialRoute','sealedArchive']
        OR (change->>'kind' IN ('corrected','supplemented','flagged','cancelled')) IS DISTINCT FROM true
        OR change->>'entryId' IS NULL OR change->>'expectedVersion' IS NULL
    THEN RETURN false; END IF;
    IF e.position=1 THEN
        RETURN e.document->24 ? 'withholdingReason' AND e.entry_id::text<>change->>'entryId'
            AND secpal.guard_attachment_matches_capture(e);
    END IF;
    IF e.document->24 ?| ARRAY['custody','withholdingReason'] OR change->>'kind'<>e.kind
        OR change->>'entryId'<>e.entry_id::text OR e.document->>20 IS DISTINCT FROM change->>'reason'
        OR NOT EXISTS (SELECT FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id,prior.site_id,prior.entry_id,prior.position)=(e.tenant_id,e.site_id,e.entry_id,e.position-1)
                AND prior.id::text=change->>'expectedVersion')
    THEN RETURN false; END IF;
    IF e.document->>0='secpal-guard-evidence-v3' AND jsonb_array_length(e.document)=25 THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v1"'::jsonb);
    ELSIF e.document->>0='secpal-guard-evidence-v4' AND jsonb_array_length(e.document)=26 AND e.kind='supplemented' THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v2"'::jsonb);
    ELSE RETURN false;
    END IF;
    RETURN secpal.guard_attachment_matches_online(e);
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_attachment_matches(secpal.guard_evidence) FROM PUBLIC,secpal_runtime;

-- Review and explicit holds share a version chain, but neither a hold nor a
-- review can publish a proposal. Keep ordinary and sealed transitions intact.
CREATE OR REPLACE FUNCTION secpal.guard_offline_evidence_transition()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE state text;
DECLARE author text;
DECLARE proposal boolean;
BEGIN
    SELECT e.offline_review INTO state FROM secpal.guard_entry e
        WHERE (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id);
    IF NEW.position = 1 THEN
        IF (state IS NOT DISTINCT FROM 'withheld') IS DISTINCT FROM
            (NEW.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4') AND NEW.document->24->>'withholdingReason' IS NOT NULL)
            OR state IS NOT NULL AND state <> 'withheld'
        THEN RAISE check_violation; END IF;
    ELSIF NEW.kind IN ('offline-clarification', 'offline-accepted', 'offline-declined') THEN
        SELECT v.document->>8, v.document->24 ? 'amendment' INTO author, proposal FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id, v.position) = (NEW.tenant_id, NEW.site_id, NEW.entry_id, 1);
        IF proposal AND NEW.kind='offline-accepted' OR state IS NULL OR state NOT IN ('withheld', 'clarification') OR NEW.kind = 'offline-' || state
            OR NEW.document->>8 IS NOT DISTINCT FROM author OR NEW.document->>0 IS DISTINCT FROM 'secpal-guard-evidence-v1'
            OR NEW.document->>11 IS DISTINCT FROM 'synthetic-browser-work' OR NEW.document->>20 IS NULL
            OR NEW.document->21 IS DISTINCT FROM 'null'::jsonb
            OR (NEW.tenant_id = secpal.guard_tenant()
                AND NEW.site_id::text = current_setting('secpal.guard_offline_review_site', true)
                AND NEW.document->>9 = secpal.guard_membership()::text) IS DISTINCT FROM true
        THEN RAISE insufficient_privilege; END IF;
    ELSIF NEW.kind IN ('held','released') AND state IN ('withheld','clarification','declined') THEN
        IF NEW.id::text IS DISTINCT FROM current_setting('secpal.proposal_hold',true)
            OR NEW.site_id::text IS DISTINCT FROM current_setting('secpal.proposal_retention_site',true)
            OR NEW.tenant_id IS DISTINCT FROM secpal.guard_tenant()
            OR NEW.document->>9 IS DISTINCT FROM secpal.guard_membership()::text
            OR NOT EXISTS (SELECT FROM secpal.guard_evidence v WHERE
                (v.tenant_id,v.site_id,v.entry_id,v.position)=(NEW.tenant_id,NEW.site_id,NEW.entry_id,1)
                AND v.document->24 ? 'amendment' AND v.recipient_membership IS NULL)
        THEN RAISE insufficient_privilege; END IF;
    ELSIF state IN ('withheld', 'clarification', 'declined') THEN
        RAISE insufficient_privilege;
    END IF;
    RETURN NEW;
END;
$$;

CREATE POLICY guard_change_conflict ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    position=1 AND kind='recorded' AND recipient_membership IS NULL
    AND document->>0 IN ('secpal-guard-evidence-v3','secpal-guard-evidence-v4')
    AND document->24 ? 'amendment' AND document->24->>'withholdingReason'='target-changed'
    AND (tenant_id,site_id,document->>9,document->>10) IN
        (SELECT tenant_id,site_id,membership_id::text,endpoint_id::text FROM secpal.work_offline_custody()));

CREATE TRIGGER guard_amendment_replay AFTER DELETE ON secpal.guard_evidence FOR EACH ROW
    WHEN (OLD.recipient_membership IS NULL AND OLD.document->24 ? 'amendment')
    EXECUTE FUNCTION secpal.remember_private_purge();

CREATE FUNCTION secpal.guard_amendment_receipt(origin text, cert bytea, org uuid, location uuid, device uuid,
    member uuid, request uuid, grant_id uuid, digest text, signature text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE prior record;
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.tenant t JOIN secpal.work_endpoint d ON d.installation_id=t.installation_id
        WHERE (t.id,d.id,d.certificate_hash)=(org,device,cert) AND secpal.guard_custody_authority(org)->>'origin'=$1)
    THEN RETURN NULL; END IF;
    SELECT v.document AS doc,e.offline_review AS review INTO prior FROM secpal.guard_request r
    JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(r.tenant_id,r.site_id,r.entry_id,r.event_id)
    JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.id)=(r.tenant_id,r.site_id,r.entry_id)
    WHERE (r.tenant_id,r.membership_id,r.request_id)=(org,member,request);
    IF FOUND THEN
        IF prior.doc->24 ? 'amendment' AND prior.doc->>17 IS NULL AND
            (prior.doc->>2,prior.doc->>9,prior.doc->>10,prior.doc->>23,prior.doc->24->>'grant',
             prior.doc->24->>'endpointPayloadDigest',prior.doc->24->>'endpointSignature')
            =(location::text,member::text,device::text,request::text,grant_id::text,digest,signature)
        THEN RETURN coalesce(prior.review,'accepted'); END IF;
        RETURN NULL;
    END IF;
    SELECT * INTO prior FROM secpal.guard_private_spent
    WHERE request_key=sha256(convert_to(jsonb_build_array(org,member,request)::text,'UTF8'));
    IF FOUND THEN
        IF prior.endpoint_id=device AND prior.proof=sha256(convert_to(
            jsonb_build_array(location,NULL::uuid,grant_id,digest,signature)::text,'UTF8'))
        THEN RETURN 'purged'; END IF;
        RETURN NULL;
    END IF;
    RETURN 'unconfirmed';
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_amendment_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_amendment_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,text,text) TO secpal_runtime;

-- The site-authorized retention handler sets a separate transaction context.
-- It never opens guard_offline_visible or returns report content or files.
CREATE FUNCTION secpal.guard_proposal_cases(scope_site uuid)
RETURNS TABLE (ref uuid, activity timestamptz, state text, version uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id,e.last_received,CASE WHEN e.hold THEN 'held' ELSE e.offline_review END,e.last_event
    FROM secpal.guard_entry e JOIN secpal.guard_evidence v
        ON (v.tenant_id,v.site_id,v.entry_id,v.position)=(e.tenant_id,e.site_id,e.id,1)
    WHERE (e.tenant_id,e.site_id)=(secpal.guard_tenant(),scope_site)
        AND scope_site::text=current_setting('secpal.proposal_retention_site',true)
        AND e.offline_review IN ('withheld','clarification','declined')
        AND e.recipient_membership IS NULL AND v.recipient_membership IS NULL
        AND v.document->24 ? 'amendment' AND NOT (v.document->24 ? 'sealedArchive')
        AND EXISTS (SELECT FROM secpal.tenant_membership m
            WHERE (m.tenant_id,m.id)=(e.tenant_id,secpal.guard_membership())
                AND secpal.has_tenant_hardware_proof(decode(current_setting('secpal.session',true),'hex'),m.account_id,false))
$$;

CREATE FUNCTION secpal.guard_proposal_hold_context(scope_site uuid, ref uuid, expected uuid)
RETURNS TABLE (context jsonb, leaves bytea[], predecessor bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_array(e.id,e.book_id,e.category_id,e.template_version,NULL,
        first.document->12,first.document->22,e.hold),
        ARRAY(SELECT v.leaf FROM secpal.guard_evidence v WHERE
            (v.tenant_id,v.site_id,v.entry_id)=(e.tenant_id,e.site_id,e.id) ORDER BY v.position),latest.checkpoint
    FROM secpal.guard_entry e JOIN secpal.guard_evidence first
        ON (first.tenant_id,first.site_id,first.entry_id,first.position)=(e.tenant_id,e.site_id,e.id,1)
    JOIN secpal.guard_evidence latest ON (latest.tenant_id,latest.site_id,latest.entry_id,latest.id)
        =(e.tenant_id,e.site_id,e.id,e.last_event)
    WHERE (e.tenant_id,e.site_id,e.id,e.last_event)=(secpal.guard_tenant(),scope_site,ref,expected)
        AND EXISTS (SELECT FROM secpal.guard_proposal_cases(scope_site) c WHERE (c.ref,c.version)=(e.id,e.last_event))
$$;

CREATE FUNCTION secpal.guard_proposal_hold(scope_site uuid, ref uuid, expected uuid, doc jsonb, salt bytea,
    commitment bytea, tree bytea, head bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE prior record;
DECLARE event uuid := (doc->>5)::uuid;
DECLARE received timestamptz := (doc->>14)::timestamptz;
BEGIN
    SELECT * INTO prior FROM secpal.guard_proposal_hold_context(scope_site,ref,expected);
    IF NOT FOUND THEN RETURN false; END IF;
    IF (jsonb_array_length(doc)=24 AND doc->>0='secpal-guard-evidence-v1'
        AND doc->>1=secpal.guard_tenant()::text AND doc->>2=scope_site::text
        AND doc->>3=prior.context->>1 AND doc->>4=ref::text AND doc->>6=(cardinality(prior.leaves)+1)::text
        AND doc->>7=CASE WHEN (prior.context->>7)::boolean THEN 'released' ELSE 'held' END
        AND doc->>9=secpal.guard_membership()::text AND EXISTS (SELECT FROM secpal.tenant_membership m
            WHERE (m.tenant_id,m.id,m.account_id)=(secpal.guard_tenant(),secpal.guard_membership(),(doc->>8)::uuid))
        AND doc->10='null'::jsonb AND doc->>11='synthetic-browser-work' AND doc->12=prior.context->5
        AND doc->13='null'::jsonb AND doc->15=prior.context->2 AND doc->16=prior.context->3
        AND doc->17='null'::jsonb AND doc->18='null'::jsonb AND doc->19='null'::jsonb
        AND jsonb_typeof(doc->20)='string' AND length(btrim(doc->>20)) BETWEEN 1 AND 1000
        AND doc->21='null'::jsonb AND doc->22=prior.context->6) IS DISTINCT FROM true
    THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('secpal.proposal_hold',event::text,true);
    INSERT INTO secpal.guard_evidence (tenant_id,site_id,entry_id,id,position,received_at,
        kind,document,nonce,leaf,root,predecessor,checkpoint)
    VALUES (secpal.guard_tenant(),scope_site,ref,event,cardinality(prior.leaves)+1,
        received,doc->>7,doc,salt,commitment,tree,prior.predecessor,head);
    UPDATE secpal.guard_entry SET last_event=event,last_received=received,hold=(doc->>7='held')
        WHERE (tenant_id,site_id,id,last_event)=(secpal.guard_tenant(),scope_site,ref,expected);
    IF NOT FOUND THEN RAISE serialization_failure; END IF;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_proposal_cases(uuid), secpal.guard_proposal_hold_context(uuid,uuid,uuid),
    secpal.guard_proposal_hold(uuid,uuid,uuid,jsonb,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_proposal_cases(uuid), secpal.guard_proposal_hold_context(uuid,uuid,uuid),
    secpal.guard_proposal_hold(uuid,uuid,uuid,jsonb,bytea,bytea,bytea,bytea) TO secpal_runtime;
