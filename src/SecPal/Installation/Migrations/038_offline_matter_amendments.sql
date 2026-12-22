-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Extend only the already bounded matter snapshots. Ownership of a linked
-- event follows its own first author, independently of the opening author.
DROP FUNCTION secpal.guard_offline_matters(uuid,uuid);
CREATE FUNCTION secpal.guard_offline_matters(org uuid, location uuid)
RETURNS TABLE (entry uuid, book uuid, occurred text, content jsonb, version uuid, category uuid, template uuid,
    root uuid, state text, cancelled boolean, form jsonb, creator_account uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id,e.book_id,v.document->>12,v.document->21,e.last_event,e.category_id,e.template_version,
        e.matter_id,e.matter_state,e.cancelled,v.document->22,(first.document->>8)::uuid
    FROM secpal.guard_entry e
    JOIN secpal.guard_entry r ON (r.tenant_id,r.site_id,r.id)=(e.tenant_id,e.site_id,e.matter_id)
    JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
    JOIN secpal.guard_evidence first ON (first.tenant_id,first.site_id,first.entry_id,first.position)=(e.tenant_id,e.site_id,e.id,1)
        AND first.recipient_membership IS NOT DISTINCT FROM e.recipient_membership
        AND first.document->>9=e.creator_membership::text
    WHERE (e.tenant_id,e.site_id)=(org,location) AND r.matter_id=r.id AND r.matter_state IS NOT NULL
        AND e.recipient_membership IS NULL AND r.recipient_membership IS NULL AND v.recipient_membership IS NULL
        AND e.offline_review IS NULL AND r.offline_review IS NULL
        AND EXISTS (SELECT FROM secpal.work_offline_context() c WHERE (c.tenant_id,c.site_id)=(org,location) AND c.can_snapshot)
    ORDER BY CASE WHEN e.matter_state='open' THEN 0 WHEN e.matter_state='closed' THEN 1 ELSE 2 END,
        e.last_received DESC,e.id DESC LIMIT 201
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_matters(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_offline_matters(uuid,uuid) TO secpal_runtime;

DROP FUNCTION secpal.guard_private_matters(uuid,uuid,uuid);
CREATE FUNCTION secpal.guard_private_matters(org uuid, location uuid, recipient uuid)
RETURNS TABLE (entry uuid, book uuid, occurred text, content jsonb, version uuid, category uuid, template uuid,
    root uuid, state text, cancelled boolean, form jsonb, creator uuid, creator_account uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id,e.book_id,v.document->>12,v.document->21,e.last_event,e.category_id,e.template_version,
        e.matter_id,e.matter_state,e.cancelled,v.document->22,e.creator_membership,(first.document->>8)::uuid
    FROM secpal.guard_entry e
    JOIN secpal.guard_entry r ON (r.tenant_id,r.site_id,r.id)=(e.tenant_id,e.site_id,e.matter_id)
    JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
    JOIN secpal.guard_evidence first ON (first.tenant_id,first.site_id,first.entry_id,first.position)=(e.tenant_id,e.site_id,e.id,1)
        AND first.recipient_membership IS NOT DISTINCT FROM e.recipient_membership
        AND first.document->>9=e.creator_membership::text
    WHERE (e.tenant_id,e.site_id)=(org,location) AND r.matter_id=r.id AND r.matter_state IS NOT NULL
        AND e.recipient_membership=$3 AND r.recipient_membership=$3 AND v.recipient_membership=$3
        AND EXISTS (SELECT FROM secpal.private_matter_readers() p WHERE p.member=$3)
        AND NOT EXISTS (SELECT FROM secpal.guard_evidence x
            WHERE (x.tenant_id,x.site_id)=(org,location) AND x.entry_id IN (r.id,e.id)
              AND x.position=1 AND x.document->24 ? 'sealedArchive')
        AND e.offline_review IS NULL AND r.offline_review IS NULL
        AND EXISTS (SELECT FROM secpal.work_offline_context() c WHERE (c.tenant_id,c.site_id)=(org,location) AND current_setting('secpal.offline_member',true)='')
    ORDER BY CASE WHEN e.matter_state='open' THEN 0 WHEN e.matter_state='closed' THEN 1 ELSE 2 END,
        e.last_received DESC,e.id DESC LIMIT 201
$$;
REVOKE ALL ON FUNCTION secpal.guard_private_matters(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_private_matters(uuid,uuid,uuid) TO secpal_runtime;

-- Content corrections retain the entry's own last_event. Structural actions
-- still use the separate root version and ordered matter predecessor below.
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
        AND NOT e.cancelled
        AND e.matter_id::text IS NOT DISTINCT FROM nullif(current_setting('secpal.amend_matter',true),'')
        AND (e.matter_id IS NULL OR EXISTS (
            SELECT FROM secpal.guard_entry root
            WHERE (root.tenant_id,root.site_id,root.id)=(e.tenant_id,e.site_id,e.matter_id)
                AND root.matter_id=root.id AND root.matter_state IS NOT NULL AND root.offline_review IS NULL
                AND root.recipient_membership IS NOT DISTINCT FROM e.recipient_membership
                AND original.document->>18=root.id::text))
        AND (e.offline_review IS NULL OR e.offline_review='accepted')
        AND secpal.guard_retention_days(e.tenant_id,e.site_id,e.category_id) IS NOT NULL
        AND original.document->>8 IS NOT NULL
        AND (p.permissions & CASE WHEN e.recipient_membership IS NULL THEN 16777216 ELSE 4294967296 END)<>0 AND (p.permissions & CASE
            WHEN current_setting('secpal.amend_kind',true) IN ('corrected','supplemented')
                THEN CASE WHEN (original.document->>8)::uuid=p.account_id THEN 67108864 ELSE 134217728 END
            WHEN current_setting('secpal.amend_kind',true)='cancelled' THEN 268435456
            WHEN current_setting('secpal.amend_kind',true)='flagged' AND (original.document->>8)::uuid<>p.account_id THEN 536870912
            ELSE 0 END)<>0
    UNION ALL
    SELECT r.tenant_id,r.site_id,r.id,r.last_event,a.author,a.endpoint,current_setting('secpal.amend_kind',true)
    FROM (
        SELECT org,location,author,endpoint,permissions,NULL::uuid AS recipient
        FROM secpal.guard_matter_actor() WHERE current_setting('secpal.amend_private',true)='false'
        UNION ALL
        SELECT c.tenant_id,c.site_id,c.membership_id,c.endpoint_id,p.permissions,c.membership_id
        FROM secpal.work_offline_custody() c JOIN secpal.private_matter_readers() p ON p.member=c.membership_id
        WHERE current_setting('secpal.offline_custody_recovery',true)=''
            AND current_setting('secpal.amend_private',true)='true' AND (p.permissions & 1073741824)<>0
    ) a JOIN secpal.guard_entry r ON (r.tenant_id,r.site_id)=(a.org,a.location)
    WHERE (a.recipient IS NULL AND (a.permissions & 16777216)<>0 OR a.recipient IS NOT NULL
        AND r.creator_membership::text=current_setting('secpal.amend_creator',true)
        AND EXISTS (SELECT FROM secpal.guard_evidence first
            WHERE (first.tenant_id,first.site_id,first.entry_id,first.position)=(r.tenant_id,r.site_id,r.id,1)
                AND first.recipient_membership=a.recipient AND first.document->>9=r.creator_membership::text
                AND NOT coalesce(first.document->24 ? 'sealedArchive',false)))
        AND r.id::text=current_setting('secpal.amend_entry',true)
        AND r.last_event::text=current_setting('secpal.amend_base',true)
        AND r.recipient_membership IS NOT DISTINCT FROM a.recipient AND r.offline_review IS NULL AND r.matter_id=r.id AND NOT r.cancelled
        AND secpal.guard_retention_days(r.tenant_id,r.site_id,r.category_id) IS NOT NULL
        AND CASE current_setting('secpal.amend_kind',true)
            WHEN 'closed' THEN r.matter_state='open'
            WHEN 'reopened' THEN r.matter_state='closed'
            WHEN 'linked' THEN r.matter_state IS NOT NULL AND (a.permissions & 33554432)<>0
                AND (a.recipient IS NULL OR (a.permissions & 2147483648)<>0)
            ELSE false END
        AND (current_setting('secpal.matter_after',true)='' OR EXISTS (
            SELECT FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id,prior.site_id)=(a.org,a.location) AND prior.recipient_membership IS NOT DISTINCT FROM a.recipient
                AND prior.document->>18=r.id::text AND prior.document->>10=a.endpoint::text
                AND prior.document->24->>'grant'=current_setting('secpal.matter_grant',true)
                AND prior.document->>23=current_setting('secpal.matter_after',true)
                AND prior.document->24->'amendment'->>'entryId'=r.id::text
                AND prior.document->24->'amendment'->>'kind' IN ('opened','linked','closed','reopened')
                AND CASE WHEN prior.document->24->'amendment'->>'kind'='linked'
                    THEN prior.document->24->'amendment'->>'expectedVersion'=r.last_event::text
                    ELSE prior.id=r.last_event END))
$$;

-- The 036 dispatcher already routes entry amendments here. Require unchanged
-- membership of the cohort and unchanged state on the exact preceding event.
-- Custody proposals stay outside the published cohort.
CREATE OR REPLACE FUNCTION secpal.guard_attachment_matches_before_matters(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE change jsonb := e.document->24->'amendment';
BEGIN
    IF change IS NULL THEN RETURN secpal.guard_attachment_matches_capture(e); END IF;
    IF e.document->>11 IS DISTINCT FROM 'android-work-offline'
        OR e.document->24 ? 'matterAfter'
        OR (e.position=1 AND (e.document->>18 IS NOT NULL OR e.document->>19 IS NOT NULL))
        OR (e.position>1 AND e.document->>18 IS DISTINCT FROM change->>'matterId')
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
                AND prior.id::text=change->>'expectedVersion'
                AND prior.document->>18 IS NOT DISTINCT FROM e.document->>18
                AND prior.document->>19 IS NOT DISTINCT FROM e.document->>19)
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
