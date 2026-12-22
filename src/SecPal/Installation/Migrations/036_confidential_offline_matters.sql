-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A private snapshot needs an active direct named-reader assignment. The
-- ordinary permission mask and both older amendment revisions stay unchanged.
CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean, amendments boolean, matters boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT approved.*, secpal.business_date(approved.business_zone, approved.issued_at) AS business_on,
            CASE WHEN confidential AND matters THEN 7550009344::bigint
                WHEN matters THEN 1124335616::bigint WHEN confidential AND amendments THEN 5301862400::bigint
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
    WHERE (active.permissions & 262144) <> 0 AND CASE WHEN confidential AND matters THEN active.named_reader
        WHEN matters THEN (active.permissions & 1073741824)<>0 AND (active.permissions & 50331648)<>0
        WHEN confidential AND amendments
        THEN active.named_reader AND (active.permissions & 1006632960)<>0
        ELSE (active.permissions & 50331648)<>0 END
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;

CREATE FUNCTION secpal.private_matter_readers()
RETURNS TABLE (member uuid, permissions bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT p.membership_id,p.permissions FROM secpal.work_offline_people(
        current_setting('secpal.offline_origin',true),
        CASE WHEN current_setting('secpal.offline_certificate',true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.offline_certificate',true),'hex') END,true,false,true) p
$$;
REVOKE ALL ON FUNCTION secpal.private_matter_readers() FROM PUBLIC,secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.guard_private_matters(org uuid, location uuid, recipient uuid)
RETURNS TABLE (entry uuid, book uuid, occurred text, content jsonb, version uuid, category uuid, template uuid,
    root uuid, state text, cancelled boolean, form jsonb, creator uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id,e.book_id,v.document->>12,v.document->21,e.last_event,e.category_id,e.template_version,
        e.matter_id,e.matter_state,e.cancelled,v.document->22,r.creator_membership
    FROM secpal.guard_entry e
    JOIN secpal.guard_entry r ON (r.tenant_id,r.site_id,r.id)=(e.tenant_id,e.site_id,e.matter_id)
    JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(e.tenant_id,e.site_id,e.id,e.last_change)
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

-- A confidential follow-up is always made by the named recipient. The
-- primary/alternate route for new reports has no effect on existing matters.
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
                AND CASE WHEN prior.document->24->'amendment'->>'kind'='linked'
                    THEN prior.document->24->'amendment'->>'expectedVersion'=r.last_event::text
                    ELSE prior.id=r.last_event END))
$$;

-- Keep the private insert, attachment and evidence checks on the same
-- transaction-local root. A historical lease can never satisfy this test.
CREATE OR REPLACE FUNCTION secpal.work_offline_confidential_target(organization uuid, site uuid, author text, recipient uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT recipient IS NOT NULL AND CASE WHEN current_setting('secpal.offline_route',true)='matter' THEN
        current_setting('secpal.amend_private',true)='true' AND $3=$4::text
        AND ($1,$2,$4) IN (SELECT org,location,author FROM secpal.guard_amendable()
            WHERE action='linked' AND base::text=current_setting('secpal.offline_route_revision',true))
        ELSE EXISTS (
        SELECT FROM secpal.work_offline_context() c
        JOIN secpal.work_offline_confidential_routes() r USING (tenant_id, site_id)
        WHERE (c.tenant_id, c.site_id, c.membership_id::text, r.recipient) = (organization, site, author, $4)
            AND r.revision::text = current_setting('secpal.offline_route_revision', true)
            AND r.route = current_setting('secpal.offline_route', true)) END;
$$;

ALTER POLICY guard_entry_offline_confidential ON secpal.guard_entry WITH CHECK (
    offline_review IS NULL AND secpal.work_offline_confidential_target(
        tenant_id,site_id,creator_membership::text,recipient_membership)
    AND CASE WHEN current_setting('secpal.offline_route',true)='matter' THEN
        matter_id::text=current_setting('secpal.amend_entry',true) AND matter_id<>id AND matter_state IS NULL
    WHEN current_setting('secpal.amend_kind',true)='opened' THEN
        id=matter_id AND id=last_event AND matter_state='open' AND id::text=current_setting('secpal.amend_entry',true)
        AND (tenant_id,site_id,creator_membership) IN (SELECT org,location,author FROM secpal.guard_matter_actor()
            WHERE (permissions & 33554432)<>0)
    ELSE matter_id IS NULL END);

CREATE OR REPLACE FUNCTION secpal.guard_assert_matter_boundary()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.matter_id IS NOT NULL AND NEW.matter_id <> NEW.id AND NOT EXISTS (
        SELECT 1 FROM secpal.guard_entry root
        WHERE (root.tenant_id, root.site_id, root.id) = (NEW.tenant_id, NEW.site_id, NEW.matter_id)
            AND root.matter_id = root.id AND root.matter_state IS NOT NULL
            AND root.recipient_membership IS NOT DISTINCT FROM NEW.recipient_membership
            AND (root.recipient_membership IS NULL OR root.recipient_membership = (SELECT secpal.guard_membership())
                OR (root.tenant_id,root.site_id,root.id,root.recipient_membership)
                    IN (SELECT org,location,entry,author FROM secpal.guard_amendable()
                        WHERE action='linked' AND current_setting('secpal.amend_private',true)='true'))
    ) THEN
        RAISE foreign_key_violation USING MESSAGE = 'The guard matter resource is unavailable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE op jsonb := e.document->24->'amendment';
DECLARE action text := op->>'kind';
DECLARE withheld boolean := e.document->24 ? 'withholdingReason';
BEGIN
    IF action IS NULL OR action NOT IN ('opened','linked','closed','reopened') THEN
        RETURN secpal.guard_attachment_matches_before_matters(e);
    END IF;
    IF e.document->>17 IS DISTINCT FROM e.recipient_membership::text
        OR e.document->>11 IS DISTINCT FROM 'android-work-offline'
        OR (CASE WHEN e.recipient_membership IS NULL THEN e.document->24 ?| ARRAY['confidentialRoute','originalMember','sealedArchive']
            ELSE withheld OR e.document->24 ? 'custody' OR
                CASE WHEN action='opened' THEN
                    e.document->24 ? 'originalMember'
                    OR e.document->24->'confidentialRoute'->>'recipient' IS DISTINCT FROM e.recipient_membership::text
                    OR (e.document->24->'confidentialRoute'->>'route' IN ('primary','alternate')) IS DISTINCT FROM true
                    OR e.document->24->'confidentialRoute'->>'revision' IS NULL
                ELSE e.document->>9 IS DISTINCT FROM e.recipient_membership::text
                    OR e.document->24->>'originalMember' IS NULL
                    OR e.document->24->'confidentialRoute' IS DISTINCT FROM jsonb_build_object(
                        'recipient',e.recipient_membership,'route','matter','revision',op->>'expectedVersion')
                END END)
        OR op->>'entryId' IS NULL OR op->>'expectedVersion' IS NULL
        OR (action='opened' AND (op->>'entryId' IS DISTINCT FROM e.document->>23
            OR op->>'expectedVersion' IS DISTINCT FROM op->>'entryId' OR e.document->24 ? 'matterAfter'))
    THEN RETURN false; END IF;
    IF withheld OR e.document->24 ? 'sealedArchive' THEN
        IF e.position<>1 OR e.kind<>'recorded' OR e.document->>18 IS NOT NULL OR e.document->>19 IS NOT NULL
            OR e.entry_id::text=op->>'entryId' THEN RETURN false; END IF;
    ELSIF e.document->24 ? 'custody' OR e.document->>18 IS DISTINCT FROM op->>'entryId'
        OR e.id::text IS DISTINCT FROM e.document->>23 THEN RETURN false;
    ELSIF action IN ('opened','linked') THEN
        IF e.position<>1 OR e.kind<>'recorded' OR (action='opened')<>(e.entry_id::text=op->>'entryId')
            OR e.document->>19 IS DISTINCT FROM (CASE WHEN action='opened' THEN 'open' END)
        THEN RETURN false; END IF;
    ELSIF e.position<2 OR e.kind<>action OR e.entry_id::text<>op->>'entryId'
        OR e.document->>20 IS DISTINCT FROM op->>'reason' OR e.document->>21 IS NOT NULL
        OR e.document->>19 IS DISTINCT FROM (CASE WHEN action='closed' THEN 'closed' ELSE 'open' END)
        OR NOT EXISTS (SELECT FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id,prior.site_id,prior.entry_id,prior.position)=(e.tenant_id,e.site_id,e.entry_id,e.position-1)
                AND prior.id::text=op->>'expectedVersion'
                AND prior.document->>19=(CASE WHEN action='closed' THEN 'open' ELSE 'closed' END))
    THEN RETURN false; END IF;
    IF e.document->>0='secpal-guard-evidence-v3' AND jsonb_array_length(e.document)=25 THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v1"'::jsonb);
    ELSIF e.document->>0='secpal-guard-evidence-v4' AND jsonb_array_length(e.document)=26 AND action IN ('opened','linked') THEN
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v2"'::jsonb);
    ELSE RETURN false;
    END IF;
    RETURN secpal.guard_attachment_matches_online(e);
END;
$$;
