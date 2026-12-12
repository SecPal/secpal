-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A revoked membership can be replaced for the same account. Compare the
-- historical parties with the officer by account within this tenant.
CREATE FUNCTION secpal.private_independent(org uuid, officer uuid, author uuid, recipient uuid)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM secpal.tenant_membership m
        JOIN secpal.tenant_membership a ON (a.tenant_id,a.id)=(m.tenant_id,author)
        JOIN secpal.tenant_membership b ON (b.tenant_id,b.id)=(m.tenant_id,recipient)
        WHERE (m.tenant_id,m.id)=(org,officer) AND m.account_id NOT IN (a.account_id,b.account_id))
$$;
REVOKE ALL ON FUNCTION secpal.private_independent(uuid,uuid,uuid,uuid) FROM PUBLIC;

-- Keep the case and original intact. Any conflicting pending authorization
-- needs an independent decision before transfer.
UPDATE secpal.guard_private_transfer SET reviewer=NULL, revision=NULL, approved=NULL, reason=NULL
WHERE reviewer IS NOT NULL AND NOT secpal.private_independent(tenant_id,reviewer,author,recipient);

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
        AND secpal.private_independent(p.tenant_id,secpal.guard_membership(),p.author,p.recipient)
        AND p.opened+interval '15 minutes'>statement_timestamp()
        AND NOT EXISTS (SELECT FROM secpal.guard_request r
            WHERE (r.tenant_id,r.membership_id,r.request_id)=(p.tenant_id,p.author,p.request_id));
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.private_upload()
RETURNS SETOF secpal.guard_private_transfer LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.guard_private_transfer p
    JOIN secpal.work_endpoint d ON d.id=p.endpoint_id
    JOIN secpal.tenant t ON t.id=p.tenant_id AND t.installation_id=d.installation_id AND t.authority_epoch=p.epoch
    WHERE p.id::text=current_setting('secpal.private_approval',true)
        AND encode(d.certificate_hash,'hex')=current_setting('secpal.offline_certificate',true)
        AND p.approved+interval '15 minutes'>statement_timestamp()
        AND secpal.private_independent(p.tenant_id,p.reviewer,p.author,p.recipient)
        AND p.revision=secpal.private_revision(p.tenant_id,p.site_id,p.reviewer)
        AND secpal.guard_custody_authority(t.id)->>'authority'=p.admission::text
$$;

CREATE OR REPLACE FUNCTION secpal.private_cases(scope_site uuid)
RETURNS TABLE (ref uuid, activity timestamptz, state text, version uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.id,p.opened,CASE WHEN p.approved IS NULL THEN 'pending' ELSE 'authorized' END,NULL::uuid
    FROM secpal.guard_private_transfer p
    WHERE (p.tenant_id,p.site_id)=(secpal.guard_tenant(),scope_site) AND secpal.private_officer(scope_site)
        AND secpal.private_independent(p.tenant_id,secpal.guard_membership(),p.author,p.recipient)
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
        AND secpal.private_independent(e.tenant_id,secpal.guard_membership(),e.creator_membership,e.recipient_membership)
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
        AND secpal.private_independent(e.tenant_id,secpal.guard_membership(),e.creator_membership,e.recipient_membership)
        AND secpal.private_officer(scope_site) AND current_setting('secpal.private_retention',true)='verified'
$$;
