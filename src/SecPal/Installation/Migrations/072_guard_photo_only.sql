-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Apply to new runtime writes only. In particular, do not invalidate sealed
-- v2/v4 manifests during verification or logical restore.
CREATE POLICY guard_photo_only ON secpal.guard_evidence AS RESTRICTIVE FOR INSERT TO secpal_runtime
    WITH CHECK (NOT (document->>0 = 'secpal-guard-evidence-v2' AND document->24 @> '[{"type":"application/pdf"}]'
        OR document->>0 = 'secpal-guard-evidence-v4' AND document->25 @> '[{"type":"application/pdf"}]'));

-- A withheld original is already evidence, not permission to promote it to
-- a journal entry. Leave only the normal append-only decline path open.
CREATE FUNCTION secpal.guard_photo_review() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_evidence v
        WHERE (v.tenant_id,v.site_id,v.entry_id,v.position)=(OLD.tenant_id,OLD.site_id,OLD.id,1)
            AND v.document->25 @> '[{"type":"application/pdf"}]')
    THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_photo_review() FROM PUBLIC;
CREATE TRIGGER guard_photo_review BEFORE UPDATE OF offline_review ON secpal.guard_entry FOR EACH ROW
    WHEN (OLD.offline_review IN ('withheld','clarification') AND NEW.offline_review IN ('accepted','clarification'))
    EXECUTE FUNCTION secpal.guard_photo_review();

-- The endpoint has verified the ticket, certificate signature and routing.
-- Serialize with submissions under the existing lifecycle and tenant locks.
-- Never register a private transfer or return any journal data or identifiers.
CREATE FUNCTION secpal.guard_pdf_receipt(origin text, cert bytea, org uuid, location uuid, device uuid,
    member uuid, request uuid, grant_id uuid, digest text, signature text, target uuid, creator uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE prior record;
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.tenant t JOIN secpal.work_endpoint d ON d.installation_id=t.installation_id
        JOIN secpal.customer_site s ON s.tenant_id=t.id JOIN secpal.tenant_membership m ON m.tenant_id=t.id
        WHERE (t.id,d.id,d.certificate_hash,s.id,m.id)=(org,device,cert,$4,member)
            AND secpal.guard_custody_authority(org)->>'origin'=$1)
    THEN RETURN NULL; END IF;
    SELECT v.document AS doc,e.offline_review AS review INTO prior FROM secpal.guard_request r
    JOIN secpal.guard_evidence v ON (v.tenant_id,v.site_id,v.entry_id,v.id)=(r.tenant_id,r.site_id,r.entry_id,r.event_id)
    JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.id)=(r.tenant_id,r.site_id,r.entry_id)
    WHERE (r.tenant_id,r.membership_id,r.request_id)=(org,member,request);
    IF FOUND THEN
        IF prior.doc->>0='secpal-guard-evidence-v4' AND prior.doc->25 @> '[{"type":"application/pdf"}]'
            AND prior.doc->>17 IS NOT DISTINCT FROM target::text
            AND prior.doc->24->>'originalMember' IS NOT DISTINCT FROM creator::text
            AND (prior.doc->>2,prior.doc->>9,prior.doc->>10,prior.doc->>23,prior.doc->24->>'grant',
                 prior.doc->24->>'endpointPayloadDigest',prior.doc->24->>'endpointSignature')
                =(location::text,member::text,device::text,request::text,grant_id::text,digest,signature)
        THEN RETURN CASE WHEN prior.review IN ('withheld','clarification') THEN 'pdf-aborted' ELSE 'pdf-closed' END;
        END IF;
        RETURN NULL;
    END IF;
    SELECT * INTO prior FROM secpal.guard_private_spent
    WHERE request_key=sha256(convert_to(jsonb_build_array(org,member,request)::text,'UTF8'));
    IF FOUND THEN
        IF prior.endpoint_id=device AND prior.proof=sha256(convert_to(
            jsonb_build_array(location,target,grant_id,digest,signature)::text,'UTF8'))
        THEN RETURN 'pdf-closed'; END IF;
        RETURN NULL;
    END IF;
    RETURN 'pdf-aborted';
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_pdf_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,text,text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_pdf_receipt(text,bytea,uuid,uuid,uuid,uuid,uuid,uuid,text,text,uuid,uuid) TO secpal_runtime;
