-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The old queue has no media type. Do not infer it from a probe, destroy
-- photo requests, or allow a late approval to extend a pre-cutover window.
-- Stop all writers first; retry the migration after the last window expires.
LOCK TABLE secpal.guard_private_transfer IN SHARE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_private_transfer
        WHERE coalesce(approved,opened) + interval '15 minutes' > statement_timestamp())
    THEN RAISE EXCEPTION 'Drain private transfer windows before the photo-only cutover'; END IF;
END;
$$;

-- A review is a separate disposition of sealed evidence. Never relabel a
-- decline that was already final at cutover. Only the transition below can
-- set this projection; do not change signed evidence or retention eligibility.
ALTER TABLE secpal.guard_entry ADD COLUMN pdf_aborted boolean NOT NULL DEFAULT false
    CHECK (NOT pdf_aborted OR offline_review IS NOT DISTINCT FROM 'declined');
CREATE POLICY guard_initial_pdf_status ON secpal.guard_entry AS RESTRICTIVE FOR INSERT TO secpal_runtime
    WITH CHECK (NOT pdf_aborted);

-- A separate domain within the endpoint-scoped replay store. No raw request,
-- grant, participant, signature or payload. The older three-field request
-- keys do not attest a PDF, its original author or an abort.
CREATE FUNCTION secpal.guard_pdf_key(org uuid, location uuid, member text, device text, request text,
    grant_id text, digest text, signature text, target text, creator text)
RETURNS bytea LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT sha256(convert_to(jsonb_build_array('guard-pdf-v1',org,location,member,device,request,
        grant_id,digest,signature,target,creator)::text,'UTF8'))
$$;
REVOKE ALL ON FUNCTION secpal.guard_pdf_key(uuid,uuid,text,text,text,text,text,text,text,text) FROM PUBLIC;

CREATE FUNCTION secpal.remember_guard_pdf(v secpal.guard_evidence, outcome text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO secpal.guard_private_spent(endpoint_id,request_key,proof)
    SELECT d.id, k.binding, sha256(k.binding || convert_to(outcome,'UTF8'))
    FROM secpal.work_endpoint d
    CROSS JOIN LATERAL (SELECT secpal.guard_pdf_key(v.tenant_id,v.site_id,v.document->>9,v.document->>10,
        v.document->>23,v.document->24->>'grant',v.document->24->>'endpointPayloadDigest',
        v.document->24->>'endpointSignature',v.document->>17,v.document->24->>'originalMember') AS binding) k
    WHERE d.id=(v.document->>10)::uuid
    -- A subsequent purge must not turn a recorded abort into a closure.
    ON CONFLICT (request_key) DO NOTHING
$$;
REVOKE ALL ON FUNCTION secpal.remember_guard_pdf(secpal.guard_evidence,text) FROM PUBLIC;

-- Block a standalone append too, even if a writer never attempts the
-- projection update guarded by migration 072.
CREATE FUNCTION secpal.guard_pdf_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_evidence v
        WHERE (v.tenant_id,v.site_id,v.entry_id,v.position)=(NEW.tenant_id,NEW.site_id,NEW.entry_id,1)
            AND v.document->25 @> '[{"type":"application/pdf"}]')
    THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_pdf_decision() FROM PUBLIC;
CREATE TRIGGER guard_pdf_decision BEFORE INSERT ON secpal.guard_evidence FOR EACH ROW
    WHEN (NEW.kind IN ('offline-accepted','offline-clarification'))
    EXECUTE FUNCTION secpal.guard_pdf_decision();

CREATE FUNCTION secpal.guard_pdf_decline() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE original secpal.guard_evidence;
BEGIN
    SELECT * INTO original FROM secpal.guard_evidence v
    WHERE (v.tenant_id,v.site_id,v.entry_id,v.position)=(OLD.tenant_id,OLD.site_id,OLD.id,1)
        AND v.document->>0='secpal-guard-evidence-v4' AND v.document->25 @> '[{"type":"application/pdf"}]';
    IF FOUND THEN
        NEW.pdf_aborted := true;
        PERFORM secpal.remember_guard_pdf(original,'pdf-aborted');
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_pdf_decline() FROM PUBLIC;
CREATE TRIGGER guard_pdf_decline BEFORE UPDATE OF offline_review ON secpal.guard_entry FOR EACH ROW
    WHEN (OLD.offline_review IN ('withheld','clarification') AND NEW.offline_review='declined')
    EXECUTE FUNCTION secpal.guard_pdf_decline();

CREATE FUNCTION secpal.guard_pdf_purge() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM secpal.remember_guard_pdf(OLD,'pdf-closed');
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_pdf_purge() FROM PUBLIC;
CREATE TRIGGER guard_pdf_purge AFTER DELETE ON secpal.guard_evidence FOR EACH ROW
    WHEN (OLD.document->>0='secpal-guard-evidence-v4' AND OLD.document->25 @> '[{"type":"application/pdf"}]')
    EXECUTE FUNCTION secpal.guard_pdf_purge();

CREATE OR REPLACE FUNCTION secpal.guard_pdf_receipt(origin text, cert bytea, org uuid, location uuid, device uuid,
    member uuid, request uuid, grant_id uuid, digest text, signature text, target uuid, creator uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE prior record;
DECLARE binding bytea;
BEGIN
    IF NOT EXISTS (SELECT FROM secpal.tenant t JOIN secpal.work_endpoint d ON d.installation_id=t.installation_id
        JOIN secpal.customer_site s ON s.tenant_id=t.id JOIN secpal.tenant_membership m ON m.tenant_id=t.id
        WHERE (t.id,d.id,d.certificate_hash,s.id,m.id)=(org,device,cert,$4,member)
            AND secpal.guard_custody_authority(org)->>'origin'=$1)
    THEN RETURN NULL; END IF;
    SELECT v.document AS doc,e.offline_review AS review,e.pdf_aborted INTO prior FROM secpal.guard_request r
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
        THEN RETURN CASE WHEN prior.pdf_aborted OR prior.review IN ('withheld','clarification')
            THEN 'pdf-aborted' ELSE 'pdf-closed' END;
        END IF;
        RETURN NULL;
    END IF;
    binding := secpal.guard_pdf_key(org,location,member::text,device::text,request::text,grant_id::text,
        digest,signature,target::text,creator::text);
    -- Missing evidence also covers old purges. Neither absence nor a
    -- temporary transfer registration is evidence of non-delivery.
    RETURN (SELECT CASE proof
        WHEN sha256(binding || convert_to('pdf-aborted','UTF8')) THEN 'pdf-aborted'
        WHEN sha256(binding || convert_to('pdf-closed','UTF8')) THEN 'pdf-closed' END
        FROM secpal.guard_private_spent WHERE endpoint_id=device AND request_key=binding);
END;
$$;
