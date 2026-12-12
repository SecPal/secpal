-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The signed offline capture stays at index 24. Attachments add a distinct
-- proof format and occupy index 25, so old proofs retain their exact meaning.
ALTER POLICY guard_evidence_offline_append ON secpal.guard_evidence WITH CHECK (
    recipient_membership IS NULL AND position = 1 AND kind = 'recorded' AND document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4')
    AND EXISTS (SELECT FROM secpal.work_offline_context() c WHERE c.tenant_id = guard_evidence.tenant_id
        AND c.site_id = guard_evidence.site_id AND c.membership_id::text = guard_evidence.document->>9));
ALTER POLICY guard_evidence_offline_custody ON secpal.guard_evidence WITH CHECK (
    recipient_membership IS NULL AND position = 1 AND kind = 'recorded' AND document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4')
    AND document->24->>'withholdingReason' IN ('authority-changed', 'expired', 'capture-time', 'logbook-changed')
    AND EXISTS (SELECT FROM secpal.work_offline_custody() c WHERE c.tenant_id = guard_evidence.tenant_id
        AND c.site_id = guard_evidence.site_id AND c.membership_id::text = guard_evidence.document->>9
        AND c.endpoint_id::text = guard_evidence.document->>10));

CREATE OR REPLACE FUNCTION secpal.guard_offline_receipt(request uuid)
RETURNS TABLE (site_id uuid, entry_id uuid, event_id uuid, nonce bytea, fingerprint bytea, review text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.site_id, r.entry_id, r.event_id, r.nonce, r.fingerprint, e.offline_review
    FROM secpal.work_offline_custody() c
    JOIN secpal.guard_request r ON (r.tenant_id, r.site_id, r.membership_id) = (c.tenant_id, c.site_id, c.membership_id)
    JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id) = (r.tenant_id, r.site_id, r.entry_id)
    JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
    WHERE r.request_id = request AND r.event_id = first.id AND first.document->>10 = c.endpoint_id::text
        AND first.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4');
$$;

CREATE OR REPLACE FUNCTION secpal.guard_offline_evidence_transition()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE state text;
DECLARE author text;
BEGIN
    SELECT e.offline_review INTO state FROM secpal.guard_entry e
        WHERE (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id);
    IF NEW.position = 1 THEN
        IF (state IS NOT DISTINCT FROM 'withheld') IS DISTINCT FROM
            (NEW.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4') AND NEW.document->24->>'withholdingReason' IS NOT NULL)
            OR state IS NOT NULL AND state <> 'withheld'
        THEN RAISE check_violation; END IF;
    ELSIF NEW.kind IN ('offline-clarification', 'offline-accepted', 'offline-declined') THEN
        SELECT v.document->>8 INTO author FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id, v.position) = (NEW.tenant_id, NEW.site_id, NEW.entry_id, 1);
        IF state IS NULL OR state NOT IN ('withheld', 'clarification') OR NEW.kind = 'offline-' || state
            OR NEW.document->>8 IS NOT DISTINCT FROM author OR NEW.document->>0 IS DISTINCT FROM 'secpal-guard-evidence-v1'
            OR NEW.document->>11 IS DISTINCT FROM 'synthetic-browser-work' OR NEW.document->>20 IS NULL
            OR NEW.document->21 IS DISTINCT FROM 'null'::jsonb
            OR (NEW.tenant_id = secpal.guard_tenant()
                AND NEW.site_id::text = current_setting('secpal.guard_offline_review_site', true)
                AND NEW.document->>9 = secpal.guard_membership()::text) IS DISTINCT FROM true
        THEN RAISE insufficient_privilege; END IF;
    ELSIF state IN ('withheld', 'clarification', 'declined') THEN
        RAISE insufficient_privilege;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF e.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4') THEN
        IF e.kind <> 'recorded' OR e.position <> 1 OR e.recipient_membership IS NOT NULL
            OR e.document->>11 IS DISTINCT FROM 'android-work-offline'
            OR jsonb_typeof(e.document->24) IS DISTINCT FROM 'object'
        THEN RETURN false; END IF;
        IF e.document->>0 = 'secpal-guard-evidence-v3' THEN
            RETURN jsonb_array_length(e.document) = 25 AND NOT EXISTS (SELECT FROM secpal.guard_attachment a
                WHERE (a.tenant_id, a.site_id, a.entry_id, a.event_id) = (e.tenant_id, e.site_id, e.entry_id, e.id));
        END IF;
        IF jsonb_array_length(e.document) <> 26 THEN RETURN false; END IF;
        -- Reuse the deferred one-to-one catalog and byte-length checks for
        -- online originals on the attachment portion of the offline event.
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v2"'::jsonb);
    END IF;
    RETURN secpal.guard_attachment_matches_online(e);
END;
$$;

-- A transport or recovery lease conveys insert-only authority for the
-- signed ordinary original. The runtime cannot read it through this policy.
CREATE FUNCTION secpal.guard_offline_attachment_append(organization uuid, site uuid, entry uuid, event uuid, original uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM secpal.work_offline_custody() c
        JOIN secpal.guard_evidence e ON (e.tenant_id, e.site_id) = (c.tenant_id, c.site_id)
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) = (organization, site, entry, event)
            AND e.position = 1 AND e.kind = 'recorded' AND e.recipient_membership IS NULL
            AND e.document->>0 = 'secpal-guard-evidence-v4'
            AND e.document->>9 = c.membership_id::text AND e.document->>10 = c.endpoint_id::text
            AND (e.document->25) @> jsonb_build_array(jsonb_build_object('id', original::text)));
$$;
REVOKE ALL ON FUNCTION secpal.guard_offline_attachment_append(uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_offline_attachment_append(uuid, uuid, uuid, uuid, uuid) TO secpal_runtime;
CREATE POLICY guard_attachment_offline_append ON secpal.guard_attachment FOR INSERT TO secpal_runtime WITH CHECK (
    secpal.guard_offline_attachment_append(tenant_id, site_id, entry_id, event_id, id));
