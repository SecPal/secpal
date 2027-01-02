-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A sender cannot SELECT the addressed entry, including via the restrictive
-- disposition policy on guard_request. Reconcile only the submitting member's
-- own initial online request. Never open a review, change or custody receipt.
-- The first call supplies only a nonce. Only a matching retry at the same
-- site may recover the two IDs already returned at submission.
CREATE FUNCTION secpal.guard_submission_receipt(site uuid, request uuid, candidate bytea)
RETURNS TABLE (nonce bytea, entry_id uuid, event_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.nonce,
        CASE WHEN r.site_id = site AND r.fingerprint = candidate THEN r.entry_id END,
        CASE WHEN r.site_id = site AND r.fingerprint = candidate THEN r.event_id END
    FROM secpal.guard_request r
    JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id, e.creator_membership) =
        (r.tenant_id, r.site_id, r.entry_id, r.membership_id)
    JOIN secpal.guard_evidence v ON (v.tenant_id, v.site_id, v.entry_id, v.id) =
        (r.tenant_id, r.site_id, r.entry_id, r.event_id)
    WHERE r.tenant_id = secpal.guard_tenant() AND r.membership_id = secpal.guard_membership()
        AND r.request_id = request AND e.recipient_membership IS NOT NULL AND e.offline_review IS NULL
        AND v.position = 1 AND v.kind = 'recorded'
        AND v.document->>0 IN ('secpal-guard-evidence-v1', 'secpal-guard-evidence-v2')
        AND v.document->>11 IN ('synthetic-browser-work', 'android-work');
$$;
REVOKE ALL ON FUNCTION secpal.guard_submission_receipt(uuid, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_submission_receipt(uuid, uuid, bytea) TO secpal_runtime;
