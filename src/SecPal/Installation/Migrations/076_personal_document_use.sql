-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Isolated qualification authority only. One immutable, complete raster view
-- of one assigned request. Replace the row (new id) to change a decision.
CREATE TABLE secpal.personal_document_release (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id uuid NOT NULL UNIQUE REFERENCES secpal.personal_document_request ON DELETE CASCADE,
    view_id uuid NOT NULL,
    source_permits_use boolean NOT NULL DEFAULT false,
    allow_text boolean NOT NULL DEFAULT false,
    allow_search boolean NOT NULL DEFAULT false,
    allow_copy boolean NOT NULL DEFAULT false,
    allow_pdf boolean NOT NULL DEFAULT false
);
ALTER TABLE secpal.personal_document_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.personal_document_release FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_migration ON secpal.personal_document_release TO secpal_migration USING (true);
CREATE POLICY tenant_backup ON secpal.personal_document_release FOR SELECT TO secpal_backup USING (true);
GRANT SELECT ON secpal.personal_document_release TO secpal_backup;

-- A client receiving words can also search and copy them. Never deliver that
-- layer with a lesser grant. Serialize revocation with the final bounded write.
CREATE FUNCTION secpal.personal_document_use(session_key bytea, process uuid, site text,
    owner_id uuid, requested uuid[])
RETURNS TABLE (id uuid, tenant_id uuid, link_id uuid, period_id uuid, delete_at timestamptz, employer text,
    view_id uuid, release_id uuid, allow_pdf boolean)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT a.*, g.view_id, g.id, g.allow_pdf
    FROM unnest(requested) q(request_id)
    CROSS JOIN LATERAL secpal.personal_document_requests(session_key, process, site, owner_id, q.request_id) a
    JOIN secpal.personal_document_request r ON r.id = a.id
    JOIN secpal.personal_document_release g ON g.request_id = a.id
    JOIN secpal.identity_session s ON s.hash = session_key AND s.account_id = owner_id
    WHERE cardinality(requested) BETWEEN 1 AND 16 AND q.request_id = a.id
        AND g.source_permits_use AND g.allow_text AND g.allow_search AND g.allow_copy
    ORDER BY a.id FOR SHARE OF g, r, s;
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_use(bytea, uuid, text, uuid, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_use(bytea, uuid, text, uuid, uuid[]) TO secpal_runtime;
