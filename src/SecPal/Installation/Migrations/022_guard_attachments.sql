-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Protected object catalog. Ciphertext is durable before the catalog commits.
CREATE TABLE secpal.guard_attachment (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    event_id uuid NOT NULL,
    id uuid NOT NULL,
    wrapped_key bytea NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 32 AND 4096),
    ciphertext_length integer NOT NULL CHECK (ciphertext_length BETWEEN 29 AND 4194332),
    ciphertext_digest bytea NOT NULL CHECK (octet_length(ciphertext_digest) = 32),
    PRIMARY KEY (tenant_id, site_id, entry_id, event_id, id),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id, entry_id, event_id)
        REFERENCES secpal.guard_evidence(tenant_id, site_id, entry_id, id) ON DELETE CASCADE
);

ALTER TABLE secpal.guard_attachment ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_attachment FORCE ROW LEVEL SECURITY;
REVOKE ALL ON secpal.guard_attachment FROM PUBLIC, secpal_runtime, secpal_backup;
GRANT SELECT ON secpal.guard_attachment TO secpal_backup;
GRANT SELECT, INSERT ON secpal.guard_attachment TO secpal_runtime;
CREATE POLICY guard_attachment_migration ON secpal.guard_attachment TO secpal_migration USING (true);
CREATE POLICY guard_attachment_backup ON secpal.guard_attachment FOR SELECT TO secpal_backup USING (true);
CREATE POLICY guard_attachment_read ON secpal.guard_attachment FOR SELECT TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND EXISTS (
        SELECT FROM secpal.guard_evidence e
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) =
            (guard_attachment.tenant_id, guard_attachment.site_id, guard_attachment.entry_id, guard_attachment.event_id)));
CREATE POLICY guard_attachment_append ON secpal.guard_attachment FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id = (SELECT secpal.guard_tenant()));

CREATE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE e.document->>0
        WHEN 'secpal-guard-evidence-v1' THEN jsonb_array_length(e.document) = 24 AND NOT EXISTS (
            SELECT FROM secpal.guard_attachment a
            WHERE (a.tenant_id, a.site_id, a.entry_id, a.event_id) = (e.tenant_id, e.site_id, e.entry_id, e.id))
        WHEN 'secpal-guard-evidence-v2' THEN jsonb_array_length(e.document) = 25
            AND e.kind IN ('recorded', 'supplemented')
            AND jsonb_typeof(e.document->24) = 'array'
            AND jsonb_array_length(e.document->24) BETWEEN 1 AND 3
            AND (SELECT count(*) FROM secpal.guard_attachment a
                WHERE (a.tenant_id, a.site_id, a.entry_id, a.event_id) = (e.tenant_id, e.site_id, e.entry_id, e.id))
                = jsonb_array_length(e.document->24)
            AND (SELECT count(DISTINCT value->>'id') FROM jsonb_array_elements(e.document->24)) = jsonb_array_length(e.document->24)
            AND NOT EXISTS (
                SELECT FROM jsonb_array_elements(e.document->24) AS manifest(item)
                LEFT JOIN secpal.guard_attachment a
                    ON (a.tenant_id, a.site_id, a.entry_id, a.event_id, a.id) =
                        (e.tenant_id, e.site_id, e.entry_id, e.id, (manifest.item->>'id')::uuid)
                WHERE a.id IS NULL OR (manifest.item->>'length') IS DISTINCT FROM (a.ciphertext_length - 28)::text)
        ELSE false END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_attachment_matches(secpal.guard_evidence) FROM PUBLIC, secpal_runtime;

CREATE FUNCTION secpal.guard_assert_attachment_manifest()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE evidence secpal.guard_evidence;
BEGIN
    IF TG_TABLE_NAME = 'guard_evidence' THEN
        evidence := NEW;
    ELSE
        SELECT e.* INTO STRICT evidence FROM secpal.guard_evidence e
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id, NEW.event_id);
    END IF;
    IF secpal.guard_attachment_matches(evidence) IS DISTINCT FROM true THEN
        RAISE check_violation USING MESSAGE = 'Incomplete guard attachment evidence';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_assert_attachment_manifest() FROM PUBLIC, secpal_runtime, secpal_backup;
CREATE CONSTRAINT TRIGGER guard_assert_attachment_manifest AFTER INSERT ON secpal.guard_evidence
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION secpal.guard_assert_attachment_manifest();
CREATE CONSTRAINT TRIGGER guard_assert_attachment_manifest AFTER INSERT ON secpal.guard_attachment
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION secpal.guard_assert_attachment_manifest();

-- Keep the custody and authorized retention entry points. Both use the same
-- attachment consistency check even when restoring from a logical backup.
ALTER FUNCTION secpal.guard_projection_inconsistent(uuid) RENAME TO guard_event_projection_inconsistent;
REVOKE ALL ON FUNCTION secpal.guard_event_projection_inconsistent(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_projection_inconsistent(organization uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.guard_event_projection_inconsistent(organization) OR EXISTS (
        SELECT FROM secpal.guard_evidence e WHERE e.tenant_id = organization
            AND secpal.guard_attachment_matches(e) IS DISTINCT FROM true);
$$;
REVOKE ALL ON FUNCTION secpal.guard_projection_inconsistent(uuid) FROM PUBLIC, secpal_runtime;
GRANT EXECUTE ON FUNCTION secpal.guard_projection_inconsistent(uuid) TO secpal_backup;
