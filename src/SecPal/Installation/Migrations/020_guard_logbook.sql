-- SPDX-FileCopyrightText: NOASSERTION
-- SPDX-License-Identifier: AGPL-3.0-only

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ALTER COLUMN permissions TYPE bigint,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 549755813887);

-- A dump or crash must not reactivate this tenant's guard log. A separately
-- authorized operator reconciles evidence and authorities before admission.
CREATE UNLOGGED TABLE secpal.guard_logbook_admission (
    tenant_id uuid PRIMARY KEY REFERENCES secpal.tenant(id)
);
ALTER TABLE secpal.guard_logbook_admission ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.guard_logbook_admission FORCE ROW LEVEL SECURITY;
CREATE POLICY guard_admission_migration ON secpal.guard_logbook_admission TO secpal_migration USING (true);
REVOKE ALL ON secpal.guard_logbook_admission FROM PUBLIC, secpal_runtime, secpal_backup;
-- pg_dump locks selected tables even with --no-unlogged-table-data. The
-- backup role can lock this table but has no RLS policy that exposes rows.
GRANT SELECT ON secpal.guard_logbook_admission TO secpal_backup;

CREATE FUNCTION secpal.guard_tenant()
RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT tenant_id FROM secpal.guard_logbook_admission WHERE tenant_id = (SELECT secpal.tenant_context());
$$;

CREATE FUNCTION secpal.guard_membership()
RETURNS uuid LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT membership_id FROM secpal.selected_tenant(
        CASE WHEN current_setting('secpal.session', true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.session'), 'hex') END,
        CASE WHEN current_setting('secpal.process', true) ~ '^[0-9a-f]{32}$'
            THEN current_setting('secpal.process')::uuid END,
        current_setting('secpal.origin', true))
    WHERE tenant_id = (SELECT secpal.guard_tenant());
$$;

CREATE TABLE secpal.guard_book (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    general boolean NOT NULL,
    archived_at timestamptz,
    PRIMARY KEY (tenant_id, site_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id)
);
CREATE UNIQUE INDEX guard_book_general ON secpal.guard_book (tenant_id, site_id) WHERE general;
CREATE UNIQUE INDEX guard_book_name ON secpal.guard_book (tenant_id, site_id, lower(name)) WHERE NOT general;

CREATE TABLE secpal.guard_category (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant(id),
    id uuid NOT NULL,
    site_id uuid,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id)
);

CREATE TABLE secpal.guard_template (
    tenant_id uuid NOT NULL,
    category_id uuid NOT NULL,
    site_id uuid,
    version uuid NOT NULL,
    preceding uuid,
    configuration jsonb NOT NULL CHECK (jsonb_typeof(configuration) = 'object'),
    enabled boolean NOT NULL,
    confidential_default boolean NOT NULL,
    PRIMARY KEY (tenant_id, category_id, version),
    FOREIGN KEY (tenant_id, category_id) REFERENCES secpal.guard_category(tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id),
    FOREIGN KEY (tenant_id, category_id, preceding) REFERENCES secpal.guard_template(tenant_id, category_id, version)
);
CREATE UNIQUE INDEX guard_template_successor ON secpal.guard_template
    (tenant_id, category_id, site_id, preceding) NULLS NOT DISTINCT;

CREATE TABLE secpal.guard_route (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    primary_membership uuid NOT NULL,
    alternate_membership uuid NOT NULL,
    PRIMARY KEY (tenant_id, site_id),
    CHECK (primary_membership <> alternate_membership),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id),
    FOREIGN KEY (tenant_id, primary_membership) REFERENCES secpal.tenant_membership(tenant_id, id),
    FOREIGN KEY (tenant_id, alternate_membership) REFERENCES secpal.tenant_membership(tenant_id, id)
);

CREATE TABLE secpal.guard_retention_policy (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant(id),
    site_id uuid,
    category_id uuid,
    days integer NOT NULL CHECK (days BETWEEN 1 AND 36525),
    UNIQUE NULLS NOT DISTINCT (tenant_id, site_id, category_id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site(tenant_id, id),
    FOREIGN KEY (tenant_id, category_id) REFERENCES secpal.guard_category(tenant_id, id)
);

CREATE TABLE secpal.guard_entry (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    id uuid NOT NULL,
    book_id uuid NOT NULL,
    category_id uuid NOT NULL,
    template_version uuid NOT NULL,
    creator_membership uuid NOT NULL,
    recipient_membership uuid,
    occurred_at timestamptz NOT NULL,
    last_event uuid NOT NULL,
    last_change uuid NOT NULL,
    last_received timestamptz NOT NULL,
    cancelled boolean NOT NULL DEFAULT false,
    hold boolean NOT NULL DEFAULT false,
    matter_id uuid,
    matter_state text CHECK (matter_state IN ('open', 'closed')),
    PRIMARY KEY (tenant_id, site_id, id),
    UNIQUE (tenant_id, id),
    CHECK (matter_state IS NULL OR matter_id IS NOT DISTINCT FROM id),
    FOREIGN KEY (tenant_id, site_id, book_id) REFERENCES secpal.guard_book(tenant_id, site_id, id),
    FOREIGN KEY (tenant_id, category_id, template_version) REFERENCES secpal.guard_template(tenant_id, category_id, version),
    FOREIGN KEY (tenant_id, creator_membership) REFERENCES secpal.tenant_membership(tenant_id, id),
    FOREIGN KEY (tenant_id, recipient_membership) REFERENCES secpal.tenant_membership(tenant_id, id),
    FOREIGN KEY (tenant_id, site_id, matter_id) REFERENCES secpal.guard_entry(tenant_id, site_id, id)
);
CREATE INDEX guard_entry_site_time ON secpal.guard_entry (tenant_id, site_id, occurred_at DESC, id DESC);
CREATE INDEX guard_entry_book_time ON secpal.guard_entry (tenant_id, site_id, book_id, occurred_at DESC, id DESC);
CREATE INDEX guard_entry_matter ON secpal.guard_entry (tenant_id, site_id, matter_id) WHERE matter_id IS NOT NULL;

CREATE TABLE secpal.guard_evidence (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    id uuid NOT NULL,
    recipient_membership uuid,
    position bigint NOT NULL CHECK (position > 0),
    received_at timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('recorded', 'corrected', 'supplemented', 'cancelled', 'flagged', 'closed', 'reopened', 'held', 'released')),
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'array'),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    leaf bytea NOT NULL CHECK (octet_length(leaf) = 32),
    root bytea NOT NULL CHECK (octet_length(root) = 32),
    predecessor bytea NOT NULL CHECK (octet_length(predecessor) = 32),
    checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) = 32),
    PRIMARY KEY (tenant_id, site_id, entry_id, id),
    UNIQUE (tenant_id, site_id, entry_id, position),
    FOREIGN KEY (tenant_id, site_id, entry_id) REFERENCES secpal.guard_entry(tenant_id, site_id, id),
    FOREIGN KEY (tenant_id, recipient_membership) REFERENCES secpal.tenant_membership(tenant_id, id)
);
ALTER TABLE secpal.guard_entry
    ADD FOREIGN KEY (tenant_id, site_id, id, last_event) REFERENCES secpal.guard_evidence(tenant_id, site_id, entry_id, id)
        DEFERRABLE INITIALLY DEFERRED,
    ADD FOREIGN KEY (tenant_id, site_id, id, last_change) REFERENCES secpal.guard_evidence(tenant_id, site_id, entry_id, id)
        DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE secpal.guard_request (
    tenant_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    site_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    event_id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    PRIMARY KEY (tenant_id, membership_id, request_id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership(tenant_id, id),
    FOREIGN KEY (tenant_id, site_id, entry_id, event_id) REFERENCES secpal.guard_evidence(tenant_id, site_id, entry_id, id)
);

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['guard_book', 'guard_category', 'guard_template', 'guard_route',
        'guard_retention_policy', 'guard_entry', 'guard_evidence', 'guard_request'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('REVOKE ALL ON secpal.%I FROM PUBLIC, secpal_runtime, secpal_backup', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup', relation);
        EXECUTE format('CREATE POLICY guard_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        EXECUTE format('CREATE POLICY guard_migration ON secpal.%I TO secpal_migration USING (true)', relation);
    END LOOP;
    FOREACH relation IN ARRAY ARRAY['guard_book', 'guard_category', 'guard_template', 'guard_route', 'guard_retention_policy'] LOOP
        EXECUTE format('CREATE POLICY guard_runtime ON secpal.%I TO secpal_runtime USING (tenant_id = (SELECT secpal.guard_tenant()))',
            relation);
    END LOOP;
END;
$$;

CREATE POLICY guard_entry_read ON secpal.guard_entry FOR SELECT TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND
    (recipient_membership IS NULL OR recipient_membership = (SELECT secpal.guard_membership())));
CREATE POLICY guard_entry_create ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id = (SELECT secpal.guard_tenant()) AND creator_membership = (SELECT secpal.guard_membership()));
CREATE POLICY guard_entry_project ON secpal.guard_entry FOR UPDATE TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND
    (recipient_membership IS NULL OR recipient_membership = (SELECT secpal.guard_membership())));
CREATE POLICY guard_evidence_read ON secpal.guard_evidence FOR SELECT TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND
    (recipient_membership IS NULL OR recipient_membership = (SELECT secpal.guard_membership())));
CREATE POLICY guard_evidence_append ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id = (SELECT secpal.guard_tenant()));
CREATE POLICY guard_request_owner ON secpal.guard_request TO secpal_runtime USING (
    tenant_id = (SELECT secpal.guard_tenant()) AND membership_id = (SELECT secpal.guard_membership()));

GRANT SELECT, INSERT ON secpal.guard_book, secpal.guard_category, secpal.guard_template,
    secpal.guard_entry, secpal.guard_evidence, secpal.guard_request, secpal.guard_route, secpal.guard_retention_policy TO secpal_runtime;
GRANT UPDATE (name, archived_at) ON secpal.guard_book TO secpal_runtime;
GRANT UPDATE (occurred_at, last_event, last_change, last_received, cancelled, hold, matter_state) ON secpal.guard_entry TO secpal_runtime;
GRANT UPDATE (primary_membership, alternate_membership) ON secpal.guard_route TO secpal_runtime;
GRANT UPDATE (days) ON secpal.guard_retention_policy TO secpal_runtime;

-- Bind the protected recipient across the projection and every evidence row.
-- SQL equality of nullable recipients uses IS NOT DISTINCT FROM.
CREATE FUNCTION secpal.guard_assert_evidence_recipient()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM secpal.guard_entry e WHERE
        (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id)
        AND e.recipient_membership IS NOT DISTINCT FROM NEW.recipient_membership
        AND (e.recipient_membership IS NULL OR e.recipient_membership = (SELECT secpal.guard_membership())
            OR NEW.position = 1 AND e.creator_membership = (SELECT secpal.guard_membership())))
    THEN
        RAISE foreign_key_violation USING MESSAGE = 'The guard evidence resource is unavailable';
    END IF;

    IF NEW.position = 1 AND (NEW.kind <> 'recorded' OR NEW.predecessor <> decode(repeat('00', 32), 'hex'))
        OR NEW.position > 1 AND (NEW.kind = 'recorded' OR NOT EXISTS (
            SELECT 1 FROM secpal.guard_evidence prior
            WHERE (prior.tenant_id, prior.site_id, prior.entry_id, prior.position) =
                (NEW.tenant_id, NEW.site_id, NEW.entry_id, NEW.position - 1) AND prior.checkpoint = NEW.predecessor))
    THEN
        RAISE check_violation USING MESSAGE = 'The guard evidence order is invalid';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_assert_evidence_recipient() FROM PUBLIC, secpal_runtime, secpal_backup;
CREATE TRIGGER guard_assert_evidence_recipient BEFORE INSERT ON secpal.guard_evidence
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_assert_evidence_recipient();

CREATE FUNCTION secpal.guard_assert_matter_boundary()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.matter_id IS NOT NULL AND NEW.matter_id <> NEW.id AND NOT EXISTS (
        SELECT 1 FROM secpal.guard_entry root
        WHERE (root.tenant_id, root.site_id, root.id) = (NEW.tenant_id, NEW.site_id, NEW.matter_id)
            AND root.matter_id = root.id AND root.matter_state IS NOT NULL
            AND root.recipient_membership IS NOT DISTINCT FROM NEW.recipient_membership
            AND (root.recipient_membership IS NULL OR root.recipient_membership = (SELECT secpal.guard_membership()))
    ) THEN
        RAISE foreign_key_violation USING MESSAGE = 'The guard matter resource is unavailable';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_assert_matter_boundary() FROM PUBLIC, secpal_runtime, secpal_backup;
CREATE TRIGGER guard_assert_matter_boundary BEFORE INSERT ON secpal.guard_entry
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_assert_matter_boundary();

CREATE FUNCTION secpal.guard_retention_days(organization uuid, site uuid, category uuid)
RETURNS integer LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(max(days) FILTER (WHERE site_id = site AND category_id = category),
        CASE WHEN count(*) FILTER (WHERE (site_id IS NULL) <> (category_id IS NULL)) = 2
             AND min(days) FILTER (WHERE (site_id IS NULL) <> (category_id IS NULL))
                 <> max(days) FILTER (WHERE (site_id IS NULL) <> (category_id IS NULL))
            THEN NULL
            ELSE COALESCE(max(days) FILTER (WHERE (site_id IS NULL) <> (category_id IS NULL)),
                max(days) FILTER (WHERE site_id IS NULL AND category_id IS NULL))
        END)
    FROM secpal.guard_retention_policy
    WHERE tenant_id = organization AND (site_id IS NULL OR site_id = site) AND (category_id IS NULL OR category_id = category);
$$;

CREATE FUNCTION secpal.guard_purge(organization uuid, batch integer)
RETURNS TABLE (entry_id uuid, last_checkpoint bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF batch IS NULL OR batch NOT BETWEEN 1 AND 1000 THEN RAISE invalid_parameter_value; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(organization), 'hex'), 0));
    IF NOT EXISTS (SELECT 1 FROM secpal.guard_logbook_admission WHERE tenant_id = organization)
        OR NOT EXISTS (SELECT 1 FROM secpal.tenant_continuity WHERE tenant_id = organization)
    THEN RAISE insufficient_privilege USING MESSAGE = 'Guard logbook reconciliation required'; END IF;

    RETURN QUERY
        WITH candidates AS MATERIALIZED (
            SELECT coalesce(e.matter_id, e.id) AS cohort FROM secpal.guard_entry e
            JOIN LATERAL (SELECT v.received_at FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
                ORDER BY v.position DESC LIMIT 1) recent ON true
            LEFT JOIN LATERAL (SELECT v.kind FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
                AND v.kind IN ('held', 'released') ORDER BY v.position DESC LIMIT 1) hold ON true
            CROSS JOIN LATERAL (SELECT secpal.guard_retention_days(e.tenant_id, e.site_id, e.category_id) AS days) policy
            WHERE e.tenant_id = organization
            GROUP BY coalesce(e.matter_id, e.id)
            HAVING bool_and(hold.kind IS DISTINCT FROM 'held' AND policy.days IS NOT NULL
                AND recent.received_at + policy.days * interval '24 hours' <= statement_timestamp())
            ORDER BY cohort LIMIT batch
        ), targets AS MATERIALIZED (
            SELECT e.site_id, e.id, latest.checkpoint FROM secpal.guard_entry e
            JOIN candidates c ON c.cohort = coalesce(e.matter_id, e.id)
            JOIN LATERAL (SELECT v.checkpoint FROM secpal.guard_evidence v WHERE
                (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
                ORDER BY v.position DESC LIMIT 1) latest ON true
            WHERE e.tenant_id = organization
        ), removed_requests AS (
            DELETE FROM secpal.guard_request r USING targets t
            WHERE r.tenant_id = organization AND (r.site_id, r.entry_id) = (t.site_id, t.id)
        ), removed_evidence AS (
            DELETE FROM secpal.guard_evidence e USING targets t
            WHERE e.tenant_id = organization AND (e.site_id, e.entry_id) = (t.site_id, t.id)
        ), removed_entries AS (
            DELETE FROM secpal.guard_entry e USING targets t
            WHERE e.tenant_id = organization AND (e.site_id, e.id) = (t.site_id, t.id)
            RETURNING e.id
        )
        SELECT t.id, t.checkpoint FROM targets t JOIN removed_entries r ON r.id = t.id;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_tenant(), secpal.guard_membership(), secpal.guard_retention_days(uuid, uuid, uuid),
    secpal.guard_purge(uuid, integer) FROM PUBLIC, secpal_runtime, secpal_backup;
GRANT EXECUTE ON FUNCTION secpal.guard_tenant(), secpal.guard_membership(), secpal.guard_retention_days(uuid, uuid, uuid)
    TO secpal_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'secpal_guard_retention') THEN
        GRANT USAGE ON SCHEMA secpal TO secpal_guard_retention;
        GRANT EXECUTE ON FUNCTION secpal.guard_purge(uuid, integer) TO secpal_guard_retention;
    END IF;
END;
$$;
