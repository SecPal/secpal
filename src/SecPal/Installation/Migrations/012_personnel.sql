-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant ADD COLUMN personal_access_months integer NOT NULL DEFAULT 6
    CHECK (personal_access_months >= 0);
ALTER TABLE secpal.tenant ADD COLUMN personnel_authority_established boolean NOT NULL DEFAULT false;
GRANT UPDATE (personal_access_months) ON secpal.tenant TO secpal_runtime;

CREATE TABLE secpal.establishment (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
    location text CHECK (char_length(location) BETWEEN 1 AND 120),
    is_default boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.establishment (tenant_id, lower(name));
CREATE UNIQUE INDEX ON secpal.establishment (tenant_id) WHERE is_default;

-- A stable company unit exists for both migrated and newly created tenants.
CREATE FUNCTION secpal.create_company_unit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO secpal.establishment (tenant_id, name, is_default) VALUES (NEW.id, NEW.legal_name, true);
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION secpal.create_company_unit() FROM PUBLIC;
INSERT INTO secpal.establishment (tenant_id, name, is_default) SELECT id, legal_name, true FROM secpal.tenant;
CREATE TRIGGER create_company_unit AFTER INSERT ON secpal.tenant
    FOR EACH ROW EXECUTE FUNCTION secpal.create_company_unit();

CREATE TABLE secpal.employee (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    range_key bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 40),
    given_name text NOT NULL CHECK (char_length(given_name) BETWEEN 1 AND 100),
    family_name text NOT NULL CHECK (char_length(family_name) BETWEEN 1 AND 100),
    email text CHECK (char_length(email) BETWEEN 1 AND 254),
    phone text CHECK (char_length(phone) BETWEEN 1 AND 40),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, id, range_key)
);
CREATE UNIQUE INDEX ON secpal.employee (tenant_id, lower(reference));
CREATE INDEX ON secpal.employee (tenant_id, family_name, given_name, id);

-- The single-value integer range binds exclusions to one employee. Both
-- range operators are built into PostgreSQL and survive schema-only selection
-- by the restricted backup command without an extension dependency.
CREATE TABLE secpal.employee_placement (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    employee_id uuid NOT NULL,
    employee_key bigint NOT NULL,
    establishment_id uuid NOT NULL,
    starts_on date NOT NULL CHECK (isfinite(starts_on)),
    ends_before date CHECK (isfinite(ends_before) AND ends_before > starts_on),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, employee_id, employee_key) REFERENCES secpal.employee (tenant_id, id, range_key),
    FOREIGN KEY (tenant_id, establishment_id) REFERENCES secpal.establishment (tenant_id, id),
    EXCLUDE USING gist (int8range(employee_key, employee_key, '[]') WITH &&,
        daterange(starts_on, ends_before) WITH &&)
);
CREATE INDEX ON secpal.employee_placement (tenant_id, employee_id, starts_on DESC);

CREATE TABLE secpal.employee_membership (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    employee_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    linked_by uuid NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    unlinked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, id, employee_id, membership_id),
    FOREIGN KEY (tenant_id, employee_id) REFERENCES secpal.employee (tenant_id, id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, linked_by) REFERENCES secpal.tenant_membership (tenant_id, id)
);

CREATE UNIQUE INDEX ON secpal.employee_membership (tenant_id, employee_id) WHERE unlinked_at IS NULL;
CREATE UNIQUE INDEX ON secpal.employee_membership (tenant_id, membership_id) WHERE unlinked_at IS NULL;

CREATE TABLE secpal.employment_period (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    employee_id uuid NOT NULL,
    employee_key bigint NOT NULL,
    starts_on date NOT NULL CHECK (isfinite(starts_on)),
    ends_before date CHECK (isfinite(ends_before) AND ends_before > starts_on),
    personal_access boolean NOT NULL DEFAULT false,
    personal_access_until date CHECK (isfinite(personal_access_until)),
    personal_access_months integer CHECK (personal_access_months >= 0),
    personal_access_epoch uuid,
    CHECK (num_nonnulls(personal_access_months, personal_access_epoch) = CASE WHEN personal_access THEN 2 ELSE 0 END),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, employee_id, id),
    FOREIGN KEY (tenant_id, employee_id, employee_key) REFERENCES secpal.employee (tenant_id, id, range_key),
    EXCLUDE USING gist (int8range(employee_key, employee_key, '[]') WITH &&,
        daterange(starts_on, ends_before) WITH &&)
);
CREATE INDEX ON secpal.employment_period (tenant_id, employee_id, starts_on DESC);

CREATE TABLE secpal.employment_terms (
    tenant_id uuid NOT NULL,
    period_id uuid NOT NULL,
    effective_on date NOT NULL CHECK (isfinite(effective_on)),
    position text NOT NULL CHECK (char_length(position) BETWEEN 1 AND 120),
    working_time_basis text NOT NULL CHECK (working_time_basis IN ('fixed_weekly', 'variable')),
    weekly_minutes integer CHECK (weekly_minutes BETWEEN 1 AND 10080),
    confirmed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    confirmed_by uuid NOT NULL,
    CHECK ((working_time_basis = 'fixed_weekly') = (weekly_minutes IS NOT NULL)),
    PRIMARY KEY (tenant_id, period_id, effective_on),
    FOREIGN KEY (tenant_id, period_id) REFERENCES secpal.employment_period (tenant_id, id),
    FOREIGN KEY (tenant_id, confirmed_by) REFERENCES secpal.tenant_membership (tenant_id, id)
);

CREATE TABLE secpal.employee_qualification (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    employee_id uuid NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120),
    issuer text CHECK (char_length(issuer) BETWEEN 1 AND 120),
    evidence_reference text CHECK (char_length(evidence_reference) BETWEEN 1 AND 160),
    attained_on date CHECK (isfinite(attained_on)),
    valid_through date CHECK (isfinite(valid_through) AND (attained_on IS NULL OR valid_through >= attained_on)),
    verified_at timestamptz,
    verified_by uuid,
    invalidated_at timestamptz,
    invalidated_by uuid,
    CHECK ((verified_at IS NULL) = (verified_by IS NULL)),
    CHECK (verified_at IS NULL OR evidence_reference IS NOT NULL),
    CHECK ((invalidated_at IS NULL) = (invalidated_by IS NULL)),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, employee_id) REFERENCES secpal.employee (tenant_id, id),
    FOREIGN KEY (tenant_id, verified_by) REFERENCES secpal.tenant_membership (tenant_id, id),
    FOREIGN KEY (tenant_id, invalidated_by) REFERENCES secpal.tenant_membership (tenant_id, id)
);
CREATE INDEX ON secpal.employee_qualification (tenant_id, employee_id);

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CHECK (permissions BETWEEN 1 AND 65535);
ALTER TABLE secpal.tenant_assignment
    ADD COLUMN establishment_id uuid,
    ADD COLUMN employment_employee_id uuid,
    ADD COLUMN employment_period_id uuid,
    ADD COLUMN employment_link_id uuid,
    ADD CHECK (num_nonnulls(employment_employee_id, employment_period_id, employment_link_id) IN (0, 3)),
    ADD FOREIGN KEY (tenant_id, establishment_id) REFERENCES secpal.establishment (tenant_id, id),
    ADD FOREIGN KEY (tenant_id, employment_employee_id, employment_period_id)
        REFERENCES secpal.employment_period (tenant_id, employee_id, id),
    ADD FOREIGN KEY (tenant_id, employment_link_id, employment_employee_id, membership_id)
        REFERENCES secpal.employee_membership (tenant_id, id, employee_id, membership_id);
GRANT INSERT (establishment_id, employment_employee_id, employment_period_id, employment_link_id) ON secpal.tenant_assignment TO secpal_runtime;

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['establishment', 'employee', 'employee_placement', 'employee_membership',
        'employment_period', 'employment_terms', 'employee_qualification'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('CREATE POLICY tenant_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_runtime ON secpal.%I TO secpal_runtime
            USING (tenant_id = (SELECT secpal.tenant_context()))', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_runtime', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_backup', relation);
    END LOOP;
END;
$$;
GRANT INSERT (tenant_id, name, location), UPDATE (name, location) ON secpal.establishment TO secpal_runtime;
GRANT INSERT (tenant_id, reference, given_name, family_name, email, phone) ON secpal.employee TO secpal_runtime;
GRANT SELECT ON SEQUENCE secpal.employee_range_key_seq TO secpal_backup;
GRANT INSERT (tenant_id, employee_id, employee_key, establishment_id, starts_on) ON secpal.employee_placement TO secpal_runtime;
GRANT INSERT (tenant_id, employee_id, membership_id, linked_by) ON secpal.employee_membership TO secpal_runtime;
GRANT INSERT (tenant_id, employee_id, employee_key, starts_on, ends_before) ON secpal.employment_period TO secpal_runtime;
GRANT INSERT (tenant_id, period_id, effective_on, position, working_time_basis, weekly_minutes, confirmed_by)
    ON secpal.employment_terms TO secpal_runtime;
GRANT INSERT (tenant_id, employee_id, title, issuer, evidence_reference, attained_on, valid_through)
    ON secpal.employee_qualification TO secpal_runtime;
GRANT UPDATE (reference, given_name, family_name, email, phone) ON secpal.employee TO secpal_runtime;
GRANT UPDATE (unlinked_at) ON secpal.employee_membership TO secpal_runtime;
GRANT UPDATE (ends_before) ON secpal.employee_placement TO secpal_runtime;
GRANT UPDATE (ends_before, personal_access, personal_access_until, personal_access_months, personal_access_epoch) ON secpal.employment_period TO secpal_runtime;
GRANT UPDATE (evidence_reference, verified_at, verified_by, invalidated_at, invalidated_by) ON secpal.employee_qualification TO secpal_runtime;
GRANT USAGE ON SCHEMA secpal TO secpal_runtime;

-- One organizational home at a given date. For scheduled first placements and
-- past personnel, retain the first or most recent unit respectively.
CREATE VIEW secpal.employee_home WITH (security_invoker = true) AS
    SELECT DISTINCT ON (tenant_id, employee_id) tenant_id, employee_id, establishment_id
    FROM secpal.employee_placement
    ORDER BY tenant_id, employee_id,
        starts_on > (statement_timestamp() AT TIME ZONE 'UTC')::date,
        CASE WHEN starts_on <= (statement_timestamp() AT TIME ZONE 'UTC')::date THEN starts_on END DESC NULLS LAST,
        starts_on;
GRANT SELECT ON secpal.employee_home TO secpal_runtime;

CREATE FUNCTION secpal.personal_employments(session_key bytea, process uuid, site text)
RETURNS TABLE (legal_name text, personnel_reference text, starts_on date, ends_before date,
    personal_access_until date, terms jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT t.legal_name, employee.reference, p.starts_on, p.ends_before, access.ends_before, coalesce(
        (SELECT jsonb_agg(jsonb_build_object('effectiveOn', v.effective_on, 'position', v.position,
            'workingTimeBasis', v.working_time_basis, 'weeklyMinutes', v.weekly_minutes) ORDER BY v.effective_on)
         FROM secpal.employment_terms v WHERE v.tenant_id = p.tenant_id AND v.period_id = p.id
            AND (p.ends_before IS NULL OR v.effective_on < p.ends_before)), '[]'::jsonb)
    FROM secpal.employee_membership link
    JOIN secpal.employee employee ON (employee.tenant_id, employee.id) = (link.tenant_id, link.employee_id)
    JOIN secpal.employment_period p ON (p.tenant_id, p.employee_id) = (link.tenant_id, link.employee_id)
    JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (link.tenant_id, link.membership_id)
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    CROSS JOIN LATERAL (
        SELECT CASE WHEN p.ends_before IS NOT NULL THEN greatest(
            least((p.ends_before + make_interval(months => least(p.personal_access_months, 120000)))::date, date '9999-12-31'),
            p.personal_access_until) END AS ends_before
    ) access
    WHERE m.account_id = secpal.active_tenant_session(session_key, process, site) AND m.state = 'active'
        AND link.unlinked_at IS NULL AND p.personal_access_epoch = t.authority_epoch
        AND p.personal_access AND p.starts_on <= (statement_timestamp() AT TIME ZONE 'UTC')::date
        AND (p.ends_before IS NULL OR access.ends_before > (statement_timestamp() AT TIME ZONE 'UTC')::date)
    ORDER BY t.legal_name, p.starts_on DESC;
$$;
REVOKE ALL ON FUNCTION secpal.personal_employments(bytea, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_employments(bytea, uuid, text) TO secpal_runtime;
