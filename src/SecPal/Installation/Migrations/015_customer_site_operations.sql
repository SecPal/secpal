-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.customer (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 40),
    legal_name text NOT NULL CHECK (char_length(legal_name) BETWEEN 1 AND 160),
    trading_name text CHECK (char_length(trading_name) BETWEEN 1 AND 160),
    street text NOT NULL CHECK (char_length(street) BETWEEN 1 AND 160),
    postal_code text NOT NULL CHECK (char_length(postal_code) BETWEEN 1 AND 24),
    city text NOT NULL CHECK (char_length(city) BETWEEN 1 AND 120),
    country text NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
    contact_name text CHECK (char_length(contact_name) BETWEEN 1 AND 120),
    email text CHECK (char_length(email) BETWEEN 1 AND 254),
    phone text CHECK (char_length(phone) BETWEEN 1 AND 40),
    deactivated_at timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.customer (tenant_id, lower(reference));

CREATE TABLE secpal.customer_site (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    range_key bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    customer_id uuid NOT NULL,
    reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 40),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
    location text CHECK (char_length(location) BETWEEN 1 AND 120),
    street text NOT NULL CHECK (char_length(street) BETWEEN 1 AND 160),
    postal_code text NOT NULL CHECK (char_length(postal_code) BETWEEN 1 AND 24),
    city text NOT NULL CHECK (char_length(city) BETWEEN 1 AND 120),
    country text NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
    deactivated_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, id, range_key),
    FOREIGN KEY (tenant_id, customer_id) REFERENCES secpal.customer (tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.customer_site (tenant_id, lower(reference));
CREATE INDEX ON secpal.customer_site (tenant_id, customer_id);

CREATE TABLE secpal.operational_activity (
    tenant_id uuid NOT NULL REFERENCES secpal.tenant (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 40),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    description text CHECK (char_length(description) BETWEEN 1 AND 400),
    deactivated_at timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.operational_activity (tenant_id, lower(reference));

CREATE TABLE secpal.site_activity (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    site_id uuid NOT NULL,
    activity_id uuid NOT NULL,
    enabled_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    disabled_at timestamptz CHECK (disabled_at >= enabled_at),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site (tenant_id, id),
    FOREIGN KEY (tenant_id, activity_id) REFERENCES secpal.operational_activity (tenant_id, id)
);
CREATE UNIQUE INDEX ON secpal.site_activity (tenant_id, site_id, activity_id) WHERE disabled_at IS NULL;
CREATE INDEX ON secpal.site_activity (tenant_id, site_id);

CREATE TABLE secpal.site_establishment (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    site_key bigint NOT NULL,
    establishment_id uuid NOT NULL,
    starts_on date NOT NULL CHECK (isfinite(starts_on)),
    ends_before date CHECK (isfinite(ends_before) AND ends_before > starts_on),
    initial_access_boundary boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, site_id, starts_on),
    FOREIGN KEY (tenant_id, site_id, site_key) REFERENCES secpal.customer_site (tenant_id, id, range_key),
    FOREIGN KEY (tenant_id, establishment_id) REFERENCES secpal.establishment (tenant_id, id),
    EXCLUDE USING gist (int8range(site_key, site_key, '[]') WITH &&, daterange(starts_on, ends_before) WITH &&)
);
CREATE UNIQUE INDEX ON secpal.site_establishment (tenant_id, site_id) WHERE initial_access_boundary;

CREATE TABLE secpal.site_responsibility (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    site_key bigint NOT NULL,
    membership_id uuid NOT NULL,
    starts_on date NOT NULL CHECK (isfinite(starts_on)),
    ends_before date CHECK (isfinite(ends_before) AND ends_before > starts_on),
    PRIMARY KEY (tenant_id, site_id, starts_on),
    FOREIGN KEY (tenant_id, site_id, site_key) REFERENCES secpal.customer_site (tenant_id, id, range_key),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES secpal.tenant_membership (tenant_id, id),
    EXCLUDE USING gist (int8range(site_key, site_key, '[]') WITH &&, daterange(starts_on, ends_before) WITH &&)
);

CREATE TABLE secpal.employee_home_site (
    tenant_id uuid NOT NULL,
    employee_id uuid NOT NULL,
    employee_key bigint NOT NULL,
    site_id uuid NOT NULL,
    starts_on date NOT NULL CHECK (isfinite(starts_on)),
    ends_before date CHECK (isfinite(ends_before) AND ends_before > starts_on),
    PRIMARY KEY (tenant_id, employee_id, starts_on),
    FOREIGN KEY (tenant_id, employee_id, employee_key) REFERENCES secpal.employee (tenant_id, id, range_key),
    FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site (tenant_id, id),
    EXCLUDE USING gist (int8range(employee_key, employee_key, '[]') WITH &&, daterange(starts_on, ends_before) WITH &&)
);

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 16777215);
ALTER TABLE secpal.tenant_assignment
    ADD COLUMN site_id uuid,
    ADD CONSTRAINT tenant_assignment_one_resource_scope CHECK (num_nonnulls(establishment_id, site_id) <= 1),
    ADD FOREIGN KEY (tenant_id, site_id) REFERENCES secpal.customer_site (tenant_id, id);
GRANT INSERT (site_id) ON secpal.tenant_assignment TO secpal_runtime;

DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['customer', 'customer_site', 'operational_activity', 'site_activity',
        'site_establishment', 'site_responsibility', 'employee_home_site'] LOOP
        EXECUTE format('ALTER TABLE secpal.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE secpal.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('CREATE POLICY tenant_migration ON secpal.%I TO secpal_migration USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_backup ON secpal.%I FOR SELECT TO secpal_backup USING (true)', relation);
        EXECUTE format('CREATE POLICY tenant_runtime ON secpal.%I TO secpal_runtime
            USING (tenant_id = (SELECT secpal.tenant_context()))', relation);
        EXECUTE format('GRANT SELECT ON secpal.%I TO secpal_runtime, secpal_backup', relation);
    END LOOP;
END;
$$;

GRANT INSERT (tenant_id, reference, legal_name, trading_name, street, postal_code, city, country, contact_name, email, phone),
    UPDATE (legal_name, trading_name, street, postal_code, city, country, contact_name, email, phone, deactivated_at)
    ON secpal.customer TO secpal_runtime;
GRANT INSERT (tenant_id, customer_id, reference, name, location, street, postal_code, city, country),
    UPDATE (name, location, street, postal_code, city, country, deactivated_at) ON secpal.customer_site TO secpal_runtime;
GRANT SELECT ON SEQUENCE secpal.customer_site_range_key_seq TO secpal_backup;
GRANT INSERT (tenant_id, reference, name, description), UPDATE (name, description, deactivated_at)
    ON secpal.operational_activity TO secpal_runtime;
GRANT INSERT (tenant_id, site_id, activity_id), UPDATE (disabled_at) ON secpal.site_activity TO secpal_runtime;
GRANT INSERT (tenant_id, site_id, site_key, establishment_id, starts_on, initial_access_boundary),
    UPDATE (ends_before) ON secpal.site_establishment TO secpal_runtime;
GRANT INSERT (tenant_id, site_id, site_key, membership_id, starts_on), UPDATE (ends_before)
    ON secpal.site_responsibility TO secpal_runtime;
GRANT INSERT (tenant_id, employee_id, employee_key, site_id, starts_on), UPDATE (ends_before)
    ON secpal.employee_home_site TO secpal_runtime;
