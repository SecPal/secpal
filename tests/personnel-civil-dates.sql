-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SET LOCAL TIME ZONE 'America/Los_Angeles';

DO $$
DECLARE
    installation uuid;
    company uuid;
    company_epoch uuid;
    account uuid;
    identity_epoch uuid;
    member uuid;
    role_id uuid;
    first_unit uuid;
    next_unit uuid;
    employee uuid;
    employee_key bigint;
    period_id uuid;
    employment_grant secpal.tenant_assignment;
    zone text;
    boundary record;
    first_day date;
    move_day date;
    end_day date;
    expiry_day date;
BEGIN
    SELECT id INTO STRICT installation FROM secpal.installation;
    INSERT INTO secpal.tenant (installation_id, legal_name, legal_form, street, postal_code, city, country)
    VALUES (installation, 'Synthetic Civil Dates', 'GmbH', 'Teststraße 1', '10115', 'Berlin', 'DE')
    RETURNING id, authority_epoch, business_time_zone INTO company, company_epoch, zone;
    IF zone <> 'Europe/Berlin' THEN RAISE EXCEPTION 'German business time zone default failed'; END IF;

    BEGIN
        UPDATE secpal.tenant SET business_time_zone = 'America/New_York' WHERE id = company;
        RAISE EXCEPTION 'An established tenant time zone changed';
    EXCEPTION WHEN check_violation THEN NULL;
    END;

    INSERT INTO secpal.identity_account (id, kind, activated_at)
    VALUES (gen_random_uuid(), 'user', statement_timestamp()) RETURNING id INTO account;
    INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
    VALUES (account, installation, 'Synthetic civil dates', 'active') RETURNING authority_epoch INTO identity_epoch;
    INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
    VALUES (installation, company, account, company_epoch) RETURNING id INTO member;
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
    VALUES (company, 'Synthetic personnel reader', 128) RETURNING id INTO role_id;
    SELECT id INTO STRICT first_unit FROM secpal.establishment WHERE tenant_id = company AND is_default;
    INSERT INTO secpal.establishment (tenant_id, name)
    VALUES (company, 'Destination') RETURNING id INTO next_unit;
    INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
    VALUES (company, 'CIVIL', 'Synthetic', 'Boundary') RETURNING id, range_key INTO employee, employee_key;
    INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
    VALUES (company, employee, member, member);

    FOR boundary IN SELECT * FROM (VALUES
        (DATE '2026-01-16', TIMESTAMPTZ '2026-01-15 23:00:00+00'),
        (DATE '2026-07-16', TIMESTAMPTZ '2026-07-15 22:00:00+00')
    ) AS cases(expected_date, midnight) LOOP
        first_day := boundary.expected_date;
        move_day := first_day + 1;
        end_day := first_day + 2;
        expiry_day := first_day + 3;
        INSERT INTO secpal.employee_placement (tenant_id, employee_id, employee_key, establishment_id, starts_on, ends_before)
        VALUES (company, employee, employee_key, first_unit, first_day - 1, move_day),
            (company, employee, employee_key, next_unit, move_day, end_day + 1);
        INSERT INTO secpal.employment_period (tenant_id, employee_id, employee_key, starts_on, ends_before)
        VALUES (company, employee, employee_key, first_day, end_day) RETURNING id INTO period_id;
        INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch,
            tenant_epoch, valid_from, establishment_id, employment_employee_id, employment_period_id, employment_link_id)
        SELECT company, member, role_id, company, identity_epoch, company_epoch, boundary.midnight - interval '24 hours',
            first_unit, employee, period_id, id FROM secpal.employee_membership WHERE tenant_id = company
        RETURNING * INTO employment_grant;

        IF secpal.business_date(zone, boundary.midnight - interval '1 second') IS DISTINCT FROM first_day - 1
            OR secpal.business_date(zone, boundary.midnight) IS DISTINCT FROM first_day
            OR secpal.employment_assignment_active(employment_grant,
                secpal.business_date(zone, boundary.midnight - interval '1 second')) IS DISTINCT FROM false
            OR secpal.employment_assignment_active(employment_grant,
                secpal.business_date(zone, boundary.midnight)) IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Civil commencement boundary failed on %', first_day;
        END IF;

        IF (SELECT establishment_id FROM secpal.employee_home(company,
                secpal.business_date(zone, boundary.midnight + interval '24 hours' - interval '1 second'), employee))
                IS DISTINCT FROM first_unit
            OR (SELECT establishment_id FROM secpal.employee_home(company,
                secpal.business_date(zone, boundary.midnight + interval '24 hours'), employee)) IS DISTINCT FROM next_unit
            OR secpal.employment_assignment_active(employment_grant,
                secpal.business_date(zone, boundary.midnight + interval '24 hours')) IS DISTINCT FROM false THEN
            RAISE EXCEPTION 'Civil transfer boundary failed on %', move_day;
        END IF;

        employment_grant.establishment_id := NULL;
        IF secpal.employment_assignment_active(employment_grant,
                secpal.business_date(zone, boundary.midnight + interval '48 hours' - interval '1 second')) IS DISTINCT FROM true
            OR secpal.employment_assignment_active(employment_grant,
                secpal.business_date(zone, boundary.midnight + interval '48 hours')) IS DISTINCT FROM false THEN
            RAISE EXCEPTION 'Civil termination boundary failed on %', end_day;
        END IF;

        IF secpal.personal_employment_visible(first_day, expiry_day,
                secpal.business_date(zone, boundary.midnight - interval '1 second')) IS DISTINCT FROM false
            OR secpal.personal_employment_visible(first_day, expiry_day,
                secpal.business_date(zone, boundary.midnight + interval '72 hours' - interval '1 second')) IS DISTINCT FROM true
            OR secpal.personal_employment_visible(first_day, expiry_day,
                secpal.business_date(zone, boundary.midnight + interval '72 hours')) IS DISTINCT FROM false
            OR secpal.qualification_valid_through(expiry_day - 1,
                secpal.business_date(zone, boundary.midnight + interval '72 hours' - interval '1 second')) IS DISTINCT FROM true
            OR secpal.qualification_valid_through(expiry_day - 1,
                secpal.business_date(zone, boundary.midnight + interval '72 hours')) IS DISTINCT FROM false THEN
            RAISE EXCEPTION 'Civil access expiry or qualification validity boundary failed on %', expiry_day;
        END IF;
    END LOOP;
END;
$$;

ROLLBACK;
