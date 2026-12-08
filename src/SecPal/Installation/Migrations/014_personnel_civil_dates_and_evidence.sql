-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant ADD COLUMN business_time_zone text NOT NULL DEFAULT 'Europe/Berlin';

-- A zone change can change the effective date of existing authority.
CREATE FUNCTION secpal.guard_business_time_zone() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.business_time_zone IS DISTINCT FROM OLD.business_time_zone THEN
        RAISE EXCEPTION 'The tenant business time zone is fixed after establishment' USING ERRCODE = '23514';
    END IF;
    IF NEW.business_time_zone !~ '^[A-Za-z][A-Za-z0-9._+-]*(/[A-Za-z0-9._+-]+)+$'
        OR NOT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = NEW.business_time_zone) THEN
        RAISE EXCEPTION 'A recognized IANA region is required for the tenant business time zone' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_business_time_zone() FROM PUBLIC;
CREATE TRIGGER guard_business_time_zone BEFORE INSERT OR UPDATE OF business_time_zone ON secpal.tenant
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_business_time_zone();

CREATE FUNCTION secpal.business_date(zone text, instant timestamptz) RETURNS date
LANGUAGE sql STABLE STRICT AS $$
    SELECT (instant AT TIME ZONE zone)::date;
$$;

DROP VIEW secpal.employee_home;
CREATE FUNCTION secpal.employee_home(company uuid, business_on date, employee uuid DEFAULT NULL)
RETURNS TABLE (tenant_id uuid, employee_id uuid, establishment_id uuid)
LANGUAGE sql STABLE AS $$
    SELECT DISTINCT ON (p.tenant_id, p.employee_id) p.tenant_id, p.employee_id, p.establishment_id
    FROM secpal.employee_placement p
    WHERE p.tenant_id = company AND (employee IS NULL OR p.employee_id = employee)
    ORDER BY p.tenant_id, p.employee_id, p.starts_on > business_on,
        CASE WHEN p.starts_on <= business_on THEN p.starts_on END DESC NULLS LAST, p.starts_on;
$$;

CREATE FUNCTION secpal.employment_assignment_active(assignment secpal.tenant_assignment, business_on date) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT assignment.employment_period_id IS NULL OR EXISTS (
        SELECT 1 FROM secpal.employment_period p
        JOIN secpal.employee_membership link ON (link.tenant_id, link.id, link.employee_id, link.membership_id) =
            (assignment.tenant_id, assignment.employment_link_id, p.employee_id, assignment.membership_id)
        WHERE (p.tenant_id, p.id, p.employee_id) =
            (assignment.tenant_id, assignment.employment_period_id, assignment.employment_employee_id)
            AND link.unlinked_at IS NULL AND p.starts_on <= business_on
            AND (p.ends_before IS NULL OR business_on < p.ends_before)
            AND (assignment.establishment_id IS NULL OR EXISTS (
                SELECT 1 FROM secpal.employee_placement placement
                WHERE (placement.tenant_id, placement.employee_id, placement.establishment_id) =
                    (p.tenant_id, p.employee_id, assignment.establishment_id)
                    AND placement.starts_on <= business_on
                    AND (placement.ends_before IS NULL OR business_on < placement.ends_before)
            ))
    );
$$;

CREATE FUNCTION secpal.personal_employment_visible(starts_on date, access_ends_before date, business_on date)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT starts_on <= business_on AND (access_ends_before IS NULL OR business_on < access_ends_before);
$$;

CREATE FUNCTION secpal.qualification_valid_through(ends_on date, business_on date)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT ends_on IS NULL OR business_on <= ends_on;
$$;

REVOKE ALL ON FUNCTION secpal.business_date(text, timestamptz), secpal.employee_home(uuid, date, uuid),
    secpal.employment_assignment_active(secpal.tenant_assignment, date),
    secpal.personal_employment_visible(date, date, date), secpal.qualification_valid_through(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.business_date(text, timestamptz), secpal.employee_home(uuid, date, uuid),
    secpal.employment_assignment_active(secpal.tenant_assignment, date),
    secpal.qualification_valid_through(date, date) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.personal_employments(session_key bytea, process uuid, site text)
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
        AND link.unlinked_at IS NULL AND p.personal_access_epoch = t.authority_epoch AND p.personal_access
        AND secpal.personal_employment_visible(p.starts_on, access.ends_before,
            secpal.business_date(t.business_time_zone, statement_timestamp()))
    ORDER BY t.legal_name, p.starts_on DESC;
$$;

ALTER TABLE secpal.employee_qualification ADD COLUMN evidence_version uuid NOT NULL DEFAULT gen_random_uuid();

CREATE FUNCTION secpal.advance_qualification_evidence_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.evidence_version := gen_random_uuid();
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.advance_qualification_evidence_version() FROM PUBLIC;
CREATE TRIGGER advance_qualification_evidence_version
    BEFORE UPDATE OF title, issuer, evidence_reference, attained_on, valid_through ON secpal.employee_qualification
    FOR EACH ROW WHEN ((OLD.title, OLD.issuer, OLD.evidence_reference, OLD.attained_on, OLD.valid_through)
        IS DISTINCT FROM (NEW.title, NEW.issuer, NEW.evidence_reference, NEW.attained_on, NEW.valid_through))
    EXECUTE FUNCTION secpal.advance_qualification_evidence_version();
