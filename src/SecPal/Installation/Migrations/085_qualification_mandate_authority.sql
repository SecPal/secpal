-- SPDX-FileCopyrightText: 2027 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- 084 did not record past interruptions of the target membership. Even an
-- active membership today cannot establish continuity of an earlier mandate.
-- Require a fresh grant; preserve history and individual document releases.
UPDATE secpal.qualification_mandate SET ended_at = clock_timestamp() WHERE ended_at IS NULL;

-- Membership changes and mandate writes already serialize on the same tenant.
-- Close every scope in the membership transaction, including pending requests.
-- A pause of the user account is not a change of membership.
CREATE FUNCTION secpal.end_membership_qualification_mandates() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE secpal.qualification_mandate m SET ended_at = clock_timestamp()
    WHERE (m.tenant_id, m.member_id) = (NEW.tenant_id, NEW.id) AND m.ended_at IS NULL;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.end_membership_qualification_mandates() FROM PUBLIC;
CREATE TRIGGER end_membership_qualification_mandates AFTER UPDATE OF state ON secpal.tenant_membership
    FOR EACH ROW WHEN (NEW.state <> 'active' AND OLD.state <> NEW.state)
    EXECUTE FUNCTION secpal.end_membership_qualification_mandates();

-- Only resolve the device bound to this exact, still reviewable request.
-- Do not put an endpoint identifier or attestation in the browser contract.
CREATE FUNCTION secpal.qualification_mandate_endpoint(session_key bytea, process uuid, site text, request uuid, digest text)
RETURNS SETOF secpal.work_endpoint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.* FROM secpal.review_qualification_mandate($1,$2,$3,$4,$5) pending
    JOIN secpal.qualification_mandate m ON m.request_id = pending.request_id
    CROSS JOIN LATERAL secpal.work_endpoint_by_id(site, m.endpoint_id) e;
$$;
REVOKE ALL ON FUNCTION secpal.qualification_mandate_endpoint(bytea, uuid, text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.qualification_mandate_endpoint(bytea, uuid, text, uuid, text) TO secpal_runtime;
