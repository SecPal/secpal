-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Reuse the sealed transfer eligibility checks for pre-body admission. Only
-- private_upload() with its exact case context may expose a transfer to runtime.
CREATE FUNCTION secpal.eligible_private_uploads(cert bytea)
RETURNS SETOF secpal.guard_private_transfer LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.guard_private_transfer p
    JOIN secpal.work_endpoint d ON d.id=p.endpoint_id
    JOIN secpal.tenant t ON t.id=p.tenant_id AND t.installation_id=d.installation_id AND t.authority_epoch=p.epoch
    WHERE d.certificate_hash=cert
        AND p.approved+interval '15 minutes'>statement_timestamp()
        AND secpal.private_independent(p.tenant_id,p.reviewer,p.author,p.recipient)
        AND p.revision=secpal.private_revision(p.tenant_id,p.site_id,p.reviewer)
        AND secpal.guard_custody_authority(t.id)->>'authority'=p.admission::text
$$;
REVOKE ALL ON FUNCTION secpal.eligible_private_uploads(bytea) FROM PUBLIC, secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.private_upload()
RETURNS SETOF secpal.guard_private_transfer LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.* FROM secpal.eligible_private_uploads(
        CASE WHEN current_setting('secpal.offline_certificate',true) ~ '^[0-9a-f]{64}$'
            THEN decode(current_setting('secpal.offline_certificate',true),'hex') END) p
    WHERE p.id::text=current_setting('secpal.private_approval',true)
$$;

-- An upload window confers no operational authority. Recheck the exact case,
-- site, actor and signed original at submission under the existing tenant lock.
CREATE FUNCTION secpal.guard_recovery_endpoint(origin text, cert bytea)
RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT d.id FROM secpal.work_endpoint d
    JOIN secpal.live_installation_identity live ON live.id=d.installation_id AND live.origin=$1
    WHERE d.certificate_hash=cert AND NOT pg_is_in_recovery() AND (
        EXISTS (SELECT FROM secpal.guard_offline_custody_approval a
            CROSS JOIN LATERAL secpal.guard_offline_recovery($1,cert,a.tenant_id,a.site_id) r
            WHERE a.endpoint_id=d.id AND r.endpoint_id=d.id)
        OR EXISTS (SELECT FROM secpal.eligible_private_uploads(cert) p WHERE p.endpoint_id=d.id))
$$;
REVOKE ALL ON FUNCTION secpal.guard_recovery_endpoint(text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_recovery_endpoint(text,bytea) TO secpal_runtime;
