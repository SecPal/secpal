-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Same canonical UTF-8 string framing as GuardIntegrity.RequestFingerprint.
-- Independent custody needs the salted commitment, never the personal text,
-- signing assertion, photographs or the opening nonce.
CREATE FUNCTION secpal.duty_leaf(salt bytea, body text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $$
    SELECT sha256(convert_to('SecPal guard request v1','UTF8') || decode('00','hex') || salt
        || decode('03','hex') || int4send(octet_length(convert_to(body,'UTF8'))) || convert_to(body,'UTF8'))
$$;
REVOKE ALL ON FUNCTION secpal.duty_leaf(bytea,text) FROM PUBLIC;

ALTER FUNCTION secpal.guard_custody_snapshot(uuid) RENAME TO guard_logbook_snapshot;
REVOKE ALL ON FUNCTION secpal.guard_logbook_snapshot(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_custody_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.guard_logbook_snapshot(organization) || jsonb_build_object('duty',coalesce((
        SELECT jsonb_agg(jsonb_build_object(
            'tenant',d.tenant_id,'site',d.site_id,'id',d.id,'position',d.position::text,
            'predecessor',encode(d.predecessor,'hex'),'checkpoint',encode(d.checkpoint,'hex'),
            'leaf',encode(secpal.duty_leaf(d.nonce,d.document),'hex'),
            'bound',(d.tenant_id::text,d.site_id::text,d.id::text,d.membership_id::text,d.kind)=
                (v.body->>'tenant',v.body->>'site',v.body->>'id',v.body->>'membership',v.body->'statement'->>'decision')
                AND (d.book_id::text IS NOT DISTINCT FROM v.body->'statement'->>'book')
                AND v.body->>'format'='secpal-duty-v1' AND v.body->'statement'->'confirmed'='true'::jsonb,
            'browser',v.body->'endpoint'='null'::jsonb AND NOT v.body ? 'capture')
            ORDER BY d.site_id,d.position)
        FROM secpal.duty_event d CROSS JOIN LATERAL (SELECT d.document::jsonb AS body) v
        WHERE d.tenant_id=organization),'[]'::jsonb))
$$;
REVOKE ALL ON FUNCTION secpal.guard_custody_snapshot(uuid) FROM PUBLIC, secpal_runtime;
GRANT EXECUTE ON FUNCTION secpal.guard_custody_snapshot(uuid) TO secpal_backup;
