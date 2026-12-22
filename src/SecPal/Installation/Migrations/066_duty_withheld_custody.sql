-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Withheld originals have no position in the accepted site chain. Preserve
-- the protected archive, any sealed photos and the later review independently.
-- Backup custody needs only opaque commitments. Never export the book, author,
-- original request, payload or review text with this projection.
ALTER FUNCTION secpal.guard_custody_snapshot(uuid) RENAME TO duty_receipt_snapshot;
REVOKE ALL ON FUNCTION secpal.duty_receipt_snapshot(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_custody_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT secpal.duty_receipt_snapshot(organization) || jsonb_build_object('dutyHeld',coalesce((
        SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
            'binding',encode(sha256(uuid_send(c.tenant_id)||uuid_send(c.site_id)||
                uuid_send(c.membership_id)||uuid_send(c.request_id)),'hex'),
            'capture',encode(sha256(uuid_send(c.endpoint_id)||timestamptz_send(c.received)||
                c.payload_digest||sha256(convert_to(c.evidence,'UTF8'))),'hex'),
            'photos',(
                SELECT encode(sha256(string_agg(sha256(uuid_send(p.id)||
                    sha256(convert_to(p.original::text,'UTF8'))||sha256(p.wrapped_key)||sha256(p.ciphertext)),
                    ''::bytea ORDER BY p.id)),'hex')
                FROM secpal.duty_photo p WHERE (p.tenant_id,p.site_id,p.membership_id,p.held_request)=
                    (c.tenant_id,c.site_id,c.membership_id,c.request_id)),
            'review',encode(sha256(uuid_send(r.membership_id)||uuid_send(r.request_id)||
                timestamptz_send(r.recorded)||sha256(convert_to(r.proof,'UTF8'))),'hex')
        )) ORDER BY c.site_id,c.membership_id,c.request_id)
        FROM secpal.duty_capture c LEFT JOIN secpal.duty_review r ON
            (r.tenant_id,r.site_id,r.author,r.original)=(c.tenant_id,c.site_id,c.membership_id,c.request_id)
        WHERE c.tenant_id=organization AND c.declaration IS NULL
    ),'[]'::jsonb))
$$;
REVOKE ALL ON FUNCTION secpal.guard_custody_snapshot(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_custody_snapshot(uuid) TO secpal_backup;
