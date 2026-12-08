-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Only the isolated PostgreSQL suite inserts synthetic evidence directly.
DO $$
DECLARE
    native_candidate record;
    endpoint uuid;
    second_endpoint uuid;
    other_tenant uuid;
    first_key bytea := sha256('work test key'::bytea);
    second_key bytea := sha256('other work test key'::bytea);
BEGIN
    SELECT s.hash, s.process_id, s.origin, s.account_id, m.id AS member, m.tenant_id, m.installation_id
    INTO STRICT native_candidate
    FROM secpal.live_user_session s
    JOIN secpal.tenant_membership m ON m.account_id = s.account_id AND m.state = 'active'
    JOIN secpal.tenant t ON (t.id, t.authority_epoch) = (m.tenant_id, m.tenant_epoch)
    JOIN secpal.tenant_continuity l ON l.tenant_id = t.id
    ORDER BY s.expires_at DESC LIMIT 1;

    IF secpal.register_work_endpoint(native_candidate.installation_id, 'https://other.invalid', first_key, first_key,
        first_key, 1, first_key, 170000, 202612, 20261201, 20261201, ARRAY['1','2','3'],
        statement_timestamp() + interval '1 day', 'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT',
        'GENERATED', 'VERIFIED', true) IS NOT NULL
    THEN RAISE EXCEPTION 'Cross-installation endpoint enrollment succeeded'; END IF;

    endpoint := secpal.register_work_endpoint(native_candidate.installation_id, native_candidate.origin, first_key, first_key,
        first_key, 1, first_key, 170000, 202612, 20261201, 20261201, ARRAY['1','2','3'],
        statement_timestamp() + interval '1 day', 'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT',
        'GENERATED', 'VERIFIED', true);
    second_endpoint := secpal.register_work_endpoint(native_candidate.installation_id, native_candidate.origin, second_key, second_key,
        second_key, 1, second_key, 170000, 202612, 20261201, 20261201, ARRAY['1','2','3'],
        statement_timestamp() + interval '1 day', 'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT',
        'GENERATED', 'VERIFIED', true);
    IF endpoint IS NULL OR second_endpoint IS NULL THEN RAISE EXCEPTION 'Endpoint registration failed'; END IF;

    IF secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin,
        endpoint, native_candidate.member)
    THEN RAISE EXCEPTION 'Attestation alone created WORK authority'; END IF;
    IF secpal.change_work_endpoint_approval(native_candidate.hash, native_candidate.process_id, native_candidate.origin,
        endpoint, native_candidate.member, first_key, 'approved', true)
    THEN RAISE EXCEPTION 'Ordinary membership could bootstrap endpoint approval'; END IF;

    IF secpal.revoke_work_endpoint(native_candidate.hash, native_candidate.process_id, native_candidate.origin, endpoint, first_key)
    THEN RAISE EXCEPTION 'Ordinary membership could revoke an installation endpoint'; END IF;

    SELECT id INTO STRICT other_tenant FROM secpal.tenant WHERE id <> native_candidate.tenant_id;
    BEGIN
        INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
        VALUES (native_candidate.installation_id, other_tenant, native_candidate.member, endpoint, 'approved', native_candidate.account_id);
        RAISE EXCEPTION 'Endpoint approval accepted a membership from another tenant';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;

    INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
    VALUES (native_candidate.installation_id, native_candidate.tenant_id, native_candidate.member, endpoint, 'approved', native_candidate.account_id),
        (native_candidate.installation_id, native_candidate.tenant_id, native_candidate.member, second_endpoint, 'approved', native_candidate.account_id);

    IF NOT secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin,
        endpoint, native_candidate.member)
        OR secpal.work_endpoint_approved(native_candidate.hash, gen_random_uuid(), native_candidate.origin, endpoint, native_candidate.member)
        OR secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, 'https://other.invalid', endpoint, native_candidate.member)
        OR secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin, endpoint, gen_random_uuid())
    THEN RAISE EXCEPTION 'Endpoint authority did not enforce session, installation and membership'; END IF;

    UPDATE secpal.work_endpoint_approval SET state = 'suspended' WHERE endpoint_id = endpoint;
    IF secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin, endpoint, native_candidate.member)
    THEN RAISE EXCEPTION 'Suspended endpoint approval remained live'; END IF;

    UPDATE secpal.work_endpoint_approval SET state = 'revoked' WHERE endpoint_id = endpoint;
    IF secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin, endpoint, native_candidate.member)
        OR NOT secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin, second_endpoint, native_candidate.member)
    THEN RAISE EXCEPTION 'Revocation failed or affected an unrelated endpoint'; END IF;

    UPDATE secpal.work_endpoint SET revoked_at = statement_timestamp(), revoked_by = native_candidate.account_id WHERE id = endpoint;
    IF EXISTS (SELECT 1 FROM secpal.work_endpoint_by_id(native_candidate.origin, endpoint))
        OR NOT EXISTS (SELECT 1 FROM secpal.work_endpoint_by_id(native_candidate.origin, second_endpoint))
    THEN RAISE EXCEPTION 'Endpoint withdrawal failed or affected an unrelated key'; END IF;

    UPDATE secpal.tenant_membership SET state = 'suspended' WHERE id = native_candidate.member;
    IF secpal.work_endpoint_approved(native_candidate.hash, native_candidate.process_id, native_candidate.origin, second_endpoint, native_candidate.member)
    THEN RAISE EXCEPTION 'An inactive membership retained WORK authority'; END IF;
    UPDATE secpal.tenant_membership SET state = 'active' WHERE id = native_candidate.member;

    INSERT INTO secpal.work_oauth_code_use (hash, expires_at) VALUES (first_key, statement_timestamp() + interval '2 minutes');
    INSERT INTO secpal.work_oauth_code_use (hash, expires_at) VALUES (first_key, statement_timestamp() + interval '2 minutes')
    ON CONFLICT DO NOTHING;
    IF FOUND THEN RAISE EXCEPTION 'Authorization code redemption key was reused'; END IF;
END;
$$;
