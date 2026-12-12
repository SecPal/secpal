-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.guard_route ADD COLUMN revision uuid NOT NULL DEFAULT gen_random_uuid();

CREATE FUNCTION secpal.guard_route_revision()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.primary_membership, NEW.alternate_membership) IS DISTINCT FROM (OLD.primary_membership, OLD.alternate_membership) THEN
        NEW.revision := gen_random_uuid();
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.guard_route_revision() FROM PUBLIC;
CREATE TRIGGER guard_route_revision BEFORE UPDATE ON secpal.guard_route
    FOR EACH ROW EXECUTE FUNCTION secpal.guard_route_revision();

-- Share the existing direct named-recipient rule. As an invoker function it
-- retains the caller's table access, including the online tenant context.
CREATE FUNCTION secpal.guard_route_candidates(organization uuid, site uuid, at_time timestamptz, business_on date)
RETURNS TABLE (membership_id uuid, name text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.id, u.display_name
    FROM secpal.tenant_membership m
    JOIN secpal.tenant t ON t.id = m.tenant_id AND t.authority_epoch = m.tenant_epoch
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    WHERE m.tenant_id = organization AND m.state = 'active' AND u.state = 'active'
        AND EXISTS (SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r
            ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
            WHERE a.tenant_id = m.tenant_id AND a.scope_tenant_id = m.tenant_id AND a.membership_id = m.id
            AND a.tenant_epoch = m.tenant_epoch AND a.identity_epoch = u.authority_epoch AND a.site_id = site
            AND a.revoked_at IS NULL AND a.valid_from <= at_time AND (a.valid_until IS NULL OR a.valid_until > at_time)
            AND secpal.employment_assignment_active(a, business_on) AND (r.permissions & 4295229440::bigint) = 4295229440::bigint)
    ORDER BY u.display_name, m.id
$$;
REVOKE ALL ON FUNCTION secpal.guard_route_candidates(uuid, uuid, timestamptz, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_route_candidates(uuid, uuid, timestamptz, date) TO secpal_runtime;

CREATE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea, confidential boolean)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH site AS (
        SELECT approved.*, secpal.business_date(approved.business_zone, approved.issued_at) AS business_on,
            CASE WHEN confidential THEN 2198077440::bigint ELSE 50593792::bigint END AS permissions_mask
        FROM secpal.work_offline_site(origin, certificate_digest) approved
    ), active AS (
        SELECT u.account_id, m.id AS membership_id, u.authority_epoch, site.expires_at,
            -- ReadSites, ReadGuardLog, CreateGuardEntry, and opt-in CreateConfidentialGuardEntry.
            bit_or(r.permissions) & site.permissions_mask AS permissions,
            min(least(a.valid_until, employment.ends_before::timestamp AT TIME ZONE site.business_zone,
                CASE WHEN a.establishment_id IS NOT NULL THEN
                    least(boundary.ends_before, placement.ends_before)::timestamp AT TIME ZONE site.business_zone END)) AS next_end,
            encode(sha256(convert_to(string_agg(
                jsonb_build_array(u.generation, extract(epoch FROM u.sign_in_since),
                    a.id, r.permissions & site.permissions_mask, employee.id, employment.id, employment.ends_before,
                    extract(epoch FROM a.valid_until), boundary.starts_on, boundary.ends_before, placement.ends_before)::text,
                ',' ORDER BY a.id), 'UTF8')), 'hex') AS revision
        FROM site
        JOIN secpal.tenant t ON t.id = site.tenant_id
        JOIN secpal.tenant_membership m ON m.tenant_id = t.id AND m.tenant_epoch = t.authority_epoch AND m.state = 'active'
        JOIN secpal.live_user_identity u ON u.account_id = m.account_id AND u.installation_id = site.installation_id
            AND u.state = 'active'
        JOIN secpal.employee_membership employee ON (employee.tenant_id, employee.membership_id) = (t.id, m.id)
            AND employee.unlinked_at IS NULL
        JOIN secpal.employment_period employment ON (employment.tenant_id, employment.employee_id) = (t.id, employee.employee_id)
            AND employment.starts_on <= site.business_on AND (employment.ends_before IS NULL OR employment.ends_before > site.business_on)
        JOIN secpal.tenant_assignment a ON (a.tenant_id, a.membership_id, a.tenant_epoch, a.identity_epoch) =
            (t.id, m.id, t.authority_epoch, u.authority_epoch) AND a.scope_tenant_id = t.id
        JOIN secpal.tenant_role r ON (r.tenant_id, r.id) = (t.id, a.role_id)
        LEFT JOIN secpal.site_establishment boundary ON (boundary.tenant_id, boundary.site_id) = (t.id, site.site_id)
            AND boundary.initial_access_boundary AND boundary.access_withdrawn_at IS NULL
            AND boundary.starts_on <= site.business_on AND (boundary.ends_before IS NULL OR boundary.ends_before > site.business_on)
        LEFT JOIN secpal.employee_placement placement ON (placement.tenant_id, placement.employee_id, placement.establishment_id) =
            (t.id, employee.employee_id, a.establishment_id)
            AND placement.starts_on <= site.business_on AND (placement.ends_before IS NULL OR placement.ends_before > site.business_on)
        WHERE (r.permissions & site.permissions_mask) <> 0 AND a.revoked_at IS NULL AND a.valid_from <= site.issued_at
            AND (a.valid_until IS NULL OR a.valid_until > site.issued_at)
            AND (a.site_id = site.site_id OR (a.site_id IS NULL AND
                (a.establishment_id IS NULL OR a.establishment_id = boundary.establishment_id)))
            AND secpal.employment_assignment_active(a, site.business_on)
        GROUP BY u.account_id, m.id, u.authority_epoch, site.expires_at, site.permissions_mask
    )
    SELECT active.account_id, active.membership_id, active.authority_epoch, c.id, c.public_key,
        active.permissions, least(active.expires_at, active.next_end), active.revision
    FROM active JOIN secpal.identity_credential c ON c.account_id = active.account_id
    JOIN secpal.active_identity_credential ordinary ON (ordinary.account_id, ordinary.id) = (c.account_id, c.id) AND ordinary.ordinary
    WHERE (active.permissions & 262144) <> 0 AND (active.permissions & 50331648) <> 0
        AND c.account_kind = 'user' AND NOT c.backup_eligible AND c.revoked_at IS NULL
    ORDER BY active.membership_id, c.id;
$$;

-- Ordinary grant masks and authority revisions remain unchanged.
CREATE OR REPLACE FUNCTION secpal.work_offline_people(origin text, certificate_digest bytea)
RETURNS TABLE (account_id uuid, membership_id uuid, identity_epoch uuid, credential_id bytea, public_key bytea,
    permissions bigint, expires_at timestamptz, authority_revision text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.work_offline_people(origin, certificate_digest, false);
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_people(text, bytea, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_people(text, bytea, boolean) TO secpal_runtime;

CREATE FUNCTION secpal.work_offline_confidential_routes()
RETURNS TABLE (tenant_id uuid, site_id uuid, revision uuid, route text, recipient uuid, name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH endpoint AS (
        SELECT current_setting('secpal.offline_origin', true) AS origin,
            CASE WHEN current_setting('secpal.offline_certificate', true) ~ '^[0-9a-f]{64}$'
                THEN decode(current_setting('secpal.offline_certificate', true), 'hex') END AS certificate
    )
    SELECT s.tenant_id, s.site_id, r.revision, choice.route, choice.recipient, candidate.name
    FROM endpoint
    JOIN LATERAL secpal.work_offline_site(endpoint.origin, endpoint.certificate) s ON true
    JOIN secpal.work_offline_context() c ON (c.tenant_id, c.site_id) = (s.tenant_id, s.site_id)
    JOIN secpal.guard_route r ON (r.tenant_id, r.site_id) = (s.tenant_id, s.site_id)
    CROSS JOIN LATERAL (VALUES ('primary', r.primary_membership), ('alternate', r.alternate_membership)) choice(route, recipient)
    JOIN LATERAL secpal.guard_route_candidates(s.tenant_id, s.site_id, s.issued_at,
        secpal.business_date(s.business_zone, s.issued_at)) candidate ON candidate.membership_id = choice.recipient
    WHERE EXISTS (
        SELECT FROM secpal.work_offline_people(endpoint.origin, endpoint.certificate, true) author
        WHERE (author.permissions & 2181038080::bigint) = 2181038080::bigint
            AND (c.membership_id IS NULL OR author.membership_id = c.membership_id)
            AND author.membership_id <> choice.recipient);
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_confidential_routes() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_confidential_routes() TO secpal_runtime;

CREATE FUNCTION secpal.work_offline_confidential_target(organization uuid, site uuid, author text, recipient uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT recipient IS NOT NULL AND EXISTS (
        SELECT FROM secpal.work_offline_context() c
        JOIN secpal.work_offline_confidential_routes() r USING (tenant_id, site_id)
        WHERE (c.tenant_id, c.site_id, c.membership_id::text, r.recipient) = (organization, site, author, $4)
            AND r.revision::text = current_setting('secpal.offline_route_revision', true)
            AND r.route = current_setting('secpal.offline_route', true));
$$;
REVOKE ALL ON FUNCTION secpal.work_offline_confidential_target(uuid, uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.work_offline_confidential_target(uuid, uuid, text, uuid) TO secpal_runtime;

-- Confidential capture has insert-only rights. Reads retain the online
-- named-recipient policies; the ordinary custody lease never applies.
CREATE POLICY guard_entry_offline_confidential ON secpal.guard_entry FOR INSERT TO secpal_runtime WITH CHECK (
    matter_id IS NULL AND offline_review IS NULL
    AND secpal.work_offline_confidential_target(tenant_id, site_id, creator_membership::text, recipient_membership));

CREATE POLICY guard_evidence_offline_confidential ON secpal.guard_evidence FOR INSERT TO secpal_runtime WITH CHECK (
    position = 1 AND kind = 'recorded' AND document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4')
    AND document->24->'confidentialRoute'->>'revision' = current_setting('secpal.offline_route_revision', true)
    AND document->24->'confidentialRoute'->>'route' = current_setting('secpal.offline_route', true)
    AND secpal.work_offline_confidential_target(tenant_id, site_id, document->>9, recipient_membership));

CREATE OR REPLACE FUNCTION secpal.guard_assert_evidence_recipient()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM secpal.guard_entry e WHERE
        (e.tenant_id, e.site_id, e.id) = (NEW.tenant_id, NEW.site_id, NEW.entry_id)
        AND e.recipient_membership IS NOT DISTINCT FROM NEW.recipient_membership
        AND (e.recipient_membership IS NULL OR e.recipient_membership = (SELECT secpal.guard_membership())
            OR NEW.position = 1 AND (e.creator_membership = (SELECT secpal.guard_membership())
                OR secpal.work_offline_confidential_target(e.tenant_id, e.site_id, e.creator_membership::text, e.recipient_membership))))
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
CREATE OR REPLACE FUNCTION secpal.guard_offline_receipt(request uuid)
RETURNS TABLE (site_id uuid, entry_id uuid, event_id uuid, nonce bytea, fingerprint bytea, review text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.site_id, r.entry_id, r.event_id, r.nonce, r.fingerprint, e.offline_review
    FROM secpal.work_offline_custody() c
    JOIN secpal.guard_request r ON (r.tenant_id, r.site_id, r.membership_id) = (c.tenant_id, c.site_id, c.membership_id)
    JOIN secpal.guard_entry e ON (e.tenant_id, e.site_id, e.id) = (r.tenant_id, r.site_id, r.entry_id)
    JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
    WHERE r.request_id = request AND r.event_id = first.id AND first.document->>10 = c.endpoint_id::text
        AND (e.recipient_membership IS NULL OR secpal.work_offline_confidential_target(
            e.tenant_id, e.site_id, e.creator_membership::text, e.recipient_membership))
        AND first.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4');
$$;

CREATE OR REPLACE FUNCTION secpal.guard_attachment_matches(e secpal.guard_evidence)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF e.document->>0 IN ('secpal-guard-evidence-v3', 'secpal-guard-evidence-v4') THEN
        IF e.kind <> 'recorded' OR e.position <> 1
            OR e.document->>11 IS DISTINCT FROM 'android-work-offline'
            OR jsonb_typeof(e.document->24) IS DISTINCT FROM 'object'
            OR (e.recipient_membership IS NOT NULL) IS DISTINCT FROM (e.document->24 ? 'confidentialRoute')
            OR (e.recipient_membership IS NOT NULL AND (
                e.document->24->'confidentialRoute'->>'recipient' IS DISTINCT FROM e.recipient_membership::text
                OR e.document->24->'confidentialRoute'->>'route' IS NULL
                OR e.document->24->'confidentialRoute'->>'route' NOT IN ('primary', 'alternate')
                OR e.document->24->'confidentialRoute'->>'revision' IS NULL
                OR e.document->24 ? 'withholdingReason' OR e.document->24 ? 'custody'))
        THEN RETURN false; END IF;
        IF e.document->>0 = 'secpal-guard-evidence-v3' THEN
            RETURN jsonb_array_length(e.document) = 25 AND NOT EXISTS (SELECT FROM secpal.guard_attachment a
                WHERE (a.tenant_id, a.site_id, a.entry_id, a.event_id) = (e.tenant_id, e.site_id, e.entry_id, e.id));
        END IF;
        IF jsonb_array_length(e.document) <> 26 THEN RETURN false; END IF;
        -- Reuse the deferred one-to-one catalog and byte-length checks for
        -- online originals on the attachment portion of the offline event.
        e.document := jsonb_set(e.document - 24, '{0}', '"secpal-guard-evidence-v2"'::jsonb);
    END IF;
    RETURN secpal.guard_attachment_matches_online(e);
END;
$$;

CREATE OR REPLACE FUNCTION secpal.guard_offline_attachment_append(organization uuid, site uuid, entry uuid, event uuid, original uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM secpal.work_offline_custody() c
        JOIN secpal.guard_evidence e ON (e.tenant_id, e.site_id) = (c.tenant_id, c.site_id)
        WHERE (e.tenant_id, e.site_id, e.entry_id, e.id) = (organization, site, entry, event)
            AND e.position = 1 AND e.kind = 'recorded' AND (e.recipient_membership IS NULL OR secpal.work_offline_confidential_target(
                e.tenant_id, e.site_id, c.membership_id::text, e.recipient_membership))
            AND e.document->>0 = 'secpal-guard-evidence-v4'
            AND e.document->>9 = c.membership_id::text AND e.document->>10 = c.endpoint_id::text
            AND (e.document->25) @> jsonb_build_array(jsonb_build_object('id', original::text)));
$$;
