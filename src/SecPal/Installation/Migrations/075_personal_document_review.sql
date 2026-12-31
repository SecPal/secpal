-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Separate from the immutable request and raster identity. A brief loss of
-- personal authority must survive a regrant, even between two reads.
ALTER TABLE secpal.personal_document_request ADD COLUMN review_epoch uuid NOT NULL DEFAULT gen_random_uuid();

CREATE FUNCTION secpal.invalidate_document_reviews() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME = 'employment_period' THEN
        UPDATE secpal.personal_document_request SET review_epoch = gen_random_uuid()
        WHERE tenant_id = OLD.tenant_id AND period_id = OLD.id;
    ELSIF TG_TABLE_NAME = 'tenant_membership' THEN
        UPDATE secpal.personal_document_request SET review_epoch = gen_random_uuid()
        WHERE tenant_id = OLD.tenant_id AND membership_id = OLD.id;
    ELSE
        UPDATE secpal.personal_document_request SET review_epoch = gen_random_uuid()
        WHERE tenant_id = OLD.id;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION secpal.invalidate_document_reviews() FROM PUBLIC;

CREATE TRIGGER invalidate_document_reviews AFTER UPDATE ON secpal.employment_period
    FOR EACH ROW WHEN ((OLD.personal_access, OLD.personal_access_epoch, OLD.starts_on, OLD.ends_before)
        IS DISTINCT FROM (NEW.personal_access, NEW.personal_access_epoch, NEW.starts_on, NEW.ends_before))
    EXECUTE FUNCTION secpal.invalidate_document_reviews();
CREATE TRIGGER invalidate_document_reviews AFTER UPDATE ON secpal.tenant_membership
    FOR EACH ROW WHEN ((OLD.state, OLD.tenant_epoch) IS DISTINCT FROM (NEW.state, NEW.tenant_epoch))
    EXECUTE FUNCTION secpal.invalidate_document_reviews();
CREATE TRIGGER invalidate_document_reviews AFTER UPDATE ON secpal.tenant
    FOR EACH ROW WHEN ((OLD.authority_epoch, OLD.legal_name, OLD.business_time_zone)
        IS DISTINCT FROM (NEW.authority_epoch, NEW.legal_name, NEW.business_time_zone))
    EXECUTE FUNCTION secpal.invalidate_document_reviews();

CREATE FUNCTION secpal.personal_document_authority(session_key bytea, process uuid, site text,
    owner_id uuid, requested uuid)
RETURNS TABLE (tenant_id uuid, link_id uuid, period_id uuid, delete_at timestamptz, employer text, review_epoch uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT a.tenant_id, a.link_id, a.period_id, a.delete_at, a.employer, r.review_epoch
    FROM secpal.personal_document_requests(session_key, process, site, owner_id, requested) a
    JOIN secpal.personal_document_request r ON r.id = a.id
    WHERE a.id = requested;
$$;
REVOKE ALL ON FUNCTION secpal.personal_document_authority(bytea, uuid, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.personal_document_authority(bytea, uuid, text, uuid, uuid) TO secpal_runtime;
