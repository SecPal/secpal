-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.site_establishment
    ADD COLUMN access_withdrawn_at timestamptz,
    ADD COLUMN access_withdrawn_by uuid,
    ADD CONSTRAINT site_establishment_access_withdrawal CHECK (
        (access_withdrawn_at IS NULL AND access_withdrawn_by IS NULL) OR
        (initial_access_boundary AND access_withdrawn_at IS NOT NULL AND access_withdrawn_by IS NOT NULL)),
    ADD FOREIGN KEY (tenant_id, access_withdrawn_by) REFERENCES secpal.tenant_membership (tenant_id, id);

CREATE FUNCTION secpal.keep_site_access_withdrawal()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.access_withdrawn_at IS NOT NULL
        AND (NEW.access_withdrawn_at, NEW.access_withdrawn_by) IS DISTINCT FROM
            (OLD.access_withdrawn_at, OLD.access_withdrawn_by) THEN
        RAISE EXCEPTION 'A recorded site access withdrawal cannot be changed' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.keep_site_access_withdrawal() FROM PUBLIC;
CREATE TRIGGER keep_site_access_withdrawal BEFORE UPDATE OF access_withdrawn_at, access_withdrawn_by
    ON secpal.site_establishment FOR EACH ROW EXECUTE FUNCTION secpal.keep_site_access_withdrawal();
GRANT UPDATE (access_withdrawn_at, access_withdrawn_by) ON secpal.site_establishment TO secpal_runtime;
