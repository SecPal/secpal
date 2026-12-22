-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Exercise policy and execution against the isolated warehouse. This
-- transaction uses an inert storage row. The browser test separately sends
-- a real JPEG through the normal decoder, encryption and restore checks.
BEGIN;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid;
    site uuid;
    actor uuid;
    root uuid;
    action bytea;
    disposition record;
    current_order uuid;
    appointment bytea;
    result jsonb;
    body text;
BEGIN
    SELECT e.tenant_id,e.site_id,e.membership_id,e.declaration,e.mandate INTO STRICT org,site,actor,root,appointment
    FROM secpal.duty_erasure e JOIN secpal.duty_disposition(e.tenant_id) d
        ON d.original=e.declaration AND d.revision=e.revision AND d.ordered
    WHERE 'declaration'=ANY(d.purposes) ORDER BY e.recorded DESC LIMIT 1;
    DELETE FROM secpal.duty_erasure;
    DELETE FROM secpal.duty_custody_control WHERE revision IS NOT NULL;
    UPDATE secpal.duty_event SET received=statement_timestamp()-interval '5 days',
        document=jsonb_set(document::jsonb,'{photos}','[{}]')::text
    WHERE tenant_id=org AND site_id=site AND id=root RETURNING document INTO STRICT body;
    INSERT INTO secpal.duty_photo(tenant_id,site_id,membership_id,id,declaration,original,wrapped_key,ciphertext)
        SELECT tenant_id,site_id,membership_id,gen_random_uuid(),id,'{}',nonce,fingerprint
        FROM secpal.duty_event WHERE tenant_id=org AND site_id=site AND id=root;
    SELECT * INTO STRICT disposition FROM secpal.duty_disposition(org) WHERE original=root;
    IF disposition.purposes<>ARRAY['photo'] OR disposition.pending OR disposition.held
        OR disposition.eligible IS DISTINCT FROM statement_timestamp()-interval '3 days'
        THEN RAISE EXCEPTION 'Photo window did not mature independently'; END IF;
    action := disposition.revision;
    current_order := gen_random_uuid();
    INSERT INTO secpal.duty_erasure VALUES(org,site,root,actor,current_order,action,appointment,statement_timestamp());
    INSERT INTO secpal.duty_hold(tenant_id,site_id,declaration,ordinal,membership_id,request_id,recorded,review_at,proof)
        SELECT org,site,root,max(ordinal)+1,actor,gen_random_uuid(),statement_timestamp(),statement_timestamp()+interval '1 day','synthetic'
        FROM secpal.duty_hold WHERE declaration=root;
    IF jsonb_array_length(secpal.duty_purge(org,10)->'targets')<>0
        OR NOT EXISTS (SELECT FROM secpal.duty_photo WHERE declaration=root)
        THEN RAISE EXCEPTION 'Hold did not stop partial erasure'; END IF;
    DELETE FROM secpal.duty_hold WHERE declaration=root AND proof='synthetic';
    result := secpal.duty_purge(org,10);
    IF jsonb_array_length(result->'targets')<>1 OR EXISTS (SELECT FROM secpal.duty_photo WHERE declaration=root)
        OR NOT EXISTS (SELECT FROM secpal.duty_photo_closure WHERE declaration=root)
        OR NOT EXISTS (SELECT FROM secpal.duty_event WHERE id=root AND document=body)
        OR NOT EXISTS (SELECT FROM secpal.duty_capture WHERE declaration=root)
        OR jsonb_array_length(secpal.duty_purge(org,10)->'targets')<>0
        THEN RAISE EXCEPTION 'Photo disposition affected the signed original or its replay'; END IF;
    BEGIN
        INSERT INTO secpal.duty_photo(tenant_id,site_id,membership_id,id,declaration,original,wrapped_key,ciphertext)
            SELECT tenant_id,site_id,membership_id,gen_random_uuid(),id,'{}',nonce,fingerprint
            FROM secpal.duty_event WHERE tenant_id=org AND site_id=site AND id=root;
        RAISE EXCEPTION 'Closed photos reappeared';
    EXCEPTION WHEN check_violation THEN
        IF SQLERRM <> 'Duty photos already erased' THEN RAISE; END IF;
    END;
    SELECT * INTO STRICT disposition FROM secpal.duty_disposition(org) WHERE original=root;
    IF 'photo'=ANY(disposition.purposes) OR disposition.revision=action OR disposition.ordered
        OR disposition.eligible IS DISTINCT FROM statement_timestamp()+interval '5 days'
        THEN RAISE EXCEPTION 'A photo order must never become a receipt order'; END IF;
    UPDATE secpal.duty_event SET received=statement_timestamp()-interval '11 days' WHERE id=root;
    INSERT INTO secpal.duty_erasure
        SELECT org,site,root,actor,gen_random_uuid(),revision,appointment,statement_timestamp()
        FROM secpal.duty_disposition(org) WHERE original=root;
    result := secpal.duty_purge(org,10);
    IF jsonb_array_length(result->'targets')<>2 OR EXISTS (SELECT FROM secpal.duty_photo_closure WHERE declaration=root)
        OR EXISTS (SELECT FROM secpal.duty_event WHERE id=root)
        THEN RAISE EXCEPTION 'Receipt and photo closure must retire together'; END IF;
END;
$$;
ROLLBACK;
