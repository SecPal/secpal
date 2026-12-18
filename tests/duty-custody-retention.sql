-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- An inert custody photo exercises both stages without relying on JPEG data.
-- All changes are local to the synthetic transaction.
BEGIN;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid;
    site uuid;
    actor uuid;
    person uuid;
    request uuid;
    authority bytea;
    disposition record;
    result jsonb;
    ref bytea;
    at_time timestamptz := statement_timestamp();
BEGIN
    SELECT e.tenant_id,e.site_id,e.membership_id,e.author,e.original,e.mandate INTO STRICT org,site,actor,person,request,authority
    FROM secpal.duty_custody_control e JOIN secpal.duty_custody_orders(e.tenant_id,at_time) d
        ON (d.location,d.person,d.source)=(e.site_id,e.author,e.original)
    WHERE e.revision IS NOT NULL AND 'declaration'=ANY(d.purposes) ORDER BY e.sequence DESC LIMIT 1;
    DELETE FROM secpal.duty_erasure;
    DELETE FROM secpal.duty_custody_control;
    UPDATE secpal.duty_review SET recorded=at_time-interval '5 days'
        WHERE tenant_id=org AND author=person AND original=request;
    SELECT sha256(uuid_send(person)||uuid_send(endpoint_id)||uuid_send(request)) INTO STRICT ref
        FROM secpal.duty_capture WHERE tenant_id=org AND membership_id=person AND request_id=request;
    INSERT INTO secpal.duty_photo(tenant_id,site_id,membership_id,id,held_request,original,wrapped_key,ciphertext)
        VALUES(org,site,person,gen_random_uuid(),request,'{}',ref,ref);
    SELECT * INTO STRICT disposition FROM secpal.duty_custody_decision(org,site,person,request,'declaration',at_time);
    IF disposition.purposes<>ARRAY['photo'] OR disposition.eligible IS DISTINCT FROM at_time-interval '3 days'
        OR disposition.ordered OR disposition.held THEN RAISE EXCEPTION 'Wrong review period'; END IF;
    INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,category,revision,mandate)
        VALUES(org,site,person,request,actor,gen_random_uuid(),at_time,'declaration',disposition.revision,authority);
    INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,category,ordinal,review_at,proof)
        VALUES(org,site,person,request,actor,gen_random_uuid(),at_time-interval '2 days','declaration',1,at_time-interval '1 day','synthetic');
    IF jsonb_array_length(secpal.duty_purge(org,10)->'targets')<>0
        THEN RAISE EXCEPTION 'A review date released the hold'; END IF;
    INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,category,ordinal,proof)
        VALUES(org,site,person,request,actor,gen_random_uuid(),at_time,'declaration',2,'synthetic');
    IF jsonb_array_length(secpal.duty_purge(org,10)->'targets')<>0
        THEN RAISE EXCEPTION 'Release reactivated an obsolete order'; END IF;
    INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,category,revision,mandate)
        SELECT org,site,person,request,actor,gen_random_uuid(),at_time,'declaration',revision,authority
        FROM secpal.duty_custody_decision(org,site,person,request,'declaration',at_time);
    result := secpal.duty_purge(org,10);
    IF jsonb_array_length(result->'targets')<>1 OR EXISTS (SELECT FROM secpal.duty_photo WHERE held_request=request)
        OR NOT EXISTS (SELECT FROM secpal.duty_custody_closure WHERE original=request)
        OR NOT EXISTS (SELECT FROM secpal.duty_review WHERE original=request)
        OR EXISTS (SELECT FROM secpal.duty_custody_gap WHERE retry=ref)
        OR jsonb_array_length(secpal.duty_purge(org,10)->'targets')<>0
        THEN RAISE EXCEPTION 'Incorrect photo custody closure'; END IF;
    SELECT * INTO STRICT disposition FROM secpal.duty_custody_decision(org,site,person,request,'declaration',at_time);
    IF disposition.eligible IS DISTINCT FROM at_time+interval '5 days' OR disposition.ordered
        OR 'photo'=ANY(disposition.purposes) THEN RAISE EXCEPTION 'Photo order became a final order'; END IF;
    UPDATE secpal.duty_review SET recorded=at_time-interval '11 days' WHERE original=request;
    INSERT INTO secpal.duty_custody_control(tenant_id,site_id,author,original,membership_id,request_id,recorded,category,revision,mandate)
        SELECT org,site,person,request,actor,gen_random_uuid(),at_time,'declaration',revision,authority
        FROM secpal.duty_custody_decision(org,site,person,request,'declaration',at_time);
    result := secpal.duty_purge(org,10);
    IF jsonb_array_length(result->'targets')<>4 OR EXISTS (SELECT FROM secpal.duty_review WHERE original=request)
        OR EXISTS (SELECT FROM secpal.duty_capture WHERE request_id=request)
        OR EXISTS (SELECT FROM secpal.duty_custody_closure WHERE original=request)
        OR NOT EXISTS (SELECT FROM secpal.duty_custody_gap WHERE retry=ref)
        THEN RAISE EXCEPTION 'Incomplete final custody disposal'; END IF;
END;
$$;
ROLLBACK;
