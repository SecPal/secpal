-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Withheld originals have no accepted declaration. Bind the control ledger
-- to their full custody key. Never infer a decision from elapsed time.
CREATE TABLE secpal.duty_custody_control (
    sequence bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, author uuid NOT NULL, original uuid NOT NULL,
    membership_id uuid NOT NULL, request_id uuid NOT NULL, recorded timestamptz NOT NULL,
    category text NOT NULL CHECK (category IN ('notice','declaration')),
    ordinal integer, review_at timestamptz, proof text, revision bytea, mandate bytea,
    CHECK (review_at IS NULL OR review_at>recorded),
    CHECK (CASE WHEN ordinal IS NOT NULL THEN ordinal>0 AND proof IS NOT NULL AND proof<>''
        AND revision IS NULL AND mandate IS NULL ELSE proof IS NULL AND review_at IS NULL
        AND revision IS NOT NULL AND mandate IS NOT NULL AND octet_length(revision)=32 AND octet_length(mandate)=32 END),
    PRIMARY KEY (tenant_id,site_id,membership_id,request_id),
    UNIQUE (tenant_id,author,original,ordinal),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id),
    FOREIGN KEY (tenant_id,author,original) REFERENCES secpal.duty_capture(tenant_id,membership_id,request_id)
);
GRANT SELECT ON SEQUENCE secpal.duty_custody_control_sequence_seq TO secpal_backup;
CREATE TABLE secpal.duty_custody_closure (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL, author uuid NOT NULL, original uuid NOT NULL,
    period uuid NOT NULL, started timestamptz NOT NULL, erased timestamptz NOT NULL CHECK(erased>started),
    PRIMARY KEY (tenant_id,author,original),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id),
    FOREIGN KEY (tenant_id,author,original) REFERENCES secpal.duty_review(tenant_id,author,original),
    FOREIGN KEY (tenant_id,period) REFERENCES secpal.duty_period(tenant_id,request_id)
);
-- A retry gets the original withheld receipt even after final disposal.
CREATE TABLE secpal.duty_custody_gap (
    tenant_id uuid NOT NULL, site_id uuid NOT NULL,
    retry bytea NOT NULL CHECK (octet_length(retry)=32), digest bytea NOT NULL CHECK (octet_length(digest)=32),
    device_binding bytea NOT NULL CHECK(octet_length(device_binding)=32),
    PRIMARY KEY (tenant_id,site_id,retry),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
DO $$
DECLARE relation regclass;
BEGIN
    FOREACH relation IN ARRAY ARRAY['secpal.duty_custody_control'::regclass,'secpal.duty_custody_closure'::regclass,
        'secpal.duty_custody_gap'::regclass] LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY',relation);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY',relation);
        EXECUTE format('CREATE POLICY migration ON %s TO secpal_migration USING (true)',relation);
        EXECUTE format('CREATE POLICY backup ON %s FOR SELECT TO secpal_backup USING (true)',relation);
        EXECUTE format('GRANT SELECT ON %s TO secpal_backup',relation);
    END LOOP;
END;
$$;

CREATE FUNCTION secpal.duty_custody_photo_open()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM secpal.duty_custody_closure c
        WHERE (c.tenant_id,c.author,c.original)=(NEW.tenant_id,NEW.membership_id,NEW.held_request))
        THEN RAISE integrity_constraint_violation; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.duty_custody_photo_open() FROM PUBLIC;
CREATE TRIGGER custody_photo_open BEFORE INSERT OR UPDATE ON secpal.duty_photo
    FOR EACH ROW WHEN (NEW.held_request IS NOT NULL) EXECUTE FUNCTION secpal.duty_custody_photo_open();

ALTER FUNCTION secpal.offline_duty_receipt(uuid) RENAME TO offline_duty_live_receipt;
REVOKE ALL ON FUNCTION secpal.offline_duty_live_receipt(uuid) FROM secpal_runtime;
CREATE FUNCTION secpal.offline_duty_receipt(request uuid)
RETURNS TABLE (ordinal bigint, checkpoint bytea, digest bytea, accepted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.ordinal,p.checkpoint,coalesce(g.digest,p.digest),g.digest IS NULL AND p.accepted
    FROM secpal.offline_duty_live_receipt(request) p CROSS JOIN secpal.work_offline_custody() c
    LEFT JOIN secpal.duty_custody_gap g ON (g.tenant_id,g.site_id)=(c.tenant_id,c.site_id)
        AND g.retry=sha256(uuid_send(c.membership_id)||uuid_send(c.endpoint_id)||uuid_send(request))
$$;
REVOKE ALL ON FUNCTION secpal.offline_duty_receipt(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.offline_duty_receipt(uuid) TO secpal_runtime;

-- Only the protected retention operation may read the sealed material to
-- verify area, category and review. The application returns none of it.
CREATE POLICY custody_retained ON secpal.duty_capture FOR SELECT TO secpal_runtime USING (
    declaration IS NULL AND tenant_id=(SELECT secpal.guard_tenant())
    AND site_id::text=current_setting('secpal.duty_custody_retention',true));
CREATE POLICY custody_decided ON secpal.duty_review FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_custody_retention',true));
CREATE POLICY custody_control ON secpal.duty_custody_control FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_custody_retention',true));
CREATE POLICY custody_closed ON secpal.duty_custody_closure FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_custody_retention',true));
GRANT SELECT, INSERT ON secpal.duty_custody_control TO secpal_runtime;
GRANT SELECT ON secpal.duty_custody_closure TO secpal_runtime;

CREATE FUNCTION secpal.duty_custody_decision(org uuid, location uuid, person uuid, source uuid,
    purpose text, decision_at timestamptz)
RETURNS TABLE(binding text, latest timestamptz, purposes text[], revision bytea, eligible timestamptz,
    held boolean, ordered boolean, authority_pending boolean, photo_period uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH facts AS (
        SELECT encode(sha256(uuid_send(org)||uuid_send(location)||uuid_send(person)||uuid_send(source)),'hex') AS binding,
            c.payload_digest,r.recorded AS latest,r.request_id,r.proof,h.ordinal,h.review_at IS NOT NULL AS held,
            EXISTS(SELECT FROM secpal.duty_photo p WHERE (p.tenant_id,p.site_id,p.membership_id,p.held_request)
                =(org,location,person,source)) AS photos,closed.erased
        FROM secpal.duty_capture c JOIN secpal.duty_review r ON
            (r.tenant_id,r.site_id,r.author,r.original)=(org,location,person,source)
        LEFT JOIN secpal.duty_custody_closure closed ON
            (closed.tenant_id,closed.site_id,closed.author,closed.original)=(org,location,person,source)
        LEFT JOIN LATERAL (SELECT ordinal,review_at FROM secpal.duty_custody_control a WHERE
            (a.tenant_id,a.site_id,a.author,a.original)=(org,location,person,source) AND ordinal IS NOT NULL
            ORDER BY ordinal DESC LIMIT 1) h ON true
        WHERE (c.tenant_id,c.site_id,c.membership_id,c.request_id)=(org,location,person,source)
            AND c.declaration IS NULL AND r.recorded>=c.received AND purpose IN ('notice','declaration')
    ), deadlines AS (
        SELECT f.*,d.*,f.latest + d.photo_days*interval '24 hours' AS photo_due,
            f.latest + d.longest*interval '24 hours' AS due
        FROM facts f CROSS JOIN LATERAL (
            SELECT array_agg(k ORDER BY k) AS categories, array_agg(v.version ORDER BY k) AS versions,
                CASE WHEN count(v.duration)=count(*) THEN max(v.duration) END AS longest,
                max(v.duration) FILTER (WHERE k='photo') AS photo_days,
                (array_agg(v.version) FILTER (WHERE k='photo'))[1] AS photo_period
            FROM unnest(array_remove(ARRAY[purpose,'proof',CASE WHEN f.photos THEN 'photo' END],NULL)) k
            LEFT JOIN LATERAL (SELECT p.duration,p.version FROM secpal.duty_periods(org) p
                WHERE p.duration IS NOT NULL AND (p.location IS NULL OR p.location=$2) AND p.category IN ('all',k)
                ORDER BY p.location IS NULL,p.category='all' LIMIT 1) v ON true
        ) d
    ), scope AS (
        SELECT d.*,coalesce(d.photo_due<=decision_at AND (d.due IS NULL OR d.due>decision_at),false) AS partial
        FROM deadlines d
    ), plan AS (
        SELECT s.*,sha256(convert_to(jsonb_build_array('duty-withheld-v1',s.binding,encode(s.payload_digest,'hex'),
            s.request_id,s.proof,extract(epoch FROM s.latest),s.ordinal,s.categories,s.versions,s.partial,
            extract(epoch FROM s.erased))::text,'UTF8')) AS version
        FROM scope s
    )
    SELECT p.binding,p.latest,CASE WHEN p.partial THEN ARRAY['photo'] ELSE p.categories END,p.version,
        CASE WHEN p.partial THEN p.photo_due ELSE p.due END,p.held,NOT p.held AND coalesce(a.valid,false),
        NOT p.held AND a.existing AND NOT coalesce(a.valid,false),p.photo_period
    FROM plan p CROSS JOIN LATERAL (
        SELECT count(*)>0 AS existing,
            bool_or(e.mandate=secpal.duty_erase_mandate(org,location,e.membership_id,decision_at)) AS valid
        FROM secpal.duty_custody_control e WHERE
            (e.tenant_id,e.site_id,e.author,e.original,e.revision)=(org,location,person,source,p.version)
    ) a
$$;
REVOKE ALL ON FUNCTION secpal.duty_custody_decision(uuid,uuid,uuid,uuid,text,timestamptz) FROM PUBLIC;

CREATE FUNCTION secpal.duty_custody_disposal(person uuid, source uuid, purpose text)
RETURNS TABLE(revision bytea, ordered boolean, authority_pending boolean, photos_only boolean, mandate bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH access AS (
        SELECT secpal.guard_tenant() AS org,nullif(current_setting('secpal.duty_custody_retention',true),'')::uuid AS location,
            secpal.guard_membership() AS actor
    )
    SELECT CASE WHEN NOT d.held AND d.eligible<=statement_timestamp() THEN d.revision END,
        d.ordered,d.authority_pending,d.purposes=ARRAY['photo'],
        secpal.duty_erase_mandate(a.org,a.location,a.actor,statement_timestamp())
    FROM access a CROSS JOIN LATERAL
        secpal.duty_custody_decision(a.org,a.location,person,source,purpose,statement_timestamp()) d
    WHERE secpal.duty_erase_mandate(a.org,a.location,a.actor,statement_timestamp()) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION secpal.duty_custody_disposal(uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_custody_disposal(uuid,uuid,text) TO secpal_runtime;

CREATE POLICY custody_write ON secpal.duty_custody_control FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND membership_id=(SELECT secpal.guard_membership())
    AND site_id::text=current_setting('secpal.duty_custody_retention',true)
    AND EXISTS (SELECT FROM secpal.duty_capture c WHERE c.declaration IS NULL AND
        (c.tenant_id,c.site_id,c.membership_id,c.request_id)=(duty_custody_control.tenant_id,
         duty_custody_control.site_id,duty_custody_control.author,duty_custody_control.original))
    AND (ordinal IS NOT NULL OR EXISTS (SELECT FROM secpal.duty_custody_disposal(author,original,category) d
        WHERE NOT d.ordered AND d.revision=duty_custody_control.revision AND d.mandate=duty_custody_control.mandate)));

CREATE FUNCTION secpal.duty_custody_orders(org uuid, decision_at timestamptz)
RETURNS TABLE(location uuid, person uuid, source uuid, binding text, latest timestamptz, purposes text[],
    eligible timestamptz, photo_period uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT a.site_id,a.author,a.original,d.binding,d.latest,d.purposes,d.eligible,d.photo_period
    FROM (SELECT site_id,author,original,min(category) AS category
        FROM secpal.duty_custody_control WHERE tenant_id=org
        GROUP BY site_id,author,original HAVING min(category)=max(category) AND bool_or(revision IS NOT NULL)) a
    CROSS JOIN LATERAL secpal.duty_custody_decision(org,a.site_id,a.author,a.original,a.category,decision_at) d
    WHERE d.ordered AND NOT d.held
$$;
REVOKE ALL ON FUNCTION secpal.duty_custody_orders(uuid,timestamptz) FROM PUBLIC;

-- Retain the old opaque commitments byte-for-byte. The control history,
-- separate photo closure and final retry marker have distinct handles.
ALTER FUNCTION secpal.guard_custody_snapshot(uuid) RENAME TO duty_before_custody_disposal;
REVOKE ALL ON FUNCTION secpal.duty_before_custody_disposal(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_custody_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH base AS MATERIALIZED (SELECT secpal.duty_before_custody_disposal(organization) AS prior),
    controls AS (
        SELECT encode(sha256(uuid_send(organization)||uuid_send(a.site_id)||uuid_send(a.author)||uuid_send(a.original)),'hex') AS binding,
            jsonb_agg(encode(sha256(uuid_send(a.membership_id)||uuid_send(a.request_id)||timestamptz_send(a.recorded)||
                convert_to(a.category,'UTF8')||coalesce(int4send(a.ordinal),'')||coalesce(timestamptz_send(a.review_at),'')||
                coalesce(convert_to(a.proof,'UTF8'),'')||coalesce(a.revision,'')||coalesce(a.mandate,'')),'hex')
                ORDER BY a.sequence) AS actions
        FROM secpal.duty_custody_control a WHERE a.tenant_id=organization GROUP BY a.site_id,a.author,a.original
    ), closures AS (
        SELECT encode(sha256(uuid_send(organization)||uuid_send(c.site_id)||uuid_send(c.author)||uuid_send(c.original)),'hex') AS binding,
            encode(sha256(uuid_send(c.period)||timestamptz_send(c.started)||timestamptz_send(c.erased)||
                uuid_send(c.original)||uuid_send(c.author)),'hex') AS closed
        FROM secpal.duty_custody_closure c WHERE c.tenant_id=organization
    )
    SELECT prior || jsonb_build_object(
        'dutyHeld',coalesce((SELECT jsonb_agg(item || jsonb_strip_nulls(jsonb_build_object('actions',a.actions,'closed',c.closed))
            ORDER BY item->>'binding') FROM jsonb_array_elements(prior->'dutyHeld') item
            LEFT JOIN controls a ON a.binding=item->>'binding'
            LEFT JOIN closures c ON c.binding=item->>'binding'),'[]'::jsonb),
        'dutyHeldOrders',coalesce((SELECT jsonb_agg(jsonb_build_object('site',d.location,'binding',d.binding,
            'purposes',d.purposes,'latest',to_char(d.latest AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
            ORDER BY d.binding) FROM secpal.duty_custody_orders(organization,statement_timestamp()) d),'[]'::jsonb),
        'dutyHeldGaps',coalesce((SELECT jsonb_agg(encode(sha256(uuid_send(site_id)||retry||digest||device_binding),'hex') ORDER BY retry)
            FROM secpal.duty_custody_gap WHERE tenant_id=organization),'[]'::jsonb))
    FROM base
$$;
REVOKE ALL ON FUNCTION secpal.guard_custody_snapshot(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_custody_snapshot(uuid) TO secpal_backup;

-- Separate batches prevent the accepted-event and custody selectors from
-- consuming each other's limit. The tenant lock covers both decisions.
ALTER FUNCTION secpal.duty_purge(uuid,integer) RENAME TO duty_accepted_purge;
CREATE FUNCTION secpal.duty_purge(organization uuid, batch integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE plan jsonb;
DECLARE decision timestamptz;
DECLARE target record;
DECLARE sealed jsonb;
DECLARE prior jsonb;
DECLARE targets jsonb := '[]'::jsonb;
BEGIN
    plan := secpal.duty_accepted_purge(organization,batch);
    IF jsonb_array_length(plan->'targets')>0 THEN RETURN plan; END IF;
    decision := (plan->>'decided')::timestamptz;
    FOR target IN SELECT * FROM secpal.duty_custody_orders(organization,decision)
        WHERE eligible<=decision ORDER BY binding LIMIT batch
    LOOP
        IF prior IS NULL THEN prior := secpal.guard_custody_snapshot(organization); END IF;
        SELECT item INTO STRICT sealed FROM jsonb_array_elements(prior->'dutyHeld') item
            WHERE item->>'binding'=target.binding;
        IF NOT sealed ?& ARRAY['review','capture','actions'] THEN RAISE integrity_constraint_violation; END IF;
        IF sealed ? 'photos' THEN
            targets := targets || jsonb_build_object('checkpoint',sealed->>'photos');
            DELETE FROM secpal.duty_photo WHERE (tenant_id,site_id,membership_id,held_request)=
                (organization,target.location,target.person,target.source);
            IF NOT FOUND THEN RAISE integrity_constraint_violation; END IF;
        END IF;
        IF target.purposes=ARRAY['photo'] THEN
            IF NOT sealed ? 'photos' THEN RAISE integrity_constraint_violation; END IF;
            INSERT INTO secpal.duty_custody_closure VALUES
                (organization,target.location,target.person,target.source,target.photo_period,target.latest,decision);
            CONTINUE;
        END IF;
        IF sealed ? 'closed' THEN
            targets := targets || jsonb_build_object('checkpoint',sealed->>'closed');
            DELETE FROM secpal.duty_custody_closure WHERE (tenant_id,author,original)=(organization,target.person,target.source);
        END IF;
        targets := targets || jsonb_build_array(jsonb_build_object('checkpoint',encode(sha256(
            decode(target.binding,'hex') || (SELECT string_agg(decode(x,'hex'),''::bytea ORDER BY n)
                FROM jsonb_array_elements_text(sealed->'actions') WITH ORDINALITY AS history(x,n))),'hex')),
            jsonb_build_object('checkpoint',sealed->>'review'),jsonb_build_object('checkpoint',sealed->>'capture'));
        INSERT INTO secpal.duty_custody_gap
            SELECT tenant_id,site_id,sha256(uuid_send(membership_id)||uuid_send(endpoint_id)||uuid_send(request_id)),payload_digest,
                sha256(uuid_send(endpoint_id)||sha256(uuid_send(membership_id)||uuid_send(endpoint_id)||uuid_send(request_id)))
            FROM secpal.duty_capture WHERE (tenant_id,site_id,membership_id,request_id)=
                (organization,target.location,target.person,target.source) AND declaration IS NULL;
        IF NOT FOUND THEN RAISE integrity_constraint_violation; END IF;
        DELETE FROM secpal.duty_custody_control WHERE (tenant_id,author,original)=(organization,target.person,target.source);
        DELETE FROM secpal.duty_review WHERE (tenant_id,author,original)=(organization,target.person,target.source);
        IF NOT FOUND THEN RAISE integrity_constraint_violation; END IF;
        DELETE FROM secpal.duty_capture WHERE (tenant_id,membership_id,request_id)=(organization,target.person,target.source)
            AND declaration IS NULL;
        IF NOT FOUND THEN RAISE integrity_constraint_violation; END IF;
    END LOOP;
    RETURN jsonb_set(plan,'{targets}',targets);
END;
$$;
REVOKE ALL ON FUNCTION secpal.duty_purge(uuid,integer) FROM PUBLIC, secpal_runtime, secpal_backup;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        REVOKE ALL ON FUNCTION secpal.duty_accepted_purge(uuid,integer) FROM secpal_guard_retention;
        GRANT EXECUTE ON FUNCTION secpal.duty_purge(uuid,integer) TO secpal_guard_retention;
    END IF;
END;
$$;

-- Return only exact one-way references this currently approved endpoint
-- presented. An archived registration can never obtain a new projection.
CREATE FUNCTION secpal.duty_custody_cleared(origin text, certificate_digest bytea, probes bytea[])
RETURNS SETOF bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT g.retry FROM secpal.work_offline_site(origin,certificate_digest) s
    JOIN secpal.duty_custody_gap g ON (g.tenant_id,g.site_id)=(s.tenant_id,s.site_id)
    WHERE g.retry=ANY(probes) AND cardinality(probes) BETWEEN 1 AND 128
        AND g.device_binding=sha256(uuid_send(s.endpoint_id)||g.retry)
$$;
REVOKE ALL ON FUNCTION secpal.duty_custody_cleared(text,bytea,bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_custody_cleared(text,bytea,bytea[]) TO secpal_runtime;
