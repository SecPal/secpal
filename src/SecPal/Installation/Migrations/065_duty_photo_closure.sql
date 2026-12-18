-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The signed declaration contains a manifest. Never rewrite its bytes.
-- The closure records the distinct disposition of the encrypted originals.
CREATE TABLE secpal.duty_photo_closure (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    declaration uuid NOT NULL,
    period uuid NOT NULL,
    started timestamptz NOT NULL,
    erased timestamptz NOT NULL CHECK (erased>started),
    PRIMARY KEY (tenant_id,site_id,declaration),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,period) REFERENCES secpal.duty_period(tenant_id,request_id)
);
ALTER TABLE secpal.duty_photo_closure ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_photo_closure FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_photo_closure TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_photo_closure FOR SELECT TO secpal_backup USING (true);
CREATE POLICY scoped ON secpal.duty_photo_closure FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true)
    AND (site_id::text=current_setting('secpal.duty_retention',true)
        OR EXISTS (SELECT FROM secpal.duty_event e WHERE (e.tenant_id,e.site_id,e.id,e.membership_id)=
          (duty_photo_closure.tenant_id,duty_photo_closure.site_id,duty_photo_closure.declaration,secpal.guard_membership()))));
GRANT SELECT ON secpal.duty_photo_closure TO secpal_backup,secpal_runtime;

CREATE FUNCTION secpal.duty_photo_open()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM secpal.duty_photo_closure c
        WHERE (c.tenant_id,c.site_id,c.declaration)=(NEW.tenant_id,NEW.site_id,NEW.declaration))
        THEN RAISE EXCEPTION 'Duty photos already erased' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION secpal.duty_photo_open() FROM PUBLIC;
CREATE TRIGGER duty_photo_open BEFORE INSERT ON secpal.duty_photo
    FOR EACH ROW WHEN (NEW.declaration IS NOT NULL) EXECUTE FUNCTION secpal.duty_photo_open();

-- A photograph requires its declaration. Check inheritance and removals
-- before publishing a version, including the company default for new sites.
CREATE FUNCTION secpal.duty_photo_compatible(area uuid, purpose_name text, days_count integer)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH proposed AS (
        SELECT p.location,p.category,p.duration FROM secpal.duty_periods(secpal.guard_tenant()) p
        WHERE p.duration IS NOT NULL AND (p.location IS DISTINCT FROM area OR p.category<>purpose_name)
        UNION ALL SELECT area,purpose_name,days_count WHERE days_count IS NOT NULL
    ), scopes AS (
        SELECT NULL::uuid AS location UNION SELECT location FROM proposed
    ), effective AS (
        SELECT s.location,
            (SELECT duration FROM proposed p WHERE (p.location IS NULL OR p.location=s.location)
                AND p.category IN ('all','photo') ORDER BY p.location IS NULL,p.category='all' LIMIT 1) AS photo,
            (SELECT duration FROM proposed p WHERE (p.location IS NULL OR p.location=s.location)
                AND p.category IN ('all','declaration') ORDER BY p.location IS NULL,p.category='all' LIMIT 1) AS receipt
        FROM scopes s WHERE area IS NULL OR s.location=area
    )
    SELECT NOT EXISTS (SELECT FROM effective WHERE photo>receipt)
$$;
REVOKE ALL ON FUNCTION secpal.duty_photo_compatible(uuid,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_photo_compatible(uuid,text,integer) TO secpal_runtime;
CREATE POLICY photo_period_limit ON secpal.duty_period AS RESTRICTIVE FOR INSERT TO secpal_runtime
    WITH CHECK (secpal.duty_photo_compatible(site_id,purpose,days));

-- Photo state has its own independent head. The receipt commitment and
-- site prefix stay unchanged when only the photograph is erased.
CREATE FUNCTION secpal.duty_photo_head(leaf bytea, erased timestamptz)
RETURNS bytea LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT sha256(convert_to('SecPal duty photos v1','UTF8') || decode('00','hex') || leaf ||
        convert_to(coalesce(to_char(erased AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'live'),'UTF8'))
$$;
REVOKE ALL ON FUNCTION secpal.duty_photo_head(bytea,timestamptz) FROM PUBLIC;

CREATE OR REPLACE FUNCTION secpal.duty_groups(organization uuid)
RETURNS TABLE (location uuid, area uuid, original uuid, members uuid[], started timestamptz,
    latest timestamptz, category text, photos boolean, reports boolean, movements boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE events AS (
        SELECT site_id,book_id,id,target,received,kind,document::jsonb AS body
        FROM secpal.duty_event WHERE tenant_id=organization
    ), tree AS (
        SELECT e.site_id,e.id,e.id AS root FROM events e WHERE e.target IS NULL
        UNION ALL
        SELECT e.site_id,e.id,t.root FROM events e JOIN tree t ON e.site_id=t.site_id AND e.target=t.id
    ), facts AS (
        SELECT t.site_id,t.root,array_agg(t.id ORDER BY t.id) AS ids,max(e.received) AS last_event,
            bool_or(e.body ? 'photos' AND NOT EXISTS (SELECT FROM secpal.duty_photo_closure c
                WHERE (c.tenant_id,c.site_id,c.declaration)=(organization,e.site_id,e.id))) AS photos,
            bool_or(e.body @? '$.statement.checks[*] ? (@.report == true)') AS reports,
            bool_or(e.body @? '$.statement.checks[*].movement' OR e.body @? '$.brief.stock.movements[*]') AS movements
        FROM tree t JOIN events e ON (t.site_id,t.id)=(e.site_id,e.id)
        GROUP BY t.site_id,t.root
    )
    SELECT f.site_id,d.book_id,d.id,f.ids,d.received,
        greatest(f.last_event,
            (SELECT max(recorded) FROM secpal.duty_report WHERE tenant_id=organization AND site_id=f.site_id AND declaration=f.root),
            (SELECT max(posted) FROM secpal.duty_journal WHERE tenant_id=organization AND site_id=f.site_id AND declaration=f.root)),
        CASE WHEN d.kind='notice' THEN 'notice' ELSE 'declaration' END,f.photos,f.reports,f.movements
    FROM facts f JOIN events d ON (f.site_id,f.root)=(d.site_id,d.id)
$$;

ALTER FUNCTION secpal.duty_disposition(uuid,timestamptz) RENAME TO duty_group_disposition;
CREATE FUNCTION secpal.duty_disposition(organization uuid, decision_at timestamptz DEFAULT statement_timestamp())
RETURNS TABLE (location uuid, area uuid, original uuid, members uuid[], latest timestamptz, purposes text[],
    revision bytea, eligible timestamptz, held boolean, pending boolean, ordered boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH plans AS (
        SELECT g.*,p.days,r.days AS receipt_days,g.latest+p.days*interval '24 hours' AS photo_due,
            sha256(convert_to('SecPal duty photo order v1','UTF8')||g.revision) AS photo_revision
        FROM secpal.duty_group_disposition(organization,decision_at) g
        LEFT JOIN LATERAL (
            SELECT v.duration AS days FROM secpal.duty_periods(organization) v
            WHERE v.duration IS NOT NULL AND (v.location IS NULL OR v.location=g.location) AND v.category IN ('all','photo')
            ORDER BY v.location IS NULL,v.category='all' LIMIT 1
        ) p ON 'photo'=ANY(g.purposes)
        LEFT JOIN LATERAL (
            SELECT v.duration AS days FROM secpal.duty_periods(organization) v
            WHERE v.duration IS NOT NULL AND (v.location IS NULL OR v.location=g.location) AND v.category IN ('all','declaration')
            ORDER BY v.location IS NULL,v.category='all' LIMIT 1
        ) r ON 'photo'=ANY(g.purposes)
    ), scoped AS (
        SELECT p.*,coalesce(p.photo_due<=decision_at AND (p.eligible IS NULL OR p.eligible>decision_at),false) AS only_photos,
            coalesce(p.days>p.receipt_days,false) AS incompatible
        FROM plans p
    )
    SELECT s.location,s.area,s.original,s.members,s.latest,
        CASE WHEN s.only_photos THEN ARRAY['photo'] ELSE s.purposes END,
        CASE WHEN s.only_photos THEN s.photo_revision ELSE s.revision END,
        CASE WHEN s.only_photos THEN s.photo_due ELSE s.eligible END,s.held,s.pending OR s.incompatible,
        NOT s.incompatible AND CASE WHEN s.only_photos THEN NOT s.pending AND NOT s.held AND EXISTS (
            SELECT FROM secpal.duty_erasure e WHERE (e.tenant_id,e.site_id,e.declaration,e.revision)=
                (organization,s.location,s.original,s.photo_revision)
              AND e.mandate=secpal.duty_erase_mandate(organization,s.location,e.membership_id,decision_at))
        ELSE s.ordered END
    FROM scoped s
$$;
REVOKE ALL ON FUNCTION secpal.duty_disposition(uuid,timestamptz) FROM PUBLIC;

CREATE FUNCTION secpal.duty_photo_orders()
RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT original FROM secpal.duty_disposition(secpal.guard_tenant())
    WHERE location::text=current_setting('secpal.duty_retention',true) AND purposes=ARRAY['photo']
        AND secpal.duty_erase_mandate(secpal.guard_tenant(),location,secpal.guard_membership(),statement_timestamp()) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION secpal.duty_photo_orders() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_photo_orders() TO secpal_runtime;

ALTER FUNCTION secpal.guard_custody_snapshot(uuid) RENAME TO duty_group_snapshot;
REVOKE ALL ON FUNCTION secpal.duty_group_snapshot(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_custody_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH live AS MATERIALIZED (SELECT secpal.duty_group_snapshot(organization) AS prior)
    SELECT prior || jsonb_build_object('duty',coalesce((
        SELECT jsonb_agg(v.item || CASE WHEN d.document::jsonb ? 'photos' THEN jsonb_build_object(
            'photoState',coalesce(to_char(c.erased AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'live'),
            'photoBound',jsonb_array_length(d.document::jsonb->'photos')>0 AND
                CASE WHEN c.erased IS NULL THEN jsonb_array_length(d.document::jsonb->'photos') ELSE 0 END=
                (SELECT count(*) FROM secpal.duty_photo p WHERE (p.tenant_id,p.site_id,p.declaration)=(d.tenant_id,d.site_id,d.id)))
            ELSE '{}'::jsonb END ORDER BY v.ordinal)
        FROM jsonb_array_elements(prior->'duty') WITH ORDINALITY v(item,ordinal)
        LEFT JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(organization,(v.item->>'site')::uuid,(v.item->>'id')::uuid)
        LEFT JOIN secpal.duty_photo_closure c ON (c.tenant_id,c.site_id,c.declaration)=(d.tenant_id,d.site_id,d.id)
    ),'[]'::jsonb)) FROM live
$$;
REVOKE ALL ON FUNCTION secpal.guard_custody_snapshot(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.guard_custody_snapshot(uuid) TO secpal_backup;

CREATE OR REPLACE FUNCTION secpal.duty_purge(organization uuid, batch integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE decision timestamptz;
DECLARE authority jsonb;
DECLARE current_group record;
DECLARE targets jsonb := '[]'::jsonb;
DECLARE affected integer;
BEGIN
    IF batch IS NULL OR batch NOT BETWEEN 1 AND 1000 THEN RAISE invalid_parameter_value; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(organization),'hex'),0));
    decision := clock_timestamp();
    authority := secpal.guard_custody_authority(organization);
    IF authority IS NULL THEN RAISE insufficient_privilege; END IF;
    FOR current_group IN SELECT * FROM secpal.duty_disposition(organization,decision)
        WHERE ordered AND NOT held AND NOT pending AND eligible<=decision
        ORDER BY location,original LIMIT batch
    LOOP
        -- Close the independent photo head before changing the receipt group.
        targets := targets || coalesce((SELECT jsonb_agg(jsonb_build_object('checkpoint',
            encode(secpal.duty_photo_head(secpal.duty_leaf(d.nonce,d.document),c.erased),'hex')) ORDER BY d.id)
            FROM secpal.duty_event d LEFT JOIN secpal.duty_photo_closure c
              ON (c.tenant_id,c.site_id,c.declaration)=(d.tenant_id,d.site_id,d.id)
            WHERE d.tenant_id=organization AND d.site_id=current_group.location AND d.id=ANY(current_group.members)
                AND d.document::jsonb ? 'photos' AND (c.erased IS NULL OR current_group.purposes<>ARRAY['photo'])),'[]'::jsonb);
        IF current_group.purposes=ARRAY['photo'] THEN
            INSERT INTO secpal.duty_photo_closure(tenant_id,site_id,declaration,period,started,erased)
            SELECT d.tenant_id,d.site_id,d.id,p.version,current_group.latest,decision
            FROM secpal.duty_event d CROSS JOIN LATERAL (
                SELECT v.version FROM secpal.duty_periods(organization) v
                WHERE v.duration IS NOT NULL AND (v.location IS NULL OR v.location=current_group.location)
                    AND v.category IN ('all','photo') ORDER BY v.location IS NULL,v.category='all' LIMIT 1
            ) p WHERE d.tenant_id=organization AND d.site_id=current_group.location AND d.id=ANY(current_group.members)
                AND d.document::jsonb ? 'photos' AND NOT EXISTS (
                    SELECT FROM secpal.duty_photo_closure c WHERE (c.tenant_id,c.site_id,c.declaration)=(d.tenant_id,d.site_id,d.id));
            IF NOT FOUND THEN RAISE integrity_constraint_violation; END IF;
            DELETE FROM secpal.duty_photo WHERE tenant_id=organization AND site_id=current_group.location
                AND declaration=ANY(current_group.members);
            GET DIAGNOSTICS affected = ROW_COUNT;
            IF affected=0 OR affected<>(SELECT sum(jsonb_array_length(d.document::jsonb->'photos'))
                FROM secpal.duty_event d JOIN secpal.duty_photo_closure c ON
                    (c.tenant_id,c.site_id,c.declaration)=(d.tenant_id,d.site_id,d.id)
                WHERE d.tenant_id=organization AND d.site_id=current_group.location AND d.id=ANY(current_group.members)
                    AND c.erased=decision)
                THEN RAISE integrity_constraint_violation; END IF;
            CONTINUE;
        END IF;
        DELETE FROM secpal.duty_photo_closure WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        INSERT INTO secpal.duty_gap(tenant_id,site_id,position,leaf,predecessor,checkpoint,retry,digest)
        SELECT d.tenant_id,d.site_id,d.position,secpal.duty_leaf(d.nonce,d.document),d.predecessor,d.checkpoint,
            sha256(uuid_send(c.membership_id)||uuid_send(c.endpoint_id)||uuid_send(c.request_id)),c.payload_digest
        FROM secpal.duty_event d LEFT JOIN secpal.duty_capture c ON
            (c.tenant_id,c.site_id,c.membership_id,c.declaration,c.request_id)=(d.tenant_id,d.site_id,d.membership_id,d.id,d.id)
        WHERE d.tenant_id=organization AND d.site_id=current_group.location AND d.id=ANY(current_group.members)
            AND (d.document::jsonb ? 'capture')=(c.request_id IS NOT NULL);
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected<>cardinality(current_group.members) THEN RAISE integrity_constraint_violation; END IF;
        targets := targets || (SELECT jsonb_agg(jsonb_build_object('checkpoint',encode(secpal.duty_leaf(nonce,document),'hex'))
            ORDER BY id) FROM secpal.duty_event WHERE tenant_id=organization
            AND site_id=current_group.location AND id=ANY(current_group.members));
        DELETE FROM secpal.duty_photo WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_capture WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_journal WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_report WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_hold WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_erasure WHERE tenant_id=organization AND site_id=current_group.location
            AND declaration=ANY(current_group.members);
        DELETE FROM secpal.duty_event WHERE tenant_id=organization AND site_id=current_group.location
            AND id=ANY(current_group.members);
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected<>cardinality(current_group.members) THEN RAISE integrity_constraint_violation; END IF;
    END LOOP;
    RETURN jsonb_build_object('decided',to_char(decision AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'authority',authority,'policies',secpal.duty_policy_snapshot(organization),'targets',targets);
END;
$$;
