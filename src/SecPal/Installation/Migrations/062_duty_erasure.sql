-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Retain the chain without a receipt identifier, nonce, opening, person,
-- book, action or timestamp. Offline retries still need a one-way lookup.
CREATE TABLE secpal.duty_gap (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    position bigint NOT NULL CHECK (position>0),
    leaf bytea NOT NULL CHECK (octet_length(leaf)=32),
    predecessor bytea NOT NULL CHECK (octet_length(predecessor)=32),
    checkpoint bytea NOT NULL CHECK (octet_length(checkpoint)=32),
    retry bytea CHECK (octet_length(retry)=32),
    digest bytea CHECK (octet_length(digest)=32),
    CHECK ((retry IS NULL)=(digest IS NULL)),
    PRIMARY KEY (tenant_id,site_id,position),
    UNIQUE (tenant_id,site_id,retry),
    FOREIGN KEY (tenant_id,site_id) REFERENCES secpal.customer_site(tenant_id,id)
);
ALTER TABLE secpal.duty_gap ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_gap FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_gap TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_gap FOR SELECT TO secpal_backup USING (true);
CREATE POLICY head ON secpal.duty_gap FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true));
GRANT SELECT ON secpal.duty_gap TO secpal_backup;
GRANT SELECT(tenant_id,site_id,position,checkpoint) ON secpal.duty_gap TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.offline_duty_receipt(request uuid)
RETURNS TABLE (ordinal bigint, checkpoint bytea, digest bytea, accepted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(h.position,0),h.checkpoint,coalesce(p.payload_digest,g.digest),
        p.declaration IS NOT NULL OR g.digest IS NOT NULL
    FROM secpal.work_offline_custody() c LEFT JOIN LATERAL (
        SELECT d.position,d.checkpoint FROM secpal.duty_event d
        WHERE (d.tenant_id,d.site_id)=(c.tenant_id,c.site_id)
        UNION ALL SELECT d.position,d.checkpoint FROM secpal.duty_gap d
        WHERE (d.tenant_id,d.site_id)=(c.tenant_id,c.site_id)
        ORDER BY 1 DESC LIMIT 1
    ) h ON true LEFT JOIN secpal.duty_capture p ON
        (p.tenant_id,p.site_id,p.membership_id,p.endpoint_id,p.request_id)=(c.tenant_id,c.site_id,c.membership_id,c.endpoint_id,request)
    LEFT JOIN secpal.duty_gap g ON (g.tenant_id,g.site_id)=(c.tenant_id,c.site_id)
        AND g.retry=sha256(uuid_send(c.membership_id)||uuid_send(c.endpoint_id)||uuid_send(request))
$$;

-- An explicitly authorized order is scoped to an exact set of receipts,
-- periods and hold versions. Neither a release nor a change in evidence
-- silently reactivates an older order.
CREATE TABLE secpal.duty_erasure (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    declaration uuid NOT NULL,
    membership_id uuid NOT NULL,
    request_id uuid NOT NULL,
    revision bytea NOT NULL CHECK (octet_length(revision)=32),
    mandate bytea NOT NULL CHECK (octet_length(mandate)=32),
    recorded timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,site_id,membership_id,request_id),
    UNIQUE (tenant_id,site_id,declaration,revision,membership_id,mandate),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
ALTER TABLE secpal.duty_erasure ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_erasure FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_erasure TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_erasure FOR SELECT TO secpal_backup USING (true);
CREATE POLICY erasure_read ON secpal.duty_erasure FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_retention',true));
GRANT SELECT ON secpal.duty_erasure TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_erasure TO secpal_runtime;

CREATE FUNCTION secpal.duty_erase_mandate(organization uuid, location uuid, member uuid, decision_at timestamptz)
RETURNS bytea LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT t.id,t.installation_id,t.authority_epoch,secpal.business_date(t.business_time_zone,decision_at) AS today
        FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
        WHERE t.id=organization AND s.id=$2 AND s.deactivated_at IS NULL
    )
    SELECT (
        SELECT sha256(convert_to(jsonb_agg(jsonb_build_array(a.id,a.role_id,a.tenant_epoch,a.identity_epoch,
            extract(epoch FROM a.valid_from),extract(epoch FROM a.valid_until),a.site_id,a.establishment_id)
            ORDER BY a.id) FILTER (WHERE (r.duty_actions & 16)=16)::text,'UTF8'))
        FROM scope t JOIN secpal.tenant_membership m ON (m.tenant_id,m.tenant_epoch)=(t.id,t.authority_epoch)
            AND m.id=$3 AND m.state='active'
        JOIN secpal.live_user_identity u ON (u.installation_id,u.account_id)=(t.installation_id,m.account_id)
            AND u.state='active'
        JOIN secpal.tenant_assignment a ON (a.tenant_id,a.scope_tenant_id,a.membership_id,a.tenant_epoch,a.identity_epoch)
            =(t.id,t.id,m.id,t.authority_epoch,u.authority_epoch)
        JOIN secpal.tenant_role r ON (r.tenant_id,r.id)=(t.id,a.role_id)
        WHERE a.revoked_at IS NULL AND a.valid_from<=decision_at
            AND (a.valid_until IS NULL OR a.valid_until>decision_at)
            AND secpal.employment_assignment_active(a,t.today)
            AND (a.site_id IS NULL OR a.site_id=$2)
            AND (a.establishment_id IS NULL OR EXISTS (
                SELECT FROM secpal.site_establishment b
                WHERE (b.tenant_id,b.site_id,b.establishment_id)=(t.id,$2,a.establishment_id)
                AND b.initial_access_boundary AND b.access_withdrawn_at IS NULL
                AND b.starts_on<=t.today AND (b.ends_before IS NULL OR t.today<b.ends_before)))
        GROUP BY m.id HAVING (bit_or(r.duty_actions) & 16)=16
            AND (bit_or(r.permissions) & ((33::bigint << 53) | 262144 | 16777216))=((33::bigint << 53) | 262144 | 16777216))
$$;
REVOKE ALL ON FUNCTION secpal.duty_erase_mandate(uuid,uuid,uuid,timestamptz) FROM PUBLIC;

CREATE FUNCTION secpal.duty_periods(organization uuid)
RETURNS TABLE(location uuid,category text,duration integer,version uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT ON (site_id,purpose) site_id,purpose,days,request_id FROM secpal.duty_period
    WHERE tenant_id=organization ORDER BY site_id,purpose,ordinal DESC
$$;
REVOKE ALL ON FUNCTION secpal.duty_periods(uuid) FROM PUBLIC;

-- Only the terminal version determines whether a notice is still needed.
-- Superseded expiry dates cannot end or extend the replacement's lifetime.
CREATE FUNCTION secpal.duty_lifecycle(organization uuid, decision_at timestamptz DEFAULT statement_timestamp())
RETURNS TABLE(location uuid,area uuid,original uuid,members uuid[],started timestamptz,latest timestamptz,
    category text,photos boolean,reports boolean,movements boolean,notice_state text,notice_end timestamptz,
    last_version timestamptz,awaiting boolean,stock_pending boolean,stock_binding text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT g.location,g.area,g.original,g.members,g.started,
        CASE WHEN g.category='notice' AND n.kind='notice' AND (n.deadline IS NULL OR n.deadline>decision_at)
            THEN NULL ELSE greatest(g.latest,n.deadline,m.accepted) END,
        g.category,g.photos,g.reports,g.movements OR m.expected>0,
        CASE WHEN g.category='notice' THEN CASE WHEN n.kind='withdrawn' THEN 'withdrawn'
            WHEN n.deadline IS NULL THEN 'indefinite' WHEN n.deadline>decision_at THEN 'active'
            ELSE 'expired' END END,
        CASE WHEN n.kind='withdrawn' THEN n.received ELSE n.deadline END,n.received,
        EXISTS (
            SELECT FROM secpal.duty_report sent
            WHERE (sent.tenant_id,sent.site_id,sent.declaration)=(organization,g.location,g.original)
                AND sent.state='delivered' AND NOT EXISTS (
                    SELECT FROM secpal.duty_report ack WHERE (ack.tenant_id,ack.site_id,ack.declaration,ack.point)=
                        (organization,g.location,g.original,sent.point) AND ack.state='acknowledged')),
        m.expected<>m.confirmed OR (m.expected=0 AND
            d.document::jsonb @? '$.brief.stock.units[*] ? (@.pending == true)'),m.binding
    FROM secpal.duty_groups(organization) g
    JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(organization,g.location,g.original)
    LEFT JOIN LATERAL (
        SELECT v.kind,v.received,CASE WHEN v.kind='notice'
            THEN v.received + (v.document::jsonb->'statement'->>'minutes')::int*interval '1 minute' END AS deadline
        FROM secpal.duty_event v WHERE v.tenant_id=organization AND v.site_id=g.location AND v.id=ANY(g.members)
            AND g.category='notice' ORDER BY v.position DESC LIMIT 1
    ) n ON true
    CROSS JOIN LATERAL (
        SELECT count(*) expected,count(p.event_id) confirmed,max(e.received) accepted,
            string_agg(encode(sha256(e.checkpoint||p.ciphertext),'hex'),',' ORDER BY e.id) AS binding
        FROM jsonb_array_elements(d.document::jsonb->'brief'->'stock'->'movements') src
        LEFT JOIN secpal.equipment_event e ON (e.tenant_id,e.site_id,e.id)=(organization,g.location,(src->>'id')::uuid)
            AND e.state='accepted' AND NOT coalesce((e.document->>'historical')::boolean,false)
        LEFT JOIN secpal.equipment_part p ON (p.tenant_id,p.site_id,p.event_id,p.kind)=
            (organization,g.location,coalesce(e.batch_id,e.id),'proof')
    ) m
$$;
REVOKE ALL ON FUNCTION secpal.duty_lifecycle(uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_lifecycle(uuid,timestamptz) TO secpal_runtime;

CREATE FUNCTION secpal.duty_disposition(organization uuid, decision_at timestamptz DEFAULT statement_timestamp())
RETURNS TABLE (location uuid, area uuid, original uuid, members uuid[], latest timestamptz, purposes text[],
    revision bytea, eligible timestamptz, held boolean, pending boolean, ordered boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH current_periods AS MATERIALIZED (SELECT * FROM secpal.duty_periods(organization)),
    facts AS (
        SELECT g.*,array_remove(ARRAY[g.category,'proof',CASE WHEN g.photos THEN 'photo' END,
            CASE WHEN g.movements THEN 'movement' END,CASE WHEN g.reports THEN 'report' END],NULL) AS purposes,
            h.ordinal,h.review_at IS NOT NULL AS held,
            g.latest IS NULL OR g.awaiting OR g.stock_pending OR EXISTS (
                SELECT FROM secpal.duty_event d
                CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') c
                WHERE (d.tenant_id,d.site_id,d.id)=(organization,g.location,g.original)
                AND NOT EXISTS (SELECT FROM secpal.duty_event k WHERE
                    (k.tenant_id,k.site_id,k.target)=(organization,g.location,g.original) AND k.kind='cancelled')
                AND ((c->>'journal' IS NOT NULL AND NOT EXISTS (SELECT FROM secpal.duty_journal j
                    WHERE (j.tenant_id,j.site_id,j.declaration,j.point)=(organization,g.location,g.original,(c->>'point')::uuid)))
                OR (c->>'report'='true' AND NOT EXISTS (SELECT FROM secpal.duty_report r
                    WHERE (r.tenant_id,r.site_id,r.declaration,r.point)=(organization,g.location,g.original,(c->>'point')::uuid)
                      AND r.state IN ('delivered','acknowledged'))))
            ) AS pending
        FROM secpal.duty_lifecycle(organization,decision_at) g
        LEFT JOIN LATERAL (SELECT ordinal,review_at FROM secpal.duty_hold h
            WHERE (h.tenant_id,h.site_id,h.declaration)=(organization,g.location,g.original)
            ORDER BY ordinal DESC LIMIT 1) h ON true
    ), decisions AS (
        SELECT f.*,p.duration,
            sha256(convert_to(jsonb_build_array(f.members,extract(epoch FROM f.latest),f.purposes,f.ordinal,p.versions,f.stock_binding,f.pending)::text,'UTF8')) AS revision
        FROM facts f CROSS JOIN LATERAL (
            SELECT CASE WHEN count(rule.duration)=count(*) THEN max(rule.duration) END AS duration,
                array_agg(rule.version ORDER BY item) AS versions
            FROM unnest(f.purposes) item LEFT JOIN LATERAL (
                SELECT v.duration,v.version FROM current_periods v
                WHERE v.duration IS NOT NULL AND (v.location IS NULL OR v.location=f.location) AND v.category IN ('all',item)
                ORDER BY v.location IS NULL,v.category='all' LIMIT 1
            ) rule ON true
        ) p
    )
    SELECT d.location,d.area,d.original,d.members,d.latest,d.purposes,d.revision,
        d.latest+d.duration*interval '24 hours',d.held,d.pending,NOT d.pending AND NOT d.held AND EXISTS (
            SELECT FROM secpal.duty_erasure e WHERE (e.tenant_id,e.site_id,e.declaration,e.revision)=
                (organization,d.location,d.original,d.revision) AND e.mandate=secpal.duty_erase_mandate(organization,d.location,e.membership_id,decision_at))
    FROM decisions d
$$;
REVOKE ALL ON FUNCTION secpal.duty_disposition(uuid,timestamptz) FROM PUBLIC;

CREATE FUNCTION secpal.duty_disposal()
RETURNS TABLE(original uuid, revision bytea, pending boolean, ordered boolean, authority_pending boolean, mandate bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT d.original,CASE WHEN NOT d.held AND NOT d.pending AND d.eligible<=statement_timestamp() THEN d.revision END,
        d.pending,d.ordered,NOT d.ordered AND NOT d.pending AND NOT d.held AND EXISTS(SELECT FROM secpal.duty_erasure e WHERE
            (e.tenant_id,e.site_id,e.declaration,e.revision)=(secpal.guard_tenant(),d.location,d.original,d.revision)),
        secpal.duty_erase_mandate(secpal.guard_tenant(),d.location,secpal.guard_membership(),statement_timestamp())
    FROM secpal.duty_disposition(secpal.guard_tenant()) d
    WHERE d.location::text=current_setting('secpal.duty_retention',true)
        AND secpal.duty_erase_mandate(secpal.guard_tenant(),d.location,secpal.guard_membership(),statement_timestamp()) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION secpal.duty_disposal() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_disposal() TO secpal_runtime;
CREATE POLICY erasure_write ON secpal.duty_erasure FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_retention',true)
    AND membership_id=(SELECT secpal.guard_membership()) AND EXISTS (
        SELECT FROM secpal.duty_disposal() allowed WHERE (allowed.original,allowed.revision)=(duty_erasure.declaration,duty_erasure.revision)
        AND allowed.mandate=duty_erasure.mandate AND NOT allowed.ordered));

CREATE FUNCTION secpal.duty_policy_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(jsonb_agg(jsonb_build_array(location,category,duration,version)
        ORDER BY location NULLS FIRST,category COLLATE "C"),'[]'::jsonb) FROM secpal.duty_periods(organization)
$$;
REVOKE ALL ON FUNCTION secpal.duty_policy_snapshot(uuid) FROM PUBLIC;

ALTER FUNCTION secpal.guard_custody_snapshot(uuid) RENAME TO duty_live_snapshot;
REVOKE ALL ON FUNCTION secpal.duty_live_snapshot(uuid) FROM secpal_backup;
CREATE FUNCTION secpal.guard_custody_snapshot(organization uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH live AS MATERIALIZED (SELECT secpal.duty_live_snapshot(organization) AS prior)
    SELECT prior || jsonb_build_object(
        'dutyPolicies',secpal.duty_policy_snapshot(organization),
        'dutyOrders',coalesce((SELECT jsonb_agg(jsonb_build_object('site',d.location,'original',d.original,
                'members',d.members,'purposes',d.purposes,'held',d.held,'pending',d.pending,
                'latest',to_char(d.latest AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
                ORDER BY d.location,d.original)
            FROM secpal.duty_disposition(organization) d WHERE d.ordered),'[]'::jsonb),
        'duty',coalesce((SELECT jsonb_agg(row_data ORDER BY (row_data->>'site')::uuid,(row_data->>'position')::bigint)
            FROM (
                SELECT value AS row_data FROM jsonb_array_elements(prior->'duty')
                UNION ALL
                SELECT jsonb_build_object('tenant',g.tenant_id,'site',g.site_id,'erased',true,'position',g.position::text,
                    'leaf',encode(g.leaf,'hex'),'predecessor',encode(g.predecessor,'hex'),'checkpoint',encode(g.checkpoint,'hex'))
                FROM secpal.duty_gap g WHERE g.tenant_id=organization
            ) items),'[]'::jsonb))
    FROM live
$$;
REVOKE ALL ON FUNCTION secpal.guard_custody_snapshot(uuid) FROM PUBLIC, secpal_runtime;
GRANT EXECUTE ON FUNCTION secpal.guard_custody_snapshot(uuid) TO secpal_backup;

CREATE FUNCTION secpal.duty_purge(organization uuid, batch integer)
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
REVOKE ALL ON FUNCTION secpal.duty_purge(uuid,integer) FROM PUBLIC, secpal_runtime, secpal_backup;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='secpal_guard_retention') THEN
        GRANT EXECUTE ON FUNCTION secpal.duty_purge(uuid,integer) TO secpal_guard_retention;
    END IF;
END;
$$;
