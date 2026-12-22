-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_role DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (permissions BETWEEN 1 AND 4611686018427387903);

-- Only return which kinds of work have a current handler. No directory,
-- assignment identifiers or counts cross this boundary.
CREATE FUNCTION secpal.duty_journal_coverage(location uuid, personal boolean)
RETURNS TABLE (entries boolean, matters boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT t.id,t.installation_id,t.authority_epoch,
            secpal.business_date(t.business_time_zone,statement_timestamp()) AS today,
            ((257::bigint << 53) | 262144 | 16777216 | 33554432) AS required
        FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
        WHERE t.id=secpal.guard_tenant() AND $1::text=current_setting('secpal.duty_site',true)
            AND s.id=$1 AND s.deactivated_at IS NULL
    ), workers AS (
        SELECT m.id,bit_or(r.permissions) AS rights,t.required
        FROM scope t JOIN secpal.tenant_membership m ON (m.tenant_id,m.tenant_epoch)=(t.id,t.authority_epoch)
            AND m.state='active'
        JOIN secpal.live_user_identity u ON (u.installation_id,u.account_id)=(t.installation_id,m.account_id)
            AND u.state='active'
        JOIN secpal.tenant_assignment a ON (a.tenant_id,a.scope_tenant_id,a.membership_id,a.tenant_epoch,a.identity_epoch)
            = (t.id,t.id,m.id,t.authority_epoch,u.authority_epoch)
        JOIN secpal.tenant_role r ON (r.tenant_id,r.id)=(t.id,a.role_id)
        WHERE (NOT personal OR m.id=secpal.guard_membership())
            AND a.revoked_at IS NULL AND a.valid_from<=statement_timestamp()
            AND (a.valid_until IS NULL OR a.valid_until>statement_timestamp())
            AND secpal.employment_assignment_active(a,t.today)
            AND (a.site_id IS NULL OR a.site_id=$1)
            AND (a.establishment_id IS NULL OR EXISTS (
                SELECT FROM secpal.site_establishment b
                WHERE (b.tenant_id,b.site_id,b.establishment_id)=(t.id,$1,a.establishment_id)
                AND b.initial_access_boundary AND b.access_withdrawn_at IS NULL
                AND b.starts_on<=t.today AND (b.ends_before IS NULL OR t.today<b.ends_before)))
        GROUP BY m.id,t.required
    )
    SELECT count(*)>0,coalesce(bool_or((rights & 1073741824)<>0),false)
    FROM workers WHERE (rights & required)=required
$$;
REVOKE ALL ON FUNCTION secpal.duty_journal_coverage(uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_journal_coverage(uuid,boolean) TO secpal_runtime;

CREATE INDEX duty_journal_sources ON secpal.duty_event(tenant_id,site_id,position)
    WHERE kind IN ('accepted','refused') AND document::jsonb @? '$.statement.checks[*].journal';

-- The immutable declaration is the outbox. Each configured new finding can
-- have one posting receipt, including after a lost response or late sync.
CREATE TABLE secpal.duty_journal (
    tenant_id uuid NOT NULL,
    site_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    declaration uuid NOT NULL,
    point uuid NOT NULL,
    entry_id uuid NOT NULL,
    version uuid NOT NULL,
    posted timestamptz NOT NULL,
    proof text NOT NULL CHECK (proof <> ''),
    PRIMARY KEY (tenant_id,site_id,declaration,point),
    UNIQUE (tenant_id,site_id,entry_id),
    FOREIGN KEY (tenant_id,site_id,declaration) REFERENCES secpal.duty_event(tenant_id,site_id,id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES secpal.tenant_membership(tenant_id,id)
);
ALTER TABLE secpal.duty_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE secpal.duty_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY migration ON secpal.duty_journal TO secpal_migration USING (true);
CREATE POLICY backup ON secpal.duty_journal FOR SELECT TO secpal_backup USING (true);
CREATE POLICY duty_journal_read ON secpal.duty_journal FOR SELECT TO secpal_runtime USING (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true));
-- Require the actual recording and the signed source in this scope on
-- insertion. Their retention periods remain independent afterwards.
CREATE POLICY duty_journal_write ON secpal.duty_journal FOR INSERT TO secpal_runtime WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true)
    AND membership_id=(SELECT secpal.guard_membership())
    AND EXISTS (
        SELECT FROM secpal.duty_event d
        JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.book_id)=(d.tenant_id,d.site_id,d.book_id)
        CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') a
        WHERE (d.tenant_id,d.site_id,d.id)=(duty_journal.tenant_id,duty_journal.site_id,duty_journal.declaration)
            AND e.creator_membership=duty_journal.membership_id
            AND (d.membership_id=duty_journal.membership_id OR EXISTS (
                SELECT FROM secpal.duty_journal_coverage(d.site_id,true) auth
                WHERE CASE WHEN e.matter_state='open' THEN auth.matters ELSE auth.entries END))
            AND d.kind IN ('accepted','refused') AND (a->>'point')::uuid=duty_journal.point
            AND a->>'state'='exception' AND a->>'source' IS NULL
            AND a->>'journal'=CASE WHEN e.matter_state='open' THEN 'matter' ELSE 'entry' END
            AND (e.id,e.last_event,e.last_received)=(duty_journal.entry_id,duty_journal.version,duty_journal.posted)
            AND e.recipient_membership IS NULL AND e.offline_review IS NULL AND NOT e.cancelled));
GRANT SELECT ON secpal.duty_journal TO secpal_backup;
GRANT SELECT, INSERT ON secpal.duty_journal TO secpal_runtime;

-- A recorded matter now belongs to the logbook and follows its lifecycle.
ALTER FUNCTION secpal.duty_point_links(uuid,uuid,uuid) RENAME TO duty_explicit_links;
CREATE FUNCTION secpal.duty_point_links(org uuid, location uuid, book uuid)
RETURNS TABLE (entry_id uuid, point_id uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT * FROM secpal.duty_explicit_links(org,location,book)
    UNION
    SELECT j.entry_id,j.point FROM secpal.duty_journal j
    JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.id)=(j.tenant_id,j.site_id,j.entry_id)
    WHERE (e.tenant_id,e.site_id,e.book_id)=(org,location,book)
      AND e.matter_state='open' AND e.recipient_membership IS NULL AND e.offline_review IS NULL AND NOT e.cancelled
$$;
REVOKE ALL ON FUNCTION secpal.duty_point_links(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_point_links(uuid,uuid,uuid) TO secpal_runtime;
