-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A new entry still has exactly one source. Several inspections may
-- independently refer to the same existing equipment journal entry.
ALTER TABLE secpal.duty_journal ADD COLUMN linked_movement uuid;
ALTER TABLE secpal.duty_journal DROP CONSTRAINT duty_journal_tenant_id_site_id_entry_id_key;
CREATE UNIQUE INDEX duty_journal_created_entry ON secpal.duty_journal(tenant_id,site_id,entry_id)
    WHERE linked_movement IS NULL;

-- Matching requires a handler with both journal and stock access. Return
-- only aggregate coverage, retaining the earlier two-column interface.
CREATE FUNCTION secpal.duty_journal_staff(location uuid, personal boolean)
RETURNS TABLE (entries boolean, matters boolean, movements boolean)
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
    SELECT count(*)>0,coalesce(bool_or((rights & 1073741824)<>0),false),
        coalesce(bool_or((rights & (1::bigint << 41))<>0),false)
    FROM workers WHERE (rights & required)=required
$$;
REVOKE ALL ON FUNCTION secpal.duty_journal_staff(uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secpal.duty_journal_staff(uuid,boolean) TO secpal_runtime;

CREATE OR REPLACE FUNCTION secpal.duty_journal_coverage(location uuid, personal boolean)
RETURNS TABLE (entries boolean, matters boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.entries,s.matters FROM secpal.duty_journal_staff(location,personal) s
$$;

ALTER POLICY duty_journal_write ON secpal.duty_journal WITH CHECK (
    tenant_id=(SELECT secpal.guard_tenant()) AND site_id::text=current_setting('secpal.duty_site',true)
    AND membership_id=(SELECT secpal.guard_membership())
    AND EXISTS (
        SELECT FROM secpal.duty_event d
        JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.book_id)=(d.tenant_id,d.site_id,d.book_id)
        CROSS JOIN LATERAL jsonb_array_elements(d.document::jsonb->'statement'->'checks') a
        WHERE (d.tenant_id,d.site_id,d.id)=(duty_journal.tenant_id,duty_journal.site_id,duty_journal.declaration)
            AND (d.membership_id=duty_journal.membership_id OR EXISTS (
                SELECT FROM secpal.duty_journal_staff(d.site_id,true) auth
                WHERE CASE WHEN duty_journal.linked_movement IS NOT NULL THEN auth.movements
                    WHEN e.matter_state='open' THEN auth.matters ELSE auth.entries END))
            AND d.kind IN ('accepted','refused') AND (a->>'point')::uuid=duty_journal.point
            AND a->>'state'='exception' AND a->>'source' IS NULL
            AND a->>'journal'=CASE WHEN e.matter_state='open' THEN 'matter' ELSE 'entry' END
            AND (e.id,e.last_event)=(duty_journal.entry_id,duty_journal.version)
            AND CASE WHEN duty_journal.linked_movement IS NULL THEN
                a->>'movement' IS NULL AND e.creator_membership=duty_journal.membership_id
                    AND e.last_received=duty_journal.posted
            ELSE a->>'journal'='entry' AND (a->>'movement')::uuid=duty_journal.linked_movement
                AND d.document::jsonb->'capture' IS NOT NULL AND duty_journal.posted>=d.received
                AND (d.document::jsonb->'brief'->'stock'->>'journalBook')::uuid=d.book_id
                AND EXISTS (SELECT FROM jsonb_array_elements(d.document::jsonb->'brief'->'stock'->'movements') m
                    WHERE (m->>'id')::uuid=duty_journal.linked_movement)
                AND EXISTS (SELECT FROM secpal.duty_movements(d.tenant_id,d.site_id,ARRAY[duty_journal.linked_movement]) b
                    WHERE (b.book,b.entry,b.version)=(d.book_id,e.id,e.last_event))
            END
            AND e.recipient_membership IS NULL AND e.offline_review IS NULL AND NOT e.cancelled));
