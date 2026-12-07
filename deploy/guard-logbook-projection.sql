-- SPDX-FileCopyrightText: NOASSERTION
-- SPDX-License-Identifier: AGPL-3.0-only

-- Must return zero. Run in the isolated restore with backup read authority
-- before evaluating operational identities and re-admitting the guard logbook.
SET ROLE secpal_backup;
SELECT count(*)
FROM secpal.guard_entry e
LEFT JOIN LATERAL (
    SELECT * FROM secpal.guard_evidence v WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
    ORDER BY v.position DESC LIMIT 1
) head ON true
LEFT JOIN LATERAL (
    SELECT * FROM secpal.guard_evidence v WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
        AND v.kind IN ('recorded', 'supplemented', 'corrected') ORDER BY v.position DESC LIMIT 1
) current_content ON true
LEFT JOIN LATERAL (
    SELECT v.kind FROM secpal.guard_evidence v WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
        AND v.kind IN ('held', 'released') ORDER BY v.position DESC LIMIT 1
) hold ON true
LEFT JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
LEFT JOIN secpal.guard_entry matter ON (matter.tenant_id, matter.site_id, matter.id) = (e.tenant_id, e.site_id, e.matter_id)
WHERE e.last_event IS DISTINCT FROM head.id OR e.last_change IS DISTINCT FROM current_content.id
    OR e.book_id IS DISTINCT FROM (first.document->>3)::uuid
    OR e.creator_membership IS DISTINCT FROM (first.document->>9)::uuid
    OR e.recipient_membership IS DISTINCT FROM (first.document->>17)::uuid
    OR e.category_id IS DISTINCT FROM (first.document->>15)::uuid
    OR e.template_version IS DISTINCT FROM (first.document->>16)::uuid
    OR e.matter_id IS DISTINCT FROM (first.document->>18)::uuid
    OR e.matter_state IS DISTINCT FROM head.document->>19
    OR e.matter_id IS NOT NULL AND (matter.matter_id IS DISTINCT FROM matter.id
        OR e.recipient_membership IS DISTINCT FROM matter.recipient_membership)
    OR e.hold IS DISTINCT FROM (hold.kind IS NOT DISTINCT FROM 'held')
    OR e.occurred_at IS DISTINCT FROM (current_content.document->>12)::timestamptz
    OR e.last_received IS DISTINCT FROM head.received_at
    OR e.cancelled IS DISTINCT FROM EXISTS (SELECT FROM secpal.guard_evidence v
        WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id) AND v.kind = 'cancelled');
RESET ROLE;
