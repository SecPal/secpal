-- SPDX-FileCopyrightText: NOASSERTION
-- SPDX-License-Identifier: AGPL-3.0-only

-- Run with -Atq -v guard_tenant=<uuid> under the protected backup authority.
-- The lock ensures the snapshot is taken after any in-flight purge commits or rolls back.
-- The file contains protected content and must be treated like a backup.
BEGIN;
SET LOCAL statement_timeout = '60s';
SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(:'guard_tenant'::uuid), 'hex'), 0))
\g /dev/null
SELECT coalesce(jsonb_agg(jsonb_build_object(
    'tenant', tenant_id, 'site', site_id, 'entry', entry_id, 'event', id, 'position', position::text,
    'received', to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'kind', kind, 'recipient', recipient_membership, 'document', document,
    'nonce', encode(nonce, 'hex'), 'leaf', encode(leaf, 'hex'), 'root', encode(root, 'hex'),
    'predecessor', encode(predecessor, 'hex'), 'digest', encode(checkpoint, 'hex')
) ORDER BY tenant_id, site_id, entry_id, position), '[]'::jsonb)
FROM secpal.guard_evidence WHERE tenant_id = :'guard_tenant'::uuid;
COMMIT;
