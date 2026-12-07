-- SPDX-FileCopyrightText: NOASSERTION
-- SPDX-License-Identifier: AGPL-3.0-only

-- Run under the protected backup authority. Treat the output like a backup.
SELECT coalesce(jsonb_agg(jsonb_build_object(
    'tenant', tenant_id, 'site', site_id, 'entry', entry_id, 'event', id, 'position', position::text,
    'received', to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'kind', kind, 'recipient', recipient_membership, 'document', document,
    'nonce', encode(nonce, 'hex'), 'leaf', encode(leaf, 'hex'), 'root', encode(root, 'hex'),
    'predecessor', encode(predecessor, 'hex'), 'digest', encode(checkpoint, 'hex')
) ORDER BY tenant_id, site_id, entry_id, position), '[]'::jsonb)
FROM secpal.guard_evidence;
