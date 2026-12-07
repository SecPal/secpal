-- SPDX-FileCopyrightText: NOASSERTION
-- SPDX-License-Identifier: AGPL-3.0-only

BEGIN;
SET LOCAL ROLE secpal_migration;

-- Exercise the exact deployed function body with a synthetic future clock in
-- this transaction. Evidence rows and trusted checkpoint bytes are untouched.
SELECT pg_get_functiondef('secpal.guard_purge(uuid,integer)'::regprocedure) AS native_definition
\gset
SELECT replace(:'native_definition', 'statement_timestamp()', '(statement_timestamp() + interval ''400 days'')')
\gexec

SET LOCAL ROLE secpal_guard_retention;
SELECT coalesce(jsonb_agg(jsonb_build_array(entry_id, encode(last_checkpoint, 'hex'))), '[]'::jsonb) AS receipts
FROM secpal.guard_purge(:'guard_tenant', 10)
\gset
SELECT (jsonb_array_length(:'receipts'::jsonb) = 1 AND :'receipts'::jsonb->0->>0 = :'guard_purge_id') AS purge_ok
\gset
\if :purge_ok
\else
  \quit 1
\endif
SET LOCAL ROLE secpal_backup;
SELECT (EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id = :'guard_held')
    AND NOT EXISTS (SELECT FROM secpal.guard_evidence WHERE entry_id = :'guard_purge_id')
    AND NOT EXISTS (SELECT FROM secpal.guard_request WHERE entry_id = :'guard_purge_id')
    AND NOT EXISTS (SELECT FROM secpal.guard_entry WHERE id = :'guard_purge_id')) AS retention_ok
\gset
\if :retention_ok
\else
  \quit 1
\endif
SET LOCAL ROLE secpal_migration;
SELECT :'native_definition'
\gexec
COMMIT;
SELECT :'receipts'::jsonb->0->>1;
