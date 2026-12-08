-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Run with -Atq -v guard_tenant=<uuid> under the protected backup authority.
-- The lock ensures the snapshot is taken after any in-flight purge commits or rolls back.
-- The file contains protected content and must be treated like a backup.
BEGIN;
SET LOCAL statement_timeout = '60s';
SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(:'guard_tenant'::uuid), 'hex'), 0))
\g /dev/null
SELECT secpal.guard_custody_snapshot(:'guard_tenant'::uuid);
COMMIT;
