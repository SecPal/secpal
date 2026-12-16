-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Separate online actions from the original bigint and the offline grants.
-- Recovery (016) looks up its three bootstrap roles by exact legacy mask.
-- Those masks must always denote the same authority, including on recovery.
ALTER TABLE secpal.tenant_role
    ADD COLUMN duty_actions integer NOT NULL DEFAULT 0 CHECK (duty_actions BETWEEN 0 AND 63),
    DROP CONSTRAINT tenant_role_permissions_check,
    ADD CONSTRAINT tenant_role_permissions_check CHECK (
        permissions BETWEEN 0 AND 4611686018427387903
        AND (permissions > 0 OR duty_actions > 0)
        AND (duty_actions = 0 OR permissions NOT IN (31,65535,16777215)));
GRANT INSERT (duty_actions) ON secpal.tenant_role TO secpal_runtime;
