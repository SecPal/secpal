-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Must return zero. Run in the isolated restore with backup read authority
-- before evaluating operational identities and re-admitting the guard logbook.
SET ROLE secpal_backup;
SELECT count(*) FROM secpal.tenant WHERE secpal.guard_projection_inconsistent(id);
RESET ROLE;
