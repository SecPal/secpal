-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- An identity snapshot is historical. A logical restore has no live identity authority.
CREATE UNLOGGED TABLE secpal.installation_identity_continuity (
    installation_id uuid PRIMARY KEY REFERENCES secpal.installation (id),
    origin text NOT NULL,
    database_oid oid NOT NULL
);

CREATE VIEW secpal.live_installation_identity AS
SELECT i.id, c.origin
FROM secpal.installation AS i
JOIN secpal.installation_identity_continuity AS c ON c.installation_id = i.id
WHERE NOT i.identity_setup_required
    AND c.database_oid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database());

GRANT SELECT ON secpal.live_installation_identity TO secpal_runtime;
GRANT SELECT ON secpal.installation_identity_continuity TO secpal_backup;
