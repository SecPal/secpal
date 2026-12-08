-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE secpal.installation (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    identity_setup_required boolean NOT NULL DEFAULT true
);

INSERT INTO secpal.installation DEFAULT VALUES;

GRANT SELECT ON secpal.installation TO secpal_runtime, secpal_backup;
