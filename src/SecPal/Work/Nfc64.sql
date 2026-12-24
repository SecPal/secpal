-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Embedded only in the isolated qualification server. Never extend the
-- product package allowlist or reinterpret an existing installation.
CREATE TABLE secpal.nfc64_installation (
    installation_id uuid PRIMARY KEY REFERENCES secpal.installation (id),
    database_oid oid NOT NULL
);
INSERT INTO secpal.nfc64_installation
    SELECT id, (SELECT oid FROM pg_database WHERE datname = current_database()) FROM secpal.installation;
GRANT SELECT ON secpal.nfc64_installation TO secpal_runtime;

ALTER TABLE secpal.installation_identity_continuity
    ADD CHECK (origin = 'https://nfc64.product.preview.secpal.dev');

ALTER TABLE secpal.work_endpoint
    DROP CONSTRAINT work_endpoint_application_id_check,
    ALTER COLUMN application_id SET NOT NULL,
    ADD CHECK (application_id = 'io.secpal.nfc64' AND application_version = 2026122401
        AND application_signer = decode('2a962cccfc6708cac088804703f11704cf0c2568b563d925c42957f58899f7d2', 'hex'));
