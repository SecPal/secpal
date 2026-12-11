-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.installation ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;

CREATE TABLE secpal.identity_account (
    id uuid PRIMARY KEY,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE secpal.identity_credential (
    id bytea PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 1023),
    account_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    public_key bytea UNIQUE NOT NULL,
    signature_counter bigint NOT NULL CHECK (signature_counter BETWEEN 0 AND 4294967295),
    aaguid uuid NOT NULL CHECK (aaguid <> '00000000-0000-0000-0000-000000000000'),
    metadata_serial integer NOT NULL CHECK (metadata_serial > 0),
    attested_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE secpal.installation_identity_authority (
    installation_id uuid PRIMARY KEY REFERENCES secpal.installation (id),
    account_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    independent_authenticators_confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNLOGGED TABLE secpal.identity_bootstrap (
    installation_id uuid PRIMARY KEY REFERENCES secpal.installation (id),
    id uuid UNIQUE NOT NULL,
    account_id uuid NOT NULL,
    origin text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    token_hash bytea CHECK (octet_length(token_hash) = 32),
    browser_hash bytea CHECK (octet_length(browser_hash) = 32),
    registration_options text,
    registration_step integer CHECK (registration_step IN (1, 2)),
    registration_expires_at timestamptz,
    CHECK ((token_hash IS NULL) <> (browser_hash IS NULL)),
    CHECK ((registration_options IS NULL AND registration_step IS NULL AND registration_expires_at IS NULL)
        OR (registration_options IS NOT NULL AND registration_step IS NOT NULL AND registration_expires_at IS NOT NULL
            AND browser_hash IS NOT NULL AND registration_expires_at <= expires_at))
);

CREATE UNLOGGED TABLE secpal.identity_bootstrap_credential (
    bootstrap_id uuid NOT NULL REFERENCES secpal.identity_bootstrap (id) ON DELETE CASCADE,
    step integer NOT NULL CHECK (step IN (1, 2)),
    id bytea NOT NULL CHECK (octet_length(id) BETWEEN 1 AND 1023),
    public_key bytea NOT NULL,
    registration_options text NOT NULL,
    registration_response text NOT NULL,
    PRIMARY KEY (bootstrap_id, step),
    UNIQUE (bootstrap_id, id),
    UNIQUE (bootstrap_id, public_key)
);

CREATE UNLOGGED TABLE secpal.identity_login_challenge (
    hash bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    process_id uuid NOT NULL,
    options text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE UNLOGGED TABLE secpal.identity_session (
    hash bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    account_id uuid NOT NULL REFERENCES secpal.identity_account (id),
    process_id uuid NOT NULL,
    expires_at timestamptz NOT NULL
);

GRANT SELECT ON secpal.identity_account, secpal.identity_credential,
    secpal.installation_identity_authority TO secpal_runtime, secpal_backup;
GRANT UPDATE (signature_counter) ON secpal.identity_credential TO secpal_runtime;
GRANT SELECT ON secpal.identity_bootstrap, secpal.identity_bootstrap_credential TO secpal_runtime;
GRANT UPDATE (token_hash, browser_hash, registration_options, registration_step, registration_expires_at)
    ON secpal.identity_bootstrap TO secpal_runtime;
GRANT INSERT ON secpal.identity_bootstrap_credential TO secpal_runtime;
GRANT SELECT, INSERT, DELETE ON secpal.identity_login_challenge, secpal.identity_session TO secpal_runtime;
-- Keep existing dump jobs functional during the rollout. Updated jobs omit all transient data
-- with pg_dump --no-unlogged-table-data.
GRANT SELECT ON secpal.identity_bootstrap, secpal.identity_bootstrap_credential,
    secpal.identity_login_challenge, secpal.identity_session TO secpal_backup;
