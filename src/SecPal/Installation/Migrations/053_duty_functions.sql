-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Duty inspection is independent of the issue and return policies.
-- No previously applied version requires a functional check.
ALTER TABLE secpal.duty_plan ADD COLUMN function_kinds text[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(function_kinds) <= 4 AND array_position(function_kinds, NULL) IS NULL
        AND function_kinds <@ ARRAY['radio','equipment','key','keyset']::text[]
        AND (NOT inherit OR cardinality(function_kinds) = 0));
