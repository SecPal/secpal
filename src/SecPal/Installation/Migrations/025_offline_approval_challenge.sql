-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE secpal.tenant_hardware_challenge DROP CONSTRAINT tenant_hardware_challenge_purpose_check,
    ADD CONSTRAINT tenant_hardware_challenge_purpose_check
        CHECK (purpose IN ('enroll-proof', 'register', 'prove', 'establish', 'approve-set', 'approve-replacement',
            'verify-replacement-survivor', 'request-tenant-recovery', 'approve-tenant-recovery',
            'bootstrap-work-endpoint', 'manage-work-endpoint', 'revoke-work-endpoint', 'configure-offline-work'));
