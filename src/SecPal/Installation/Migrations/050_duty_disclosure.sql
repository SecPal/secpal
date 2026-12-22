-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A disclosure can verify one accepted personal archive. Held originals and
-- other workers' captures stay outside the personal evidence path.
CREATE POLICY duty_verified_original ON secpal.duty_capture FOR SELECT TO secpal_runtime USING (
    declaration IS NOT NULL AND declaration=request_id AND tenant_id=(SELECT secpal.guard_tenant())
    AND membership_id=(SELECT secpal.guard_membership()) AND site_id::text=current_setting('secpal.duty_site',true)
    AND declaration::text=current_setting('secpal.duty_original',true));
GRANT SELECT ON secpal.duty_capture TO secpal_runtime;
