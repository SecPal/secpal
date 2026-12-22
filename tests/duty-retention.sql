-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Use only the synthetic warehouse. Project successive stages of the real
-- four-version notice into the past without waiting for the configured days.
-- No changed fixture survives this transaction.
BEGIN;
SET LOCAL ROLE secpal_migration;
DO $$
DECLARE
    org uuid;
    site uuid;
    root uuid;
    chain uuid[];
    last_notice timestamptz;
    probe uuid;
    receipt uuid;
    scheduled timestamptz;
BEGIN
    SELECT DISTINCT tenant_id,site_id INTO STRICT org,site FROM secpal.duty_erasure;
    SELECT original,members INTO STRICT root,chain FROM secpal.duty_lifecycle(org)
        WHERE location=site AND category='notice' AND cardinality(members)=4 AND notice_state='withdrawn';
    UPDATE secpal.duty_event SET received=received-interval '15 days'
        WHERE tenant_id=org AND site_id=site AND id=ANY(chain);
    IF NOT EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original=root AND held AND NOT pending
        AND eligible<statement_timestamp()) THEN RAISE EXCEPTION 'Missing hold after withdrawal'; END IF;
    DELETE FROM secpal.duty_hold WHERE tenant_id=org AND site_id=site AND declaration=root;
    DELETE FROM secpal.duty_event WHERE tenant_id=org AND site_id=site AND id=ANY(chain) AND kind='withdrawn';
    SELECT id,received INTO STRICT probe,last_notice FROM secpal.duty_event
        WHERE tenant_id=org AND site_id=site AND id=ANY(chain) ORDER BY position DESC LIMIT 1;
    IF NOT EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original=root AND pending AND eligible IS NULL)
        OR NOT EXISTS (SELECT FROM secpal.duty_lifecycle(org) WHERE original=root AND notice_state='active'
            AND notice_end=last_notice+interval '480 hours' AND latest IS NULL)
        THEN RAISE EXCEPTION 'Live correction lost before its expiry'; END IF;

    -- The first version lasts thirty days, the terminal correction twenty.
    -- At 21 days only the correction matters. Its retention clock just began.
    UPDATE secpal.duty_event SET received=received-interval '6 days'
        WHERE tenant_id=org AND site_id=site AND id=ANY(chain);
    scheduled := last_notice-interval '6 days'+interval '480 hours';
    IF NOT EXISTS (SELECT FROM secpal.duty_lifecycle(org) WHERE original=root AND notice_state='expired'
            AND notice_end=scheduled AND latest=scheduled)
        OR NOT EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original=root AND NOT pending
            AND eligible=scheduled+interval '240 hours' AND eligible>statement_timestamp())
        THEN RAISE EXCEPTION 'Incorrect start after corrected expiry'; END IF;
    DELETE FROM secpal.duty_event WHERE tenant_id=org AND site_id=site AND id=probe;
    IF NOT EXISTS (SELECT FROM secpal.duty_lifecycle(org) WHERE original=root AND notice_state='indefinite'
            AND notice_end IS NULL AND latest IS NULL)
        OR NOT EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original=root AND pending AND eligible IS NULL)
        THEN RAISE EXCEPTION 'An indefinite replacement became eligible'; END IF;

    SELECT r.declaration INTO STRICT receipt FROM secpal.duty_report r WHERE r.tenant_id=org
        AND r.site_id=site AND r.state='acknowledged' ORDER BY r.recorded LIMIT 1;
    DELETE FROM secpal.duty_report WHERE tenant_id=org AND site_id=site AND declaration=receipt AND state='acknowledged';
    IF NOT EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original=receipt AND pending)
        THEN RAISE EXCEPTION 'Cancellation hid outstanding acknowledgement'; END IF;

    -- A missing predecessor must also block an otherwise mature order.
    UPDATE secpal.duty_event SET document=jsonb_set(document::jsonb,'{brief,stock}',
        '{"units":[{"pending":true}],"movements":[]}')::text
    WHERE tenant_id=org AND site_id=site AND id IN (SELECT declaration FROM secpal.duty_erasure WHERE tenant_id=org);
    IF EXISTS (SELECT FROM secpal.duty_disposition(org) WHERE original IN
        (SELECT declaration FROM secpal.duty_erasure WHERE tenant_id=org) AND (NOT pending OR ordered))
        THEN RAISE EXCEPTION 'Missing stock predecessor released a group'; END IF;
END;
$$;
ROLLBACK;
