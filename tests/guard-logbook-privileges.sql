-- SPDX-FileCopyrightText: 2026 SecPal Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_class WHERE oid = 'secpal.duty_event'::regclass
            AND relrowsecurity AND relforcerowsecurity)
        OR has_table_privilege('secpal_runtime', 'secpal.duty_journal', 'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
        OR has_table_privilege('secpal_backup', 'secpal.duty_journal', 'INSERT,UPDATE,DELETE,TRUNCATE')
        OR has_table_privilege('secpal_runtime', 'secpal.duty_event', 'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
        OR has_any_column_privilege('secpal_runtime', 'secpal.duty_event', 'UPDATE')
        OR has_table_privilege('secpal_backup', 'secpal.duty_event', 'INSERT,UPDATE,DELETE,TRUNCATE')
        OR EXISTS (SELECT FROM pg_constraint WHERE conrelid='secpal.duty_event'::regclass AND contype='f'
            AND (confdeltype <> 'a' OR confupdtype <> 'a'))
    THEN RAISE EXCEPTION 'Duty originals must be immutable and scoped'; END IF;

    IF (SELECT count(*) FROM pg_class WHERE relnamespace = 'secpal'::regnamespace
        AND relname LIKE 'guard_%' AND relkind = 'r' AND relrowsecurity AND relforcerowsecurity) <> 14
    THEN RAISE EXCEPTION 'A guard table is missing forced row security'; END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('secpal_runtime', 'secpal_backup', 'secpal_guard_retention')
        AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
        OR EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
            WHERE r.rolname IN ('secpal_runtime', 'secpal_backup', 'secpal_guard_retention'))
        OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
            WHERE c.oid = 'secpal.guard_evidence'::regclass
                AND r.rolname IN ('secpal_runtime', 'secpal_backup', 'secpal_guard_retention'))
    THEN RAISE EXCEPTION 'A normal guard authority bypasses the intended roles'; END IF;

    IF has_table_privilege('secpal_runtime', 'secpal.guard_evidence', 'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
        OR has_any_column_privilege('secpal_runtime', 'secpal.guard_evidence', 'UPDATE')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_attachment', 'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
        OR has_any_column_privilege('secpal_runtime', 'secpal.guard_attachment', 'UPDATE')
        OR has_table_privilege('secpal_guard_retention', 'secpal.guard_attachment', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_entry', 'DELETE,TRUNCATE,TRIGGER')
        OR has_table_privilege('secpal_guard_retention', 'secpal.guard_evidence', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
        OR has_function_privilege('secpal_runtime', 'secpal.guard_purge(uuid,integer)', 'EXECUTE')
        OR has_function_privilege('secpal_backup', 'secpal.guard_purge(uuid,integer)', 'EXECUTE')
        OR NOT has_function_privilege('secpal_guard_retention', 'secpal.guard_purge(uuid,integer)', 'EXECUTE')
        OR has_function_privilege('secpal_runtime', 'secpal.guard_assert_evidence_recipient()', 'EXECUTE')
        OR has_function_privilege('secpal_runtime', 'secpal.guard_assert_matter_boundary()', 'EXECUTE')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_offline_custody_approval', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_private_transfer', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_private_spent', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
        OR has_function_privilege('secpal_runtime', 'secpal.private_revision(uuid,uuid,uuid)', 'EXECUTE')
        OR has_function_privilege('secpal_runtime', 'secpal.guard_offline_reviewer_revision(uuid,uuid,uuid)', 'EXECUTE')
        OR EXISTS (SELECT 1 FROM pg_constraint WHERE contype = 'f' AND confrelid IN
            ('secpal.guard_evidence'::regclass, 'secpal.guard_entry'::regclass) AND confdeltype <> 'a'
            AND NOT (conrelid IN ('secpal.guard_ots_export'::regclass, 'secpal.guard_attachment'::regclass)
                AND confrelid = 'secpal.guard_evidence'::regclass AND confdeltype = 'c'))
    THEN RAISE EXCEPTION 'A normal guard authority can mutate evidence indirectly'; END IF;

    IF has_table_privilege('secpal_guard_ots_publisher', 'secpal.guard_evidence', 'SELECT,INSERT,UPDATE,DELETE')
        OR has_table_privilege('secpal_guard_ots_publisher', 'secpal.guard_ots_export', 'SELECT,INSERT,UPDATE,DELETE')
        OR has_table_privilege('secpal_runtime', 'secpal.guard_ots_export', 'INSERT,UPDATE,DELETE')
        OR has_function_privilege('secpal_runtime', 'secpal.guard_publish_ots(uuid,jsonb,jsonb)', 'EXECUTE')
        OR has_function_privilege('secpal_backup', 'secpal.guard_publish_ots(uuid,jsonb,jsonb)', 'EXECUTE')
        OR has_function_privilege('secpal_guard_retention', 'secpal.guard_publish_ots(uuid,jsonb,jsonb)', 'EXECUTE')
        OR NOT has_function_privilege('secpal_guard_ots_publisher', 'secpal.guard_publish_ots(uuid,jsonb,jsonb)', 'EXECUTE')
    THEN RAISE EXCEPTION 'The OpenTimestamps publisher has the wrong privileges'; END IF;

    IF EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
        WHERE p.pronamespace = 'secpal'::regnamespace AND (p.proname LIKE 'guard_%' OR p.proname LIKE '%private_%') AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')
    THEN RAISE EXCEPTION 'A guard helper can be executed by PUBLIC'; END IF;
END
$$;

SET ROLE secpal_runtime;
DO $$
BEGIN
    BEGIN
        UPDATE secpal.guard_evidence SET document = '[]';
        RAISE EXCEPTION 'Runtime updated guard evidence';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        DELETE FROM secpal.guard_evidence;
        RAISE EXCEPTION 'Runtime deleted guard evidence';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        TRUNCATE secpal.guard_evidence CASCADE;
        RAISE EXCEPTION 'Runtime truncated guard evidence';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    PERFORM set_config('secpal.tenant', 'invalid', true);
    PERFORM set_config('secpal.session', 'invalid', true);
    IF secpal.guard_tenant() IS NOT NULL OR EXISTS (SELECT FROM secpal.guard_evidence)
        OR has_function_privilege('secpal_runtime','secpal.guard_custody_snapshot(uuid)','EXECUTE')
        OR has_function_privilege('secpal_backup','secpal.guard_logbook_snapshot(uuid)','EXECUTE')
        OR EXISTS (SELECT FROM secpal.duty_event)
        OR EXISTS (SELECT FROM secpal.duty_journal)
        OR EXISTS (SELECT FROM secpal.duty_journal_coverage(gen_random_uuid(),false) WHERE entries OR matters)
        OR EXISTS (SELECT FROM secpal.duty_point_links(gen_random_uuid(),gen_random_uuid(),gen_random_uuid()))
        OR EXISTS (SELECT FROM secpal.offline_duty_links())
        OR EXISTS (SELECT FROM secpal.guard_entry) OR EXISTS (SELECT FROM secpal.guard_ots_export)
        OR EXISTS (SELECT FROM secpal.guard_attachment)
    THEN RAISE EXCEPTION 'Invalid guard tenant context granted access'; END IF;
END
$$;
RESET ROLE;

SET ROLE secpal_backup;
DO $$
BEGIN
    IF EXISTS (SELECT FROM secpal.guard_logbook_admission) OR EXISTS (SELECT FROM secpal.guard_offline_custody_approval)
        OR EXISTS (SELECT FROM secpal.guard_private_transfer)
    THEN RAISE EXCEPTION 'The backup login could read live guard admission or custody approval'; END IF;
END
$$;
RESET ROLE;
