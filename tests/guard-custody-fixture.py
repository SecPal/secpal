#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Mutations and interruption points for the disposable PostgreSQL guard fixture."""

import importlib.machinery
import importlib.util
import datetime
import json
from pathlib import Path
import sys
from unittest.mock import patch

loader = importlib.machinery.SourceFileLoader("guard_verifier", "scripts/verify-guard-evidence")
spec = importlib.util.spec_from_loader(loader.name, loader)
verifier = importlib.util.module_from_spec(spec)
loader.exec_module(verifier)


def rewrite(snapshot, entry, fork):
    rows = [row for row in verifier.read(snapshot)["evidence"] if row["entry"] == entry]
    frontier, previous = [], verifier.GENESIS
    for row in rows:
        number = int(row["position"])
        document = row["document"]
        if number == 1:
            document[21]["title"] = "Recomputed synthetic history"
        if fork:
            row["nonce"] = verifier.sha(f"synthetic fork {number}".encode()).hex()
        leaf = verifier.leaf_hash(document, row["nonce"])
        root = verifier.add_leaf(frontier, (0, leaf))
        checkpoint = verifier.checkpoint(entry, number, root, previous)
        encoded = json.dumps(document, ensure_ascii=True).replace("'", "''")
        print(
            f"UPDATE secpal.guard_evidence SET document = '{encoded}'::jsonb,"
            f" nonce = decode('{row['nonce']}', 'hex'), leaf = decode('{leaf.hex()}', 'hex'),"
            f" root = decode('{root.hex()}', 'hex'), predecessor = decode('{previous.hex()}', 'hex'),"
            f" checkpoint = decode('{checkpoint.hex()}', 'hex')"
            f" WHERE entry_id = '{entry}' AND position = {number};"
        )
        previous = checkpoint


def age(snapshot, entries):
    selected = set(entries)
    rows = [row for row in verifier.read(snapshot)["evidence"] if row["entry"] in selected]
    for entry in entries:
        history = [row for row in rows if row["entry"] == entry]
        frontier, previous = [], verifier.GENESIS
        for row in history:
            number = int(row["position"])
            received = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=400, seconds=-number)
            instant = received.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            document = row["document"]
            document[14] = instant
            leaf = verifier.leaf_hash(document, row["nonce"])
            root = verifier.add_leaf(frontier, (0, leaf))
            checkpoint = verifier.checkpoint(entry, number, root, previous)
            encoded = json.dumps(document, ensure_ascii=True).replace("'", "''")
            print(
                f"UPDATE secpal.guard_evidence SET received_at = '{instant}'::timestamptz,"
                f" document = '{encoded}'::jsonb, leaf = decode('{leaf.hex()}', 'hex'),"
                f" root = decode('{root.hex()}', 'hex'), predecessor = decode('{previous.hex()}', 'hex'),"
                f" checkpoint = decode('{checkpoint.hex()}', 'hex')"
                f" WHERE entry_id = '{entry}' AND position = {number};"
            )
            previous = checkpoint
        print(f"UPDATE secpal.guard_entry SET last_received = '{instant}'::timestamptz WHERE id = '{entry}';")


def untrusted_plan(entry):
    target = str(verifier.uuid.UUID(entry))
    print(f"""
CREATE OR REPLACE FUNCTION secpal.guard_purge(organization uuid, batch integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE decision timestamptz := statement_timestamp();
DECLARE authority jsonb;
DECLARE result jsonb;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(organization), 'hex'), 0));
    authority := secpal.guard_custody_authority(organization);
    WITH selected AS MATERIALIZED (
        SELECT e.site_id, e.id, coalesce((first.document->>18)::uuid, e.id) cohort,
            (first.document->>15)::uuid category_id, latest.received_at,
            secpal.guard_retention_days(organization, e.site_id, (first.document->>15)::uuid) days,
            latest.checkpoint
        FROM secpal.guard_entry e
        JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position)
            = (e.tenant_id, e.site_id, e.id, 1)
        JOIN LATERAL (SELECT received_at, checkpoint FROM secpal.guard_evidence v
            WHERE (v.tenant_id, v.site_id, v.entry_id) = (e.tenant_id, e.site_id, e.id)
            ORDER BY position DESC LIMIT 1) latest ON true
        WHERE e.tenant_id = organization AND coalesce((first.document->>18)::uuid, e.id) = '{target}'::uuid
    ), requests AS (DELETE FROM secpal.guard_request r USING selected s
        WHERE r.tenant_id = organization AND (r.site_id, r.entry_id) = (s.site_id, s.id)),
    evidence AS (DELETE FROM secpal.guard_evidence e USING selected s
        WHERE e.tenant_id = organization AND (e.site_id, e.entry_id) = (s.site_id, s.id)),
    entries AS (DELETE FROM secpal.guard_entry e USING selected s
        WHERE e.tenant_id = organization AND (e.site_id, e.id) = (s.site_id, s.id) RETURNING e.id)
    SELECT jsonb_build_object('authority', authority,
        'policies', (SELECT coalesce(jsonb_agg(jsonb_build_array(site_id, category_id, days)
            ORDER BY site_id NULLS FIRST, category_id NULLS FIRST), '[]'::jsonb)
            FROM secpal.guard_retention_policy WHERE tenant_id = organization),
        'decided', to_char(decision AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'targets', coalesce(jsonb_agg(jsonb_build_object('entry', s.id, 'cohort', s.cohort,
            'site', s.site_id, 'category', s.category_id,
            'received', to_char(s.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            'days', s.days, 'checkpoint', encode(s.checkpoint, 'hex')) ORDER BY s.id), '[]'::jsonb))
    INTO result FROM selected s JOIN entries e ON e.id = s.id;
    RETURN result;
END;
$$;
""")


def scenario(mode, directory, source=None):
    state = verifier.read(directory / "reference.json")
    key = (directory / "key").read_bytes()
    if mode == "before-replace":
        before = (directory / "reference.json").read_bytes()
        with patch.object(verifier.os, "replace", side_effect=OSError("interrupted atomic replacement")):
            try:
                verifier.save(directory, {**state, "pending": "uncommitted"})
            except OSError:
                pass
            else:
                raise AssertionError("Atomic replacement did not fail")
        assert (directory / "reference.json").read_bytes() == before
    elif mode in ("before-commit", "after-commit"):
        live = verifier.live_transition
        calls = 0

        def interrupt(*args):
            nonlocal calls
            calls += 1
            if calls == 2 and mode == "after-commit":
                raise InterruptedError("interrupted after database commit")
            return live(*args)

        save = verifier.save

        def prepare(*args):
            save(*args)
            if args[1]["pending"] and mode == "before-commit":
                raise InterruptedError("interrupted before database commit")

        with patch.object(verifier, "live_transition", interrupt), patch.object(verifier, "save", prepare):
            try:
                verifier.maintain(directory, state, key, "guard-test-backup", "guard-test-retention", 10)
            except InterruptedError:
                pass
            else:
                raise AssertionError("Expected custody processing interruption")
        assert verifier.read(directory / "reference.json")["pending"]
    elif mode in ("fake", "incomplete", "missing"):
        pending = state["pending"]
        assert len(pending["payload"]["heads"]) == 2
        if mode == "missing":
            state["pending"] = None
        else:
            pending["payload"]["heads"].pop(next(iter(pending["payload"]["heads"])))
            if mode == "incomplete":
                # Even an authentically prepared subset cannot authorize the other disappearance.
                pending["mac"] = verifier.authenticate(key, b"SecPal guard deletion v1\0", pending["payload"])
        verifier.save(directory, state)
    elif mode == "withheld":
        streams = verifier.identify_streams(verifier.read(source), state, key)
        verifier.validate_state(state, key)
        result = verifier.transition(state, streams)
        assert not result["pending"]
    elif mode == "restore-pending":
        assert state["pending"] is None and state["retired"]
        state["pending"] = state["retired"].pop()
        verifier.save(directory, state)
    else:
        raise ValueError("Invalid fixture scenario")


if __name__ == "__main__":
    if sys.argv[1] in ("rewrite", "fork"):
        rewrite(Path(sys.argv[2]), sys.argv[3], sys.argv[1] == "fork")
    elif sys.argv[1] == "age":
        age(Path(sys.argv[2]), sys.argv[3:])
    elif sys.argv[1] == "untrusted-plan":
        untrusted_plan(sys.argv[2])
    else:
        scenario(sys.argv[1], Path(sys.argv[2]))
