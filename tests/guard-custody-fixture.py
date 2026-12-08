#!/usr/bin/env python3
# SPDX-FileCopyrightText: NOASSERTION
# SPDX-License-Identifier: AGPL-3.0-only

"""Mutations and interruption points for the disposable PostgreSQL guard fixture."""

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch

loader = importlib.machinery.SourceFileLoader("guard_verifier", "scripts/verify-guard-evidence")
spec = importlib.util.spec_from_loader(loader.name, loader)
verifier = importlib.util.module_from_spec(spec)
loader.exec_module(verifier)


def rewrite(snapshot, entry, fork):
    rows = [row for row in verifier.read(snapshot) if row["entry"] == entry]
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
    else:
        raise ValueError("Invalid fixture scenario")


if __name__ == "__main__":
    if sys.argv[1] in ("rewrite", "fork"):
        rewrite(Path(sys.argv[2]), sys.argv[3], sys.argv[1] == "fork")
    else:
        scenario(sys.argv[1], Path(sys.argv[2]))
