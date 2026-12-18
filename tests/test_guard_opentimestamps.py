# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise actual OTS serialization with simulated calendar and Bitcoin observations."""

from argparse import Namespace
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import shlex
from subprocess import CompletedProcess
import sys
import tempfile
import unittest
from unittest.mock import patch

from opentimestamps.core.op import OpSHA1

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import guard_opentimestamps as ots

loader = importlib.machinery.SourceFileLoader("guard_evidence", str(SCRIPTS / "verify-guard-evidence"))
guard = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(guard)

ORIGIN = "https://calendar.example"
HEAD = "a0" * 32
OTHER = "b1" * 32
START = 1_800_000_000


class FixtureCalendar:
    def __init__(self):
        self.submissions = []
        self.upgrades = []
        self.confirm = False
        self.additional_branch = False

    def submit(self, digest, timeout):
        self.submissions.append(digest)
        timestamp = ots.Timestamp(digest)
        timestamp.ops.add(ots.OpAppend(b"synthetic-calendar")).ops.add(ots.OpSHA256()).attestations.add(
            ots.PendingAttestation(ORIGIN))
        return timestamp

    def get_timestamp(self, digest, timeout):
        self.upgrades.append(digest)
        if not self.confirm:
            raise ots.CommitmentNotFoundError("Synthetic delay")
        timestamp = ots.Timestamp(digest)
        timestamp.attestations.add(ots.PendingAttestation("https://unrelated.example"))
        timestamp.attestations.add(ots.BitcoinBlockHeaderAttestation(100))
        timestamp.ops.add(ots.OpAppend(b"unrelated")).attestations.add(ots.PendingAttestation(ORIGIN))
        timestamp.ops.add(OpSHA1()).ops.add(ots.OpSHA256()).attestations.add(ots.BitcoinBlockHeaderAttestation(99))
        if self.additional_branch:
            timestamp.ops.add(ots.OpSHA256()).attestations.add(ots.BitcoinBlockHeaderAttestation(100))
        return timestamp


class FixtureBitcoin(ots.Bitcoin):
    def __init__(self, directory):
        super().__init__(directory)
        self.depth = 6
        self.chain = "main"
        self.root = b"x" * 32
        self.calls = []

    def rpc(self, command, *args):
        self.calls.append(command)
        if command == "getblockchaininfo":
            return json.dumps({"chain": self.chain, "initialblockdownload": False,
                               "blocks": 105, "headers": 105, "time": START})
        header = ots.CBlockHeader(hashMerkleRoot=self.root)
        if command == "getblockhash":
            return header.GetHash()[::-1].hex()
        if command == "getblockheader" and args[-1] == "false":
            return header.serialize().hex()
        if command == "getblockheader":
            return json.dumps({"height": 100, "confirmations": self.depth})
        raise AssertionError(command)


class OpenTimestampsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.bitcoin = FixtureBitcoin(self.directory)
        self.calendar = ots.Calendar(ORIGIN)
        self.remote = FixtureCalendar()
        self.calendar.remote = self.remote
        self.state = {"records": {}}
        self.heads = {"stream": HEAD, "neighbor": OTHER}
        self.file = self.directory / "fixture.json"
        clock = patch.object(ots.time, "time", return_value=START)
        clock.start()
        self.addCleanup(clock.stop)

    def save(self):
        guard.replace_state(self.file, guard.json_bytes(self.state))

    def run_batch(self, now):
        ots.run_batch(self.state, self.heads, self.calendar, self.bitcoin, self.save, now)

    def test_duty_calendar_requires_opt_in_and_releases_one_opening_after_delay(self):
        tenant, site, first, second = [str(guard.uuid.UUID(int=i)) for i in range(1, 5)]
        key = bytes(32)
        state = {"heads": {}, "retired": [], "pending": None, "tenant": tenant}
        previous = guard.GENESIS
        rows = []
        for i, (entry, leaf) in enumerate(((first, HEAD), (second, OTHER)), 1):
            checkpoint = guard.checkpoint(site, i, guard.digest(leaf), previous)
            rows.append({"tenant": tenant, "site": site, "id": entry, "position": str(i),
                         "bound": True, "browser": i == 1, "leaf": leaf,
                         "predecessor": previous.hex(), "checkpoint": checkpoint.hex()})
            previous = checkpoint
        snapshot = {"evidence": [], "duty": rows}
        args = Namespace(backup_service="fixture", calendar=ORIGIN, bitcoin_datadir=None,
                         publisher_service=None, include_duty=False)
        handle = guard.duty_handle(key, tenant, site, first)
        extension = self.directory / "opening"
        reference = self.directory / "reference.json"
        with patch.object(guard, "checked_snapshot", return_value=(snapshot, None)), \
                patch.object(ots, "Calendar", return_value=self.calendar):
            guard.anchor_batch(self.directory, state, key, args)
            self.assertEqual(self.remote.submissions, [])
            state = guard.read(reference)
            self.assertEqual(len(state["heads"]), 3)
            args.include_duty = True
            guard.anchor_batch(self.directory, state, key, args)
            state = guard.read(reference)
            self.assertEqual(list(state["anchors"]["records"]), [handle])
            self.assertEqual(len(self.remote.submissions), 1)
            with self.assertRaises(ValueError):
                guard.duty_reference(state, key, site, first, extension)
            self.assertFalse(extension.exists())
            self.remote.confirm = True
            with patch.object(guard.time, "time", return_value=START + ots.HOUR):
                args.include_duty = False
                guard.anchor_batch(self.directory, state, key, args)
                self.assertEqual(self.remote.upgrades, [])
                args.include_duty = True
                guard.anchor_batch(self.directory, guard.read(reference), key, args)
        state = guard.read(reference)
        guard.duty_reference(state, key, site, first, extension)
        opening = guard.read(extension)
        self.assertEqual(set(opening), {"format", "nonce", "proof"})
        self.bitcoin.root = ots.OpSHA256()(self.remote.submissions[0] + b"synthetic-calendar")
        ots.verify_extension(opening, HEAD, self.bitcoin)
        with self.assertRaises(ValueError):
            guard.duty_reference(state, key, site, second, self.directory / "offline")
        with patch.object(guard.subprocess, "run") as run:
            guard.publish_anchors(self.directory, state, snapshot, "fixture")
            run.assert_not_called()

    def test_calendar_delay_restart_and_confirmed_proof(self):
        self.run_batch(START)
        record = self.state["records"]["stream"][HEAD]
        first = ots.commitment(HEAD, record["nonce"])
        self.assertIn(first, self.remote.submissions)
        self.assertNotEqual(first, ots.commitment(OTHER, self.state["records"]["neighbor"][OTHER]["nonce"]))
        self.assertEqual(len(self.remote.submissions), 2)
        self.assertEqual(ots.status(record, START), "pending")
        self.assertNotIn("getblockchaininfo", self.bitcoin.calls)

        self.state = guard.read(self.file)
        record = self.state["records"]["stream"][HEAD]
        self.run_batch(START + ots.HOUR - 1)
        self.assertEqual(self.remote.upgrades, [])
        self.run_batch(START + ots.HOUR)
        self.assertEqual(len(self.remote.upgrades), 2)
        self.remote.confirm = True
        self.bitcoin.root = ots.OpSHA256()(first + b"synthetic-calendar")
        self.run_batch(START + 3 * ots.HOUR)

        extension = {"format": ots.FORMAT, "proof": record["proof"], "nonce": record["nonce"]}
        ots.verify_extension(extension, HEAD, self.bitcoin)
        self.assertEqual(ots.status(record, START + 3 * ots.HOUR), "verified")
        self.assertEqual(ots.status(self.state["records"]["neighbor"][OTHER], START + 3 * ots.HOUR),
                         "available-unverified")
        tree = ots.decode(record["proof"], first)
        self.assertEqual([type(item) for _, item in tree.all_attestations()], [ots.BitcoinBlockHeaderAttestation])
        for invalid in (
            {**extension, "nonce": "00" * 32},
            {**extension, "proof": record["pendingProof"][:-3]},
            {**extension, "proof": self.state["records"]["neighbor"][OTHER]["pendingProof"]},
        ):
            with self.assertRaises(ValueError):
                ots.verify_extension(invalid, HEAD, self.bitcoin)
        with self.assertRaises(ValueError):
            ots.verify_extension(extension, OTHER, self.bitcoin)

        reorganized = FixtureBitcoin(self.directory)
        reorganized.depth = -1
        with self.assertRaises(ValueError):
            ots.verify_extension(extension, HEAD, reorganized)
        reorganized.depth = 5
        with self.assertRaises(ValueError):
            ots.verify_extension(extension, HEAD, reorganized)
        reorganized.depth = 6
        reorganized.chain = "regtest"
        with self.assertRaises(ValueError):
            ots.verify_extension(extension, HEAD, reorganized)

    def test_calendar_publishes_all_supported_bitcoin_paths_without_core(self):
        self.bitcoin = None
        self.heads = {"stream": HEAD}
        self.run_batch(START)
        record = self.state["records"]["stream"][HEAD]
        state = {"anchors": self.state, "tenant": "fixture", "authority": {"authority": "bound"}}
        snapshot = {"evidence": [{"site": "site", "entry": "entry", "event": "event", "digest": HEAD}]}
        with patch.object(guard.subprocess, "run", return_value=CompletedProcess([], 0, stdout="t\n")) as run:
            guard.publish_anchors(self.directory, state, snapshot, "fixture")
            run.assert_not_called()
            self.remote.confirm = True
            self.run_batch(START + ots.HOUR)
            self.assertEqual(ots.status(record, START + ots.HOUR), "available-unverified")
            self.assertIsNone(record["checked"])
            guard.publish_anchors(self.directory, state, snapshot, "fixture")
            bind = next(line for line in run.call_args.kwargs["input"].splitlines() if line.startswith("\\bind"))
            copies = json.loads(bytes.fromhex(shlex.split(bind)[-1]))
            self.assertEqual(copies, [["site", "entry", "event", HEAD, record["nonce"], record["proof"]]])
            guard.publish_anchors(self.directory, state, snapshot, "fixture")
            run.assert_called_once()

        root = ots.commitment(HEAD, record["nonce"])
        pending = ots.decode(record["pendingProof"], root)
        self.assertGreater(len(list(pending.all_attestations())), 1)
        portable = ots.decode(record["proof"], root)
        self.assertEqual([type(item) for _, item in portable.all_attestations()], [ots.BitcoinBlockHeaderAttestation])
        with self.assertRaises(ValueError):
            ots.decode(record["proof"], ots.commitment(OTHER, record["nonce"]))
        extension = {"format": ots.FORMAT, "proof": record["proof"], "nonce": record["nonce"]}
        bitcoin = FixtureBitcoin(self.directory)
        promise = ots.OpSHA256()(root + b"synthetic-calendar")
        # A structurally valid earlier branch still fails this independently supplied header.
        bitcoin.root = ots.OpSHA256()(promise)
        with self.assertRaises(ValueError):
            ots.verify_extension(extension, HEAD, bitcoin)
        self.remote.additional_branch = True
        self.run_batch(record["due"])
        self.assertEqual(len(self.remote.upgrades), 2)
        available = ots.decode(record["proof"], root)
        self.assertEqual(sorted(msg for msg, _ in available.all_attestations()), sorted((promise, bitcoin.root)))
        self.assertEqual(ots.status(record, record["due"]), "available-unverified")
        ots.verify_extension({**extension, "proof": record["proof"]}, HEAD, bitcoin)

    def test_reorg_and_core_outage_leave_portable_proof_and_calendar_retry_intact(self):
        self.heads = {"stream": HEAD}
        self.run_batch(START)
        record = self.state["records"]["stream"][HEAD]
        self.remote.confirm = True
        self.bitcoin.root = ots.OpSHA256()(ots.commitment(HEAD, record["nonce"]) + b"synthetic-calendar")
        self.run_batch(START + ots.HOUR)
        proof = record["proof"]
        self.assertEqual(ots.status(record, START + ots.HOUR), "verified")

        self.bitcoin.depth = -1
        recheck = record["due"]
        self.run_batch(recheck)
        self.assertEqual(ots.status(record, recheck), "available-check-failed")
        self.assertIsNone(record["checked"])
        self.assertEqual(record["proof"], proof)
        self.assertEqual(len(self.remote.upgrades), 2)

        with patch.object(self.bitcoin, "rpc", side_effect=ValueError("Simulated unavailable Core")):
            recheck = record["due"]
            self.run_batch(recheck)
        self.assertEqual(len(self.remote.upgrades), 3)
        self.assertEqual(record["proof"], proof)
        self.assertIsNone(record["checked"])

        self.bitcoin.depth = 6
        recheck = record["due"]
        self.run_batch(recheck)
        self.assertEqual(ots.status(record, recheck), "verified")
        self.bitcoin = None
        self.run_batch(recheck + 1)
        self.assertEqual(ots.status(record, recheck + 1), "available-unverified")
        self.assertEqual(record["proof"], proof)

    def test_submission_error_and_interruption_keep_the_same_opening(self):
        with patch.object(self.remote, "submit", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(START)
        self.state = guard.read(self.file)
        before = self.state["records"]["stream"][HEAD]["nonce"]
        with patch.object(self.remote, "submit", side_effect=TimeoutError):
            self.run_batch(START)
        self.assertEqual(ots.status(self.state["records"]["stream"][HEAD], START), "failed")
        self.run_batch(START + ots.HOUR)
        self.assertIn(ots.commitment(HEAD, before), self.remote.submissions)
        self.assertEqual(ots.status(self.state["records"]["stream"][HEAD], START + 2 * ots.DAY), "failed")

    def test_calendar_cannot_redirect_an_upgrade_from_proof_content(self):
        timestamp = ots.Timestamp(b"x" * 32)
        timestamp.attestations.add(ots.PendingAttestation("https://other.example"))
        self.calendar.update(timestamp)
        self.assertEqual(self.remote.upgrades, [])
        self.assertEqual(self.remote.submissions, [timestamp.msg])

    def test_calendar_retries_each_approved_promise(self):
        timestamp = ots.Timestamp(b"x" * 32)
        fork = timestamp.ops.add(ots.OpSHA256())
        for node in (timestamp, fork):
            node.attestations.add(ots.PendingAttestation(ORIGIN))
        self.calendar.update(timestamp, 0)
        self.calendar.update(timestamp, 1)
        self.assertEqual(sorted(self.remote.upgrades), sorted((timestamp.msg, fork.msg)))

    def test_custody_deletion_removes_pending_openings_and_preserves_neighbors(self):
        self.run_batch(START)
        records = self.state["records"]
        authority = {"authority": "bound"}
        reference = {"format": "secpal-guard-custody-v1", "heads": self.heads, "pending": None,
                     "retired": [], "authority": authority, "tenant": "fixture",
                     "anchors": {"records": records, "format": ots.FORMAT}}
        prepared = guard.prepare_deletion(reference, b"k" * 32, [{"checkpoint": HEAD}], "1")
        with self.assertRaises(ValueError):
            guard.transition(prepared, {"neighbor": [OTHER]}, transaction_status="committed", live_authority={})
        self.assertEqual(guard.transition(prepared, {"stream": [HEAD], "neighbor": [OTHER]},
                                          transaction_status="aborted", live_authority=authority)["anchors"]["records"], records)
        deleted = guard.transition(prepared, {"neighbor": [OTHER]}, transaction_status="committed", live_authority=authority)
        restored = json.loads(guard.json_bytes(deleted))
        self.assertEqual(restored["anchors"]["records"], {"neighbor": records["neighbor"]})
        self.assertNotIn(records["stream"][HEAD]["nonce"], guard.json_bytes(restored).decode())
        with self.assertRaises(ValueError):
            guard.transition(restored, {"stream": [HEAD], "neighbor": [OTHER]})
        with self.assertRaises(ValueError):
            guard.transition(reference, {"stream": ["99" * 32], "neighbor": [OTHER]})


if __name__ == "__main__":
    unittest.main()
