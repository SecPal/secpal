# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""OpenTimestamps operations for the independent guard custodian."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit

from bitcoin.core import CBlockHeader
from opentimestamps.calendar import CommitmentNotFoundError, RemoteCalendar
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation, VerificationError
from opentimestamps.core.op import OpAppend, OpPrepend, OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext, DeserializationError
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

FORMAT = "secpal-guard-opentimestamps-v1"
DOMAIN = b"SecPal guard OpenTimestamps v1\0"
CONFIRMATIONS = 6
MAX_PROOF = 16384
HOUR = 3600
DAY = HOUR * 24
WORK_PER_RUN = 8
OPERATIONS = (OpSHA256, OpAppend, OpPrepend)


def opening(checkpoint, nonce):
    for value in (checkpoint, nonce):
        if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None:
            raise ValueError("Malformed OpenTimestamps opening")
    return DOMAIN + bytes.fromhex(nonce + checkpoint)


def commitment(checkpoint, nonce):
    return hashlib.sha256(opening(checkpoint, nonce)).digest()


def encode(timestamp):
    ctx = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), timestamp).serialize(ctx)
    return base64.b64encode(ctx.getbytes()).decode("ascii")


def decode(proof, expected):
    if not isinstance(proof, str) or len(proof) > (MAX_PROOF + 2) // 3 * 4:
        raise ValueError("Invalid OpenTimestamps proof size")
    try:
        raw = base64.b64decode(proof, validate=True)
        if len(raw) > MAX_PROOF:
            raise ValueError("Invalid OpenTimestamps proof size")
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
    except (DeserializationError, ValueError, RecursionError):
        raise ValueError("Invalid detached OpenTimestamps proof") from None
    if type(detached.file_hash_op) is not OpSHA256 or detached.file_digest != expected:
        raise ValueError("OpenTimestamps proof does not match the checkpoint opening")
    return detached.timestamp


def calendar_origin(value):
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or not re.fullmatch(r"[a-z0-9][a-z0-9.-]+", parsed.hostname) \
            or value != "https://" + parsed.hostname:
        raise ValueError("Use an explicitly approved HTTPS calendar origin")
    return value


class Calendar:
    def __init__(self, origin):
        self.origin = calendar_origin(origin)
        self.remote = RemoteCalendar(origin)

    def update(self, timestamp):
        # Only the configured origin is contacted. Proof content cannot choose a destination.
        request = next(promise_nodes(timestamp, self.origin), None)
        if request is None:
            timestamp.merge(self.remote.submit(timestamp.msg, timeout=5))
            return
        try:
            request.merge(self.remote.get_timestamp(request.msg, timeout=5))
        except CommitmentNotFoundError:
            pass


def promise_nodes(timestamp, origin):
    if len(timestamp.msg) == 32 and any(type(item) is PendingAttestation and item.uri == origin
                                        for item in timestamp.attestations):
        yield timestamp
    for operation, child in timestamp.ops.items():
        if type(operation) in OPERATIONS:
            yield from promise_nodes(child, origin)


class Bitcoin:
    """Read the active Bitcoin mainnet chain from a separately operated Bitcoin Core."""

    def __init__(self, datadir):
        self.datadir = Path(datadir).resolve(strict=True)
        self.height = None
        self.headers = {}

    def rpc(self, command, *args):
        try:
            result = subprocess.run(
                ["bitcoin-cli", "-chain=main", f"-datadir={self.datadir}", "-rpcconnect=127.0.0.1",
                 "-rpcclienttimeout=5", command, *map(str, args)],
                capture_output=True, check=True, timeout=8,
            )
            return result.stdout.decode("ascii")
        except (OSError, UnicodeError, subprocess.SubprocessError):
            raise ValueError("The independent Bitcoin Core could not answer") from None

    def header(self, height):
        if self.height is None:
            info = json.loads(self.rpc("getblockchaininfo"))
            if info.get("chain") != "main" or info.get("initialblockdownload") is not False \
                    or info.get("backgroundvalidation") is not None or info["blocks"] != info["headers"] \
                    or not -2 * HOUR <= time.time() - info["time"] <= 3 * HOUR:
                raise ValueError("The independent Bitcoin Core is not on current mainnet")
            self.height = info["blocks"]
        if height > self.height - CONFIRMATIONS + 1:
            return None
        if height not in self.headers:
            block = self.rpc("getblockhash", height).strip()
            header = CBlockHeader.deserialize(bytes.fromhex(self.rpc("getblockheader", block, "false").strip()))
            if header.GetHash()[::-1].hex() != block:
                raise ValueError("Bitcoin Core returned a mismatched block header")
            # Obtain the current confirmations after fetching the header, including reorgs.
            active = json.loads(self.rpc("getblockheader", block, "true"))
            if active["height"] != height or active["confirmations"] < CONFIRMATIONS:
                return None
            self.headers[height] = header
        return self.headers[height]


def confirmed_branch(timestamp, bitcoin):
    """Keep only an independently confirmed path using the OTS Bitcoin operations."""
    for item in sorted(timestamp.attestations):
        if type(item) is not BitcoinBlockHeaderAttestation or len(timestamp.msg) != 32:
            continue
        header = bitcoin.header(item.height)
        if header is not None:
            try:
                item.verify_against_blockheader(timestamp.msg, header)
            except VerificationError:
                continue
            branch = Timestamp(timestamp.msg)
            branch.attestations.add(item)
            return branch
    for operation, child in timestamp.ops.items():
        if type(operation) in OPERATIONS and (branch := confirmed_branch(child, bitcoin)) is not None:
            result = Timestamp(timestamp.msg)
            result.ops[operation] = branch
            return result
    return None


def verify_extension(extension, checkpoint, bitcoin):
    if extension["format"] != FORMAT:
        raise ValueError("Unsupported OpenTimestamps extension")
    timestamp = decode(extension["proof"], commitment(checkpoint, extension["nonce"]))
    if confirmed_branch(timestamp, bitcoin) is None:
        raise ValueError("No matching Bitcoin mainnet attestation with six active-chain confirmations")


def update_record(checkpoint, record, calendar, bitcoin, now):
    root = commitment(checkpoint, record["nonce"])
    timestamp = decode(record["pendingProof"], root) if record["pendingProof"] else Timestamp(root)
    record["attempts"] += 1
    record["checked"] = now
    record["due"] = now + min(DAY, HOUR * 2 ** min(record["attempts"] - 1, 5))
    record["proof"] = None
    record["error"] = False
    try:
        branch = confirmed_branch(timestamp, bitcoin)
    except ValueError:
        # Keep recording calendar promises when the verifier is temporarily unavailable.
        branch = None
        record["error"] = True
    if branch is None:
        try:
            calendar.update(timestamp)
            # Round-trip the bounded wire proof before persisting or accepting its attestations.
            candidate = encode(timestamp)
            timestamp = decode(candidate, root)
            record["pendingProof"] = candidate
        except Exception as error:
            # RemoteCalendar uses a plain Exception for protocol failures.
            if not isinstance(error, (OSError, ValueError, DeserializationError, RecursionError)) and type(error) is not Exception:
                raise
            record["error"] = True
            return
        if not record["error"]:
            try:
                branch = confirmed_branch(timestamp, bitcoin)
            except ValueError:
                record["error"] = True
    if branch is not None:
        record["proof"] = encode(branch)
        record["due"] = now + DAY


def run_batch(anchors, heads, calendar, bitcoin, persist, now):
    # Snapshot heads are already independently validated. Each submitted value
    # has its own opening. The upstream calendar batches them for Bitcoin.
    records = anchors["records"]
    for handle, checkpoint in heads.items():
        stream = records.setdefault(handle, {})
        if checkpoint not in stream:
            stream[checkpoint] = {"nonce": os.urandom(32).hex(), "created": now, "checked": None,
                                  "due": now, "attempts": 0, "pendingProof": None, "proof": None}
    persist()

    work = sorted(
        ((record["due"], checkpoint, record) for stream in records.values() for checkpoint, record in stream.items()
         if record["due"] <= now),
        key=lambda job: job[:2],
    )
    for _, checkpoint, record in work[:WORK_PER_RUN]:
        update_record(checkpoint, record, calendar, bitcoin, now)
        persist()


def status(record, now):
    if record["proof"]:
        return "verified" if now - record["checked"] <= 2 * DAY else "failed"
    if record.get("error") or now - record["created"] >= 2 * DAY:
        return "failed"
    return "pending" if record["attempts"] else "locally-protected"
