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

    def update(self, timestamp, attempt=0):
        # Only the configured origin is contacted. Proof content cannot choose a destination.
        promises = {node.msg: node for node in promise_nodes(timestamp, self.origin)}
        if not promises:
            timestamp.merge(self.remote.submit(timestamp.msg, timeout=5))
            return
        message = sorted(promises)[attempt % len(promises)]
        request = promises[message]
        try:
            request.merge(self.remote.get_timestamp(message, timeout=5))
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
        self.datadir = Path(datadir).absolute()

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
        info = json.loads(self.rpc("getblockchaininfo"))
        if info.get("chain") != "main" or info.get("initialblockdownload") is not False \
                or info.get("backgroundvalidation") is not None or info["blocks"] != info["headers"] \
                or not -2 * HOUR <= time.time() - info["time"] <= 3 * HOUR:
            raise ValueError("The independent Bitcoin Core is not on current mainnet")
        if height > info["blocks"] - CONFIRMATIONS + 1:
            return None
        block = self.rpc("getblockhash", height).strip()
        header_bytes = bytes.fromhex(self.rpc("getblockheader", block, "false").strip())
        if len(header_bytes) != 80:
            raise ValueError("Bitcoin Core returned a malformed block header")
        header = CBlockHeader.deserialize(header_bytes)
        if header.GetHash()[::-1].hex() != block:
            raise ValueError("Bitcoin Core returned a mismatched block header")
        # Check active-chain depth after fetching the header, without reusing a prior result.
        active = json.loads(self.rpc("getblockheader", block, "true"))
        return header if active["height"] == height and active["confirmations"] >= CONFIRMATIONS else None


def bitcoin_paths(timestamp):
    """Keep all supported Bitcoin paths without calendar or unrelated branches."""
    result = Timestamp(timestamp.msg)
    if len(timestamp.msg) == 32:
        result.attestations.update(item for item in timestamp.attestations if type(item) is BitcoinBlockHeaderAttestation)
    for operation, child in timestamp.ops.items():
        if type(operation) in OPERATIONS and (branch := bitcoin_paths(child)) is not None:
            result.ops[operation] = branch
    return result if result.attestations or result.ops else None


def has_confirmation(timestamp, bitcoin):
    if timestamp is None or bitcoin is None:
        return False
    headers = {}
    for message, item in timestamp.all_attestations():
        if item.height not in headers:
            headers[item.height] = bitcoin.header(item.height)
        header = headers[item.height]
        if header is not None:
            try:
                item.verify_against_blockheader(message, header)
            except VerificationError:
                continue
            return True
    return False


def verify_extension(extension, checkpoint, bitcoin):
    if extension["format"] != FORMAT:
        raise ValueError("Unsupported OpenTimestamps extension")
    timestamp = decode(extension["proof"], commitment(checkpoint, extension["nonce"]))
    if not has_confirmation(bitcoin_paths(timestamp), bitcoin):
        raise ValueError("No matching Bitcoin mainnet attestation with six active-chain confirmations")


def check_consensus(timestamp, bitcoin):
    try:
        return has_confirmation(timestamp, bitcoin), False
    except (ValueError, KeyError, TypeError, AttributeError):
        # A failed check must leave the calendar job and portable material usable.
        return False, True


def update_record(checkpoint, record, calendar, bitcoin, now):
    root = commitment(checkpoint, record["nonce"])
    original = record["pendingProof"] or record["proof"]
    timestamp = decode(original, root) if original else Timestamp(root)
    portable = bitcoin_paths(timestamp)
    was_verified = record["proof"] is not None and record["checked"] is not None
    confirmed, core_error = check_consensus(portable, bitcoin)
    record["attempts"] += 1
    record["checked"] = None
    record["due"] = now + min(DAY, HOUR * 2 ** min(record["attempts"] - 1, 5))
    record["error"] = False
    has_promise = next(promise_nodes(timestamp, calendar.origin), None) is not None
    if portable is None or (not confirmed and has_promise):
        try:
            calendar.update(timestamp, record["attempts"] - 1)
            # Round-trip the bounded wire proof before persisting or accepting its attestations.
            candidate = encode(timestamp)
            timestamp = decode(candidate, root)
        except Exception as error:
            # RemoteCalendar uses a plain Exception for protocol failures.
            if not isinstance(error, (OSError, ValueError, DeserializationError, RecursionError)) and type(error) is not Exception:
                raise
            record["error"] = True
        else:
            record["pendingProof"] = candidate
            portable = bitcoin_paths(timestamp)
            if not core_error and candidate != original:
                confirmed, core_error = check_consensus(portable, bitcoin)
    record["error"] |= core_error or (was_verified and not confirmed)
    if confirmed:
        record["checked"] = now
        record["due"] = now + DAY
    record["proof"] = encode(portable) if portable is not None else None


def run_batch(anchors, heads, calendar, bitcoin, persist, now, *, eligible=None):
    # Snapshot heads are already independently validated. Each submitted value
    # has its own opening. The upstream calendar batches them for Bitcoin.
    records = anchors["records"]
    if bitcoin is None:
        for stream in records.values():
            for record in stream.values():
                record["checked"] = None
    for handle, checkpoint in heads.items():
        stream = records.setdefault(handle, {})
        if checkpoint not in stream:
            stream[checkpoint] = {"nonce": os.urandom(32).hex(), "created": now, "checked": None,
                                  "due": now, "attempts": 0, "pendingProof": None, "proof": None}
    persist()

    work = sorted(
        ((record["due"], checkpoint, record) for handle, stream in records.items()
         if eligible is None or handle in eligible for checkpoint, record in stream.items()
         if record["due"] <= now),
        key=lambda job: job[:2],
    )
    for _, checkpoint, record in work[:WORK_PER_RUN]:
        update_record(checkpoint, record, calendar, bitcoin, now)
        persist()


def status(record, now):
    if record["proof"]:
        checked = record["checked"]
        if record.get("error") or (checked is not None and now - checked > 2 * DAY):
            return "available-check-failed"
        return "verified" if checked is not None else "available-unverified"
    if record.get("error") or now - record["created"] >= 2 * DAY:
        return "failed"
    return "pending" if record["attempts"] else "locally-protected"
