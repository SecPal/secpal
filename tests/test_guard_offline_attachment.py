#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

import base64
import copy
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import uuid

loader = importlib.machinery.SourceFileLoader(
    "guard_verifier", str(Path(__file__).resolve().parents[1] / "scripts/verify-guard-evidence")
)
spec = importlib.util.spec_from_loader(loader.name, loader)
verifier = importlib.util.module_from_spec(spec)
loader.exec_module(verifier)


class OfflineAttachmentProofTests(unittest.TestCase):
    def setUp(self):
        tenant, site, book, entry, event, actor, member, device, category, template, request, grant, policy, installation, file = (
            str(uuid.uuid4()) for _ in range(15)
        )
        self.bytes = b"%PDF-1.4\nSynthetic original for the digest fixture\n%%EOF\n"
        self.file = file
        self.nonce = "00" * 32
        now = "2026-12-11T00:00:00+00:00"
        millis = 1796947200000
        content = {"title": "Test", "notes": "", "answers": {}}
        claim = {"type": "application/pdf", "length": str(len(self.bytes)), "sha256": verifier.sha(self.bytes).hex(),
                 "source": "imported", "capturedAt": None}
        fingerprint = "11" * 32
        self.signed = {
            "tenant": tenant, "site": site, "membership": member, "endpoint": device, "grant": grant,
            "policy": policy, "installation": installation, "credentialFingerprint": fingerprint,
            "captureEarliest": millis, "captureLatest": millis, "proofLatest": millis,
            "record": {"bookId": book, "categoryId": category, "templateVersion": template,
                       "requestId": request, "content": content, "occurredAt": now, "capturedAt": now},
            "originals": [claim],
        }
        offline = {"method": "fido2-uv", "grant": grant, "policy": policy, "installation": installation,
                   "credentialFingerprint": fingerprint, "captureEarliest": now, "captureLatest": now, "personalProofAt": now}
        self.document = [verifier.OFFLINE_ATTACHMENT_FORMAT, tenant, site, book, entry, event, "1", "recorded",
                         actor, member, device, "android-work-offline", now, now, now, category, template, None,
                         None, None, None, content, {}, request, offline, [{"id": file, **claim}]]
        self.encode_capture()

    def encode_capture(self):
        payload = json.dumps(self.signed).encode()
        self.document[24].update(endpointPayload=base64.b64encode(payload).decode(), endpointPayloadDigest=verifier.sha(payload).hex())

    def test_exact_bytes_and_v4_checkpoint_input(self):
        self.assertEqual(len(verifier.leaf_hash(self.document, self.nonce)), 32)
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / "original.pdf"
            original.write_bytes(self.bytes)
            verifier.check_original(self.document, self.file, original)
            original.write_bytes(self.bytes.replace(b"Synthetic", b"Different"))
            with self.assertRaises(ValueError):
                verifier.check_original(self.document, self.file, original)

    def test_manifest_binds_ordered_signed_metadata(self):
        for field, altered in (("sha256", "22" * 32), ("length", "12"), ("type", "image/jpeg")):
            with self.subTest(field=field):
                document = copy.deepcopy(self.document)
                document[25][0][field] = altered
                with self.assertRaisesRegex(ValueError, "Offline attachment description mismatch"):
                    verifier.leaf_hash(document, self.nonce)
        self.signed.pop("originals")
        self.encode_capture()
        with self.assertRaisesRegex(ValueError, "Offline attachment manifest mismatch"):
            verifier.leaf_hash(self.document, self.nonce)

    def test_static_nfc_original_is_ordinary_only(self):
        self.document[24]["method"] = self.signed["method"] = "static-nfc"
        self.encode_capture()
        self.assertEqual(len(verifier.leaf_hash(self.document, self.nonce)), 32)
        recipient, revision = str(uuid.uuid4()), str(uuid.uuid4())
        self.document[17] = recipient
        self.signed["record"].update(confidential=True, route="primary", expectedRecipient=recipient)
        self.signed["routeRevision"] = revision
        self.document[24]["confidentialRoute"] = {"revision": revision, "recipient": recipient, "route": "primary"}
        self.encode_capture()
        with self.assertRaisesRegex(ValueError, "Invalid static NFC evidence"):
            verifier.leaf_hash(self.document, self.nonce)

    def route_to_alternate(self):
        recipient, revision = str(uuid.uuid4()), str(uuid.uuid4())
        self.document[17] = recipient
        self.signed["record"].update(confidential=True, route="alternate", expectedRecipient=recipient)
        self.signed["routeRevision"] = revision
        self.document[24]["confidentialRoute"] = {"revision": revision, "recipient": recipient, "route": "alternate"}
        self.encode_capture()
        return recipient

    def test_sealed_retention_and_restore_follow_the_original_checkpoint(self):
        self.route_to_alternate()
        doc = self.document
        doc[14] = "2026-12-11T00:00:00.000000Z"
        doc[24]["sealedArchive"] = {"approval": str(uuid.uuid4()), "reviewer": str(uuid.uuid4()),
                                    "approvedAt": doc[14], "reason": "Synthetic route withdrawn"}
        rows, frontier = [], []

        def append(event):
            leaf = verifier.leaf_hash(event, self.nonce)
            root = verifier.add_leaf(frontier, (0, leaf))
            prior = bytes.fromhex(rows[-1]["digest"]) if rows else verifier.GENESIS
            head = verifier.checkpoint(event[4], len(rows) + 1, root, prior)
            rows.append(dict(document=event, leaf=leaf.hex(), nonce=self.nonce, predecessor=prior.hex(),
                             position=event[6], entry=event[4], tenant=event[1], site=event[2], recipient=event[17],
                             event=event[5], kind=event[7], received=event[14], root=root.hex(), digest=head.hex()))

        def eligible():
            return verifier.eligible_targets({"evidence": rows}, doc[1], [(None, None, 30)],
                                             verifier.parse_instant("2027-03-01T00:00:00Z"), 10)

        append(doc)
        self.assertEqual(len(eligible()), 1)
        for action in ("held", "released"):
            change = copy.deepcopy(doc[:24])
            change[0] = verifier.FORMAT
            change[5:12] = [str(uuid.uuid4()), str(len(rows) + 1), action, str(uuid.uuid4()),
                            str(uuid.uuid4()), None, "synthetic-browser-work"]
            change[13] = None
            change[20:22] = ["Synthetic retention decision", None]
            change[23] = str(uuid.uuid4())
            append(change)
            self.assertEqual(len(eligible()), 0 if action == "held" else 1)

        streams = verifier.verified_streams(rows, doc[1])
        state = {"heads": {doc[4]: rows[-1]["digest"]}, "retired": [], "pending": None}
        self.assertEqual(verifier.transition(state, streams), state)
        with self.assertRaisesRegex(ValueError, "Trusted checkpoint"):
            verifier.transition(state, verifier.verified_streams(rows[:-1], doc[1]))
        with self.assertRaisesRegex(ValueError, "deleted evidence reappeared"):
            verifier.transition({"heads": {}, "pending": None, "retired": [{"payload": {"heads": state["heads"]}}]}, streams)

    def test_confidential_original_binds_recipient_route_and_revision(self):
        recipient = self.route_to_alternate()
        for version in (verifier.OFFLINE_ATTACHMENT_FORMAT, verifier.OFFLINE_FORMAT):
            if version == verifier.OFFLINE_FORMAT:
                self.document.pop()
                self.document[0] = version
                self.signed.pop("originals")
                self.encode_capture()
            self.assertEqual(len(verifier.leaf_hash(self.document, self.nonce)), 32)
            for field, altered in (("revision", str(uuid.uuid4())), ("recipient", str(uuid.uuid4())), ("route", "primary")):
                with self.subTest(version=version, field=field):
                    document = copy.deepcopy(self.document)
                    document[24]["confidentialRoute"][field] = altered
                    with self.assertRaises(ValueError):
                        verifier.leaf_hash(document, self.nonce)
            archived = copy.deepcopy(self.document)
            archived[24]["sealedArchive"] = {"approval": str(uuid.uuid4()), "reviewer": str(uuid.uuid4()),
                                             "reason": "Synthetic route withdrawal", "approvedAt": archived[14]}
            self.assertNotEqual(verifier.leaf_hash(archived, self.nonce), verifier.leaf_hash(self.document, self.nonce))
            for key, value in (("approval", ""), ("reviewer", recipient), ("reviewer", archived[9]),
                               ("reason", " "), ("approvedAt", "2027-01-01T00:00:00Z"), ("redirect", recipient)):
                invalid = copy.deepcopy(archived)
                invalid[24]["sealedArchive"][key] = value
                with self.assertRaises(ValueError):
                    verifier.leaf_hash(invalid, self.nonce)
            ordinary = copy.deepcopy(self.document)
            ordinary[17] = None
            with self.assertRaises(ValueError):
                verifier.leaf_hash(ordinary, self.nonce)
            withheld = copy.deepcopy(self.document)
            withheld[24]["withholdingReason"] = "authority"
            with self.assertRaises(ValueError):
                verifier.leaf_hash(withheld, self.nonce)

    def test_old_proofs_do_not_gain_attachments(self):
        old = copy.deepcopy(self.document[:-1])
        old[0] = verifier.OFFLINE_FORMAT
        with self.assertRaisesRegex(ValueError, "Offline attachment manifest mismatch"):
            verifier.leaf_hash(old, self.nonce)
        self.signed.pop("originals")
        self.encode_capture()
        old[24] = self.document[24]
        self.assertEqual(len(verifier.leaf_hash(old, self.nonce)), 32)


if __name__ == "__main__":
    unittest.main()
