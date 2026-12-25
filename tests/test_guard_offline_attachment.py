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


class WithheldDutyTests(unittest.TestCase):
    def test_receiptless_original_and_review_have_independent_custody(self):
        key = bytes(32)
        state = {"heads": {}, "retired": [], "pending": None, "tenant": str(uuid.uuid4())}
        original = {"binding": "a" * 64, "capture": "b" * 64, "photos": "c" * 64}
        reviewed = dict(original, review="d" * 64)

        def advance(previous, *rows):
            streams = verifier.identify_streams({"evidence": [], "dutyHeld": rows}, previous, key)
            return verifier.transition(previous, streams)

        pending = advance(state, original)
        done = advance(pending, reviewed)
        self.assertEqual(len(done["heads"]), 3)
        self.assertEqual(advance(done, reviewed), done)
        for part in reviewed:
            for changed in [{k: v for k, v in reviewed.items() if k != part}, dict(reviewed, **{part: "e" * 64})]:
                with self.assertRaises(ValueError):
                    advance(done, changed)
        with self.assertRaises(ValueError):
            advance(done)
        with self.assertRaises(ValueError):
            advance(done, reviewed, reviewed)
        with self.assertRaises(ValueError):
            advance(done, dict(reviewed, reason="private"))
        with self.assertRaises(ValueError):
            verifier.duty_reference(done, key, str(uuid.uuid4()), str(uuid.uuid4()), False)


class DutyPhotoTests(unittest.TestCase):
    def test_partial_erasure_closes_only_the_originals(self):
        tenant, site, entry, rule = [str(uuid.uuid4()) for _ in range(4)]
        nonce = bytes(range(32))
        photo = b"synthetic photo commitment"
        body = json.dumps({"format": "secpal-duty-v1", "tenant": tenant, "site": site,
                           "id": entry, "statement": {"confirmed": True},
                           "photos": [{"type": "image/jpeg", "length": str(len(photo)),
                                       "sha256": verifier.sha(photo).hex()}]})
        leaf = verifier.sha(b"SecPal guard request v1\0" + nonce + verifier.canonical(body))
        row = {"tenant": tenant, "site": site, "id": entry, "position": "1",
               "bound": True, "browser": True, "leaf": leaf.hex(), "predecessor": verifier.GENESIS.hex(),
               "checkpoint": verifier.checkpoint(site, 1, leaf, verifier.GENESIS).hex(),
               "photoState": "live", "photoBound": True}
        package = {"format": "secpal-duty-proof-v4", "tenant": tenant, "site": site, "nonce": nonce.hex(),
                   "document": body, "photos": [base64.b64encode(photo).decode()]}
        verifier.check_duty(package, leaf.hex())
        key = bytes(32)
        state = {"heads": {}, "retired": [], "pending": None, "tenant": tenant, "authority": "synthetic"}
        live = verifier.duty_streams([row], tenant, key)
        state = verifier.transition(state, live)
        approved = [[site, "photo", 2, rule]]
        order = {"site": site, "original": entry, "members": [entry], "purposes": ["photo"],
                 "held": False, "pending": False, "latest": "2026-10-25T00:25:00.000000Z"}
        snapshot = {"duty": [row], "dutyPolicies": approved, "dutyOrders": [order]}
        erased = "2026-10-27T00:25:00.000000Z"
        self.assertEqual([], verifier.duty_targets(snapshot, approved,
                         verifier.parse_instant("2026-10-27T00:24:59.999999Z"), 1))
        targets = verifier.duty_targets(snapshot, approved, verifier.parse_instant(erased), 1)
        self.assertEqual(targets, [{"checkpoint": verifier.photo_head(leaf.hex(), "live")}])
        pending = verifier.prepare_deletion(state, key, targets, "7")
        closed = verifier.duty_streams([dict(row, photoState=erased)], tenant, key)
        with self.assertRaises(ValueError):
            verifier.transition(state, closed)
        aborted = verifier.transition(pending, live, transaction_status="aborted", live_authority="synthetic")
        self.assertEqual(aborted["heads"], state["heads"])
        done = verifier.transition(pending, closed, transaction_status="committed", live_authority="synthetic")
        self.assertEqual(done["heads"][verifier.duty_handle(key, tenant, site, entry)], leaf.hex())
        with self.assertRaises(ValueError):
            verifier.transition(done, live)
        with self.assertRaises(ValueError):
            verifier.duty_streams([dict(row, photoBound=False)], tenant, key)
        closure = done["heads"][verifier.photo_handle(key, tenant, site, entry, True)]
        receipt = dict(package, format="secpal-duty-proof-v5", photosErased=erased, photos=[])
        verifier.check_duty(receipt, leaf.hex(), closure)
        for changed, supplied in [(receipt, None), (receipt, leaf.hex()), (dict(receipt, photos=package["photos"]), closure),
                                  (dict(package, photos=[]), None), (dict(receipt, photosErased=order["latest"]), closure)]:
            with self.assertRaises(ValueError):
                verifier.check_duty(changed, leaf.hex(), supplied)


class MovementProofTests(unittest.TestCase):
    def test_receipt_disclosure_and_expiry(self):
        nonce = bytes(range(32))
        def commitment(value):
            return verifier.sha(b"SecPal guard request v1\0" + nonce + verifier.canonical(value))

        event, item = str(uuid.uuid4()), str(uuid.uuid4())
        signature = json.dumps({"item": item, "id": event, "ink": base64.b64encode(b"a" * 5120).decode()})
        doc = {"format": "secpal-equipment-v1", "id": event, "item": item,
               "seals": {"signature": commitment(signature).hex()}}
        trusted = verifier.checkpoint(event, 1, commitment(doc), verifier.GENESIS)
        package = {"document": doc, "nonce": base64.b64encode(nonce).decode(),
                   "checkpoint": base64.b64encode(trusted).decode(),
                   "parts": [{"kind": "signature", "value": signature}]}
        self.assertEqual(verifier.check_equipment(package, trusted.hex()), [])
        package["parts"][0]["value"] += " "
        with self.assertRaises(ValueError):
            verifier.check_equipment(package, trusted.hex())
        package["parts"] = []
        self.assertEqual(verifier.check_equipment(package, trusted.hex()), ["signature"])
        with self.assertRaises(ValueError):
            verifier.check_equipment(package, "00" * 32)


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

    def stream(self):
        rows, frontier = [], []

        def append(event):
            leaf = verifier.leaf_hash(event, self.nonce)
            root = verifier.add_leaf(frontier, (0, leaf))
            prior = bytes.fromhex(rows[-1]["digest"]) if rows else verifier.GENESIS
            head = verifier.checkpoint(event[4], len(rows) + 1, root, prior)
            rows.append(dict(document=event, leaf=leaf.hex(), nonce=self.nonce, predecessor=prior.hex(),
                             position=event[6], entry=event[4], tenant=event[1], site=event[2], recipient=event[17],
                             event=event[5], kind=event[7], received=event[14], root=root.hex(), digest=head.hex()))

        return rows, append

    def late_capture(self):
        issued = 1_796_947_170_000
        self.signed.update(timing=dict(roundTripMillis=100, proofAgeMillis=2000, captureAgeMillis=5000),
                           proofEarliest=issued+897, proofLatest=issued+3003,
                           captureEarliest=issued+3894, captureLatest=issued+6006)
        evidence = self.document[24]
        evidence.update(authority=dict(issuedAt="2026-12-10T23:59:30Z", expiresAt="2026-12-10T23:59:36.007Z"),
                        captureEarliest="2026-12-10T23:59:33.894Z", captureLatest="2026-12-10T23:59:36.006Z",
                        personalProofAt="2026-12-10T23:59:33.003Z", acceptedAt="2026-12-11T00:00:01Z")
        self.document[12] = self.signed["record"]["occurredAt"] = "2026-12-10T23:59:00Z"
        self.document[13] = self.signed["record"]["capturedAt"] = "2026-12-10T23:59:35Z"
        self.document[14] = "2026-12-11T00:00:00Z"
        self.encode_capture()
        return evidence

    def test_signed_bounds_survive_expiry_and_delay_with_original(self):
        evidence = self.late_capture()
        verifier.offline_payload(self.document)
        evidence["authority"]["expiresAt"] = evidence["captureLatest"]
        with self.assertRaisesRegex(ValueError, "signed interval"):
            verifier.offline_payload(self.document)
        evidence["authority"]["expiresAt"] = "2026-12-10T23:59:36.007Z"
        evidence["acceptedAt"] = "2026-12-10T23:59:37Z"
        with self.assertRaisesRegex(ValueError, "precedes"):
            verifier.offline_payload(self.document)

    def test_withheld_evidence_is_not_a_direct_acceptance(self):
        evidence = self.late_capture()
        evidence["withholdingReason"] = "authority-changed"
        with self.assertRaisesRegex(ValueError, "marked accepted"):
            verifier.offline_payload(self.document)
        del evidence["acceptedAt"]
        verifier.offline_payload(self.document)

    def test_late_ordinary_chain_with_original_survives_restore(self):
        self.late_capture()
        self.matter_cohort(False)

    def test_late_named_chain_with_original_survives_restore(self):
        self.late_capture()
        self.matter_cohort(True)

    def test_matter_cohort_handover_replay_and_isolated_restore(self):
        self.matter_cohort(False)

    def test_named_matter_handover_replay_and_isolated_restore(self):
        self.matter_cohort(True)

    def test_confirmed_matter_amendments_after_expiry_and_restore(self):
        for private in (False, True):
            with self.subTest(private=private):
                self.setUp()
                self.late_capture()
                self.matter_cohort(private, amend=True)

    def matter_cohort(self, private, amend=False):
        doc = self.document
        creator, recipient = doc[9], str(uuid.uuid4())
        root, link, closed, reopened = (str(uuid.uuid4()) for _ in range(4))
        doc[14] = "2026-12-11T00:00:00.000000Z"
        self.signed["record"].update(confidential=False, openMatter=False)
        if private:
            doc[17] = recipient
            self.signed["record"].update(confidential=True, expectedRecipient=recipient)
        doc[4] = doc[18] = root
        rows, append = self.stream()
        linked, follow = self.stream()

        def event(kind, request, base, state, after=None):
            doc[5] = doc[23] = self.signed["record"]["requestId"] = request
            doc[19] = state
            self.signed["amendment"] = doc[24]["amendment"] = {
                "entryId": root, "expectedVersion": base, "kind": kind}
            if private:
                route = "matter" if after else "alternate"
                revision = base if after else str(uuid.uuid4())
                self.signed["routeRevision"] = revision
                self.signed["record"]["route"] = route
                doc[24]["confidentialRoute"] = {"revision": revision, "recipient": recipient, "route": route}
                if after:
                    self.signed["target"] = "bound root"
                    self.signed["originalMember"] = doc[24]["originalMember"] = creator
            if after:
                self.signed["matterAfter"] = doc[24]["matterAfter"] = after
            self.encode_capture()
            return copy.deepcopy(doc)

        doc[21]["title"] = "Barrier key missing"
        append(event("opened", root, root, "open"))
        doc[8], doc[9] = str(uuid.uuid4()), recipient
        self.signed["membership"] = doc[9]
        doc[4], doc[25][0]["id"] = str(uuid.uuid4()), str(uuid.uuid4())
        doc[21]["title"] = "Replacement key found"
        follow(event("linked", link, root, None, root))
        doc.pop()
        self.signed.pop("originals")
        self.signed["record"]["content"]["title"] = "Barrier key missing"
        doc[0], doc[4], doc[21] = verifier.OFFLINE_FORMAT, root, None
        doc[6], doc[7] = "2", "closed"
        append(event("closed", closed, root, "closed", link))
        doc[6], doc[7] = "3", "reopened"
        append(event("reopened", reopened, closed, "open", closed))
        self.assertNotEqual(rows[0]["document"][9], linked[0]["document"][9])

        def eligible(restored):
            return verifier.eligible_targets({"evidence": copy.deepcopy(restored)}, doc[1], [(None, None, 30)],
                                             verifier.parse_instant("2027-03-01T00:00:00Z"), 10)

        if amend:
            self.signed.pop("matterAfter")
            doc[24].pop("matterAfter")
            self.signed["target"] = "bound confirmed entry"

            def amendment(stream, kind):
                original = stream[0]["document"]
                base = stream[-1]["event"]
                doc[4], doc[19] = original[4], stream[-1]["document"][19]
                doc[5], doc[6], doc[7] = str(uuid.uuid4()), str(len(stream)+1), kind
                doc[23] = self.signed["record"]["requestId"] = str(uuid.uuid4())
                self.signed["amendment"] = doc[24]["amendment"] = {
                    "entryId": doc[4], "expectedVersion": base, "matterId": root, "kind": kind}
                if private:
                    self.signed["record"]["route"] = "entry"
                    self.signed["routeRevision"] = base
                    self.signed["originalMember"] = doc[24]["originalMember"] = original[9]
                    doc[24]["confidentialRoute"].update(route="entry", revision=base)
                content = copy.deepcopy(original[21])
                doc[20] = None
                if kind == "supplemented":
                    doc[0] = verifier.OFFLINE_ATTACHMENT_FORMAT
                    doc.append(copy.deepcopy(original[25]))
                    doc[25][0]["id"] = str(uuid.uuid4())
                    self.signed["originals"] = [{k: v for k, v in doc[25][0].items() if k != "id"}]
                else:
                    doc[0] = verifier.OFFLINE_FORMAT
                    del doc[25:]
                    self.signed.pop("originals", None)
                    doc[20] = self.signed["amendment"]["reason"] = "Checked again"
                if kind == "corrected":
                    content["title"] = "Updated description"
                self.signed["record"]["content"] = content
                doc[21] = None if kind == "cancelled" else content
                self.encode_capture()
                return copy.deepcopy(doc)

            append(amendment(rows, "corrected"))
            follow(amendment(linked, "supplemented"))
            follow(amendment(linked, "cancelled"))
            self.assertEqual([root, root], [x["cohort"] for x in eligible(rows + linked)])
            changed = copy.deepcopy(linked[-2]["document"])
            changed[18] = str(uuid.uuid4())
            with self.assertRaisesRegex(ValueError, "matter binding"):
                verifier.offline_payload(changed)
            changed = copy.deepcopy(rows[-1]["document"])
            changed[19] = "closed"
            append_stream, replay = self.stream()
            for item in rows[:-1]:
                replay(item["document"])
            replay(changed)
            with self.assertRaisesRegex(ValueError, "matter state"):
                eligible(append_stream + linked)
            return

        self.assertEqual([root, root], [x["cohort"] for x in eligible(rows + linked)])
        if private:
            for field in ("recipient", "originalMember"):
                changed = copy.deepcopy(linked)
                event = changed[0]["document"]
                if field == "recipient":
                    event[17] = creator
                else:
                    event[24][field] = recipient
                with self.assertRaisesRegex(ValueError, "recipient or original"):
                    verifier.verify_matter_dependencies(changed + rows)
        with self.assertRaisesRegex(ValueError, "predecessor"):
            eligible(rows)
        with self.assertRaisesRegex(ValueError, "base mismatch"):
            verifier.verify_change(doc, root, self.signed["record"]["content"])
        for action in ("held", "released"):
            hold = copy.deepcopy(doc[:24])
            hold[0], hold[5], hold[6], hold[7] = verifier.FORMAT, str(uuid.uuid4()), str(len(rows)+1), action
            hold[10], hold[11], hold[13] = None, "synthetic-browser-work", None
            hold[20], hold[23] = "Check equipment history", str(uuid.uuid4())
            append(hold)
            self.assertEqual(len(eligible(rows + linked)), 0 if action == "held" else 2)
        doc[24]["matterAfter"] = root
        with self.assertRaisesRegex(ValueError, "predecessor"):
            verifier.leaf_hash(doc, self.nonce)
        linked[0]["document"][18] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "matter binding"):
            eligible(rows + linked)

    def test_stale_matter_event_keeps_its_original_outside_the_cohort(self):
        doc = self.document
        self.signed["record"].update(confidential=False, openMatter=False)
        self.signed["target"] = "confirmed synthetic target"
        self.signed["amendment"] = doc[24]["amendment"] = {
            "entryId": str(uuid.uuid4()), "expectedVersion": str(uuid.uuid4()), "kind": "linked"}
        doc[24]["withholdingReason"] = "target-changed"
        self.encode_capture()
        verifier.leaf_hash(doc, self.nonce)
        doc[18] = doc[24]["amendment"]["entryId"]
        with self.assertRaisesRegex(ValueError, "custody"):
            verifier.leaf_hash(doc, self.nonce)
        doc[18] = None
        doc[17] = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            verifier.leaf_hash(doc, self.nonce)

    def test_proposal_hold_survives_decline_and_requires_a_reasoned_release(self):
        doc = self.document
        doc[14] = "2026-12-11T00:00:00.000000Z"
        self.signed["record"].update(confidential=False, openMatter=False)
        self.signed["target"] = "protected target"
        self.signed["amendment"] = doc[24]["amendment"] = {
            "entryId": str(uuid.uuid4()), "expectedVersion": str(uuid.uuid4()), "kind": "supplemented"}
        doc[24]["withholdingReason"] = "target-changed"
        self.encode_capture()
        reviewer, officer = [(str(uuid.uuid4()), str(uuid.uuid4())) for _ in range(2)]

        def plan(*steps):
            rows, append = self.stream()
            append(doc)
            for step in steps:
                decision = copy.deepcopy(doc[:24])
                kind, reason = step if isinstance(step, tuple) else (step, "Synthetic reason")
                actor, member = officer if kind in ("held", "released") else reviewer
                decision[0] = verifier.FORMAT
                decision[5:12] = [str(uuid.uuid4()), str(len(rows) + 1), kind, actor, member, None, "synthetic-browser-work"]
                decision[13] = None
                decision[20], decision[21], decision[23] = reason, None, str(uuid.uuid4())
                append(decision)
            return verifier.eligible_targets({"evidence": rows}, doc[1], [(None, None, 30)],
                                             verifier.parse_instant("2027-03-01T00:00:00Z"), 10)

        self.assertFalse(plan("held", "offline-clarification", "released"))
        self.assertFalse(plan("held", "offline-clarification", "offline-declined"))
        self.assertFalse(plan("offline-declined", "held"))
        self.assertEqual([x["entry"] for x in plan("held", "offline-declined", "released")], [doc[4]])
        for steps in [("released",), ("held", "held"), (("held", " "),), ("held", ("released", None)),
                      ("held", "offline-accepted"), ("offline-declined", "held", "offline-clarification"),
                      ("offline-declined", "corrected")]:
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                plan(*steps)

    def test_returning_author_is_still_the_author_after_another_person_corrects(self):
        for offline in (False, True):
            with self.subTest(offline=offline):
                first = copy.deepcopy(self.document[:24])
                first[0], first[11] = verifier.FORMAT, "android-work"
                first[9] = str(uuid.uuid4())  # revoked historical membership
                worker, active = first[8], self.document[9]
                other, other_member = str(uuid.uuid4()), str(uuid.uuid4())

                def verify(flagger, membership):
                    rows, append = self.stream()
                    append(first)
                    for kind, account, member in (("corrected", worker, active), ("corrected", other, other_member),
                                                  ("flagged", flagger, membership)):
                        doc = copy.deepcopy(first)
                        doc[5:10] = [str(uuid.uuid4()), str(len(rows) + 1), kind, account, member]
                        doc[20], doc[23] = "Verified location", str(uuid.uuid4())
                        if kind == "flagged":
                            doc[21] = None
                        if offline:
                            doc[0], doc[11] = verifier.OFFLINE_FORMAT, "android-work-offline"
                            change = {"entryId": doc[4], "expectedVersion": rows[-1]["event"],
                                      "kind": kind, "reason": doc[20]}
                            capture = copy.deepcopy(self.signed)
                            capture.pop("originals")
                            capture.update(membership=member, target="synthetic target", amendment=change)
                            capture["record"].update(requestId=doc[23], confidential=False, openMatter=False)
                            payload = json.dumps(capture).encode()
                            doc.append(dict(self.document[24], amendment=change,
                                            endpointPayload=base64.b64encode(payload).decode(),
                                            endpointPayloadDigest=verifier.sha(payload).hex()))
                        append(doc)
                    return verifier.verified_streams(rows, first[1])

                self.assertEqual(len(verify(other, other_member)[first[4]]), 4)
                with self.assertRaisesRegex(ValueError, "own entry"):
                    verify(worker, active)

    def test_attachment_only_supplement_needs_the_exact_preceding_event(self):
        doc = self.document
        previous = copy.deepcopy(doc[:24])
        previous[0] = verifier.FORMAT
        previous[5], previous[11], previous[23] = str(uuid.uuid4()), "android-work", str(uuid.uuid4())
        previous[21]["notes"] = "Already confirmed"
        doc[6:8] = ["2", "supplemented"]
        doc[21] = copy.deepcopy(previous[21])
        self.signed["record"].update(confidential=False, openMatter=False)
        self.signed["target"] = "protected target"
        self.signed["amendment"] = doc[24]["amendment"] = {
            "entryId": doc[4], "expectedVersion": previous[5], "kind": "supplemented"}
        self.encode_capture()

        def restored():
            rows, append = self.stream()
            append(previous)
            append(doc)
            return verifier.verified_streams(rows, doc[1])

        self.assertEqual(len(restored()[doc[4]]), 2)
        doc[21]["notes"] = "Overwritten"
        with self.assertRaisesRegex(ValueError, "replaced"):
            restored()
        doc[21] = previous[21]
        previous[5] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "base"):
            restored()
        doc[4] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "target"):
            verifier.leaf_hash(doc, self.nonce)

    def test_private_attachment_only_supplement_and_separate_sealed_custody(self):
        doc = self.document
        previous = copy.deepcopy(doc[:24])
        previous[0], previous[5], previous[11], previous[23] = verifier.FORMAT, str(uuid.uuid4()), "android-work", str(uuid.uuid4())
        previous[8], previous[9] = str(uuid.uuid4()), str(uuid.uuid4())
        previous[17] = doc[17] = doc[9]
        doc[6:8] = ["2", "supplemented"]
        self.signed["record"].update(confidential=True, expectedRecipient=doc[9], route="entry", openMatter=False)
        self.signed.update(target="protected private target", routeRevision=previous[5])
        self.signed["originalMember"] = doc[24]["originalMember"] = previous[9]
        self.signed["amendment"] = doc[24]["amendment"] = {
            "entryId": doc[4], "expectedVersion": previous[5], "kind": "supplemented"}
        doc[24]["confidentialRoute"] = {"revision": previous[5], "recipient": doc[9], "route": "entry"}
        self.encode_capture()

        def restored():
            rows, append = self.stream()
            append(previous)
            append(doc)
            return verifier.verified_streams(rows, doc[1])

        self.assertEqual(len(restored()[doc[4]]), 2)
        previous[9] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "membership"):
            restored()
        previous[9] = self.signed["originalMember"]
        previous[5] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "base"):
            restored()
        doc[4], doc[6], doc[7] = str(uuid.uuid4()), "1", "recorded"
        doc[24]["sealedArchive"] = {"approval": str(uuid.uuid4()), "reviewer": str(uuid.uuid4()),
                                    "approvedAt": doc[14], "reason": "Version superseded"}
        rows, append = self.stream()
        append(doc)
        for action in ("held", "released"):
            hold = copy.deepcopy(doc[:24])
            hold[0], hold[5], hold[6], hold[7] = verifier.FORMAT, str(uuid.uuid4()), str(len(rows)+1), action
            hold[8:12] = [str(uuid.uuid4()), str(uuid.uuid4()), None, "synthetic-browser-work"]
            hold[13], hold[20], hold[21], hold[23] = None, "Synthetic custody", None, str(uuid.uuid4())
            append(hold)
        self.assertEqual(len(verifier.verified_streams(rows, doc[1])[doc[4]]), 3)
        doc[24]["sealedArchive"]["reviewer"] = previous[9]
        with self.assertRaisesRegex(ValueError, "archive decision"):
            verifier.leaf_hash(doc, self.nonce)

    def test_changes_bind_reasons_and_cannot_use_new_report_routes(self):
        doc = self.document
        doc.pop()
        doc[0] = verifier.OFFLINE_FORMAT
        doc[6] = "2"
        self.signed.pop("originals")
        self.signed["target"] = "protected target"
        self.signed["record"].update(confidential=False, openMatter=False)
        for action in ("corrected", "cancelled", "flagged"):
            doc[7], doc[20] = action, "Verified location"
            doc[21] = self.signed["record"]["content"] if action == "corrected" else None
            self.signed["amendment"] = doc[24]["amendment"] = {
                "entryId": doc[4], "expectedVersion": str(uuid.uuid4()), "kind": action, "reason": doc[20]}
            self.encode_capture()
            verifier.leaf_hash(doc, self.nonce)
            doc[20] = "Substitution"
            with self.assertRaises(ValueError):
                verifier.leaf_hash(doc, self.nonce)
        doc[20] = "Verified location"
        self.route_to_alternate()
        with self.assertRaisesRegex(ValueError, "amendment"):
            verifier.leaf_hash(doc, self.nonce)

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

    def route_to_alternate(self):
        recipient, revision = str(uuid.uuid4()), str(uuid.uuid4())
        self.document[17] = recipient
        self.signed["record"].update(confidential=True, route="alternate", expectedRecipient=recipient)
        self.signed["routeRevision"] = revision
        self.document[24]["confidentialRoute"] = {"revision": revision, "recipient": recipient, "route": "alternate"}
        self.encode_capture()
        return recipient

    def test_sealed_retention_and_restore_follow_the_original_checkpoint(self):
        self.sealed_restore(False)

    def test_undeliverable_private_link_stays_separate_on_restore(self):
        self.sealed_restore(True)

    def sealed_restore(self, link):
        self.route_to_alternate()
        doc = self.document
        if link:
            base = str(uuid.uuid4())
            doc[17] = doc[9]
            self.signed["record"].update(route="matter", expectedRecipient=doc[9], openMatter=False)
            self.signed["routeRevision"] = base
            self.signed["originalMember"] = doc[24]["originalMember"] = str(uuid.uuid4())
            self.signed["target"] = "bound target"
            self.signed["matterAfter"] = doc[24]["matterAfter"] = base
            self.signed["amendment"] = doc[24]["amendment"] = {
                "entryId": base, "expectedVersion": base, "kind": "linked"}
            doc[24]["confidentialRoute"] = {"revision": base, "recipient": doc[9], "route": "matter"}
            self.encode_capture()
        doc[14] = "2026-12-11T00:00:00.000000Z"
        doc[24]["sealedArchive"] = {"approval": str(uuid.uuid4()), "reviewer": str(uuid.uuid4()),
                                    "approvedAt": doc[14], "reason": "Synthetic route withdrawn"}
        rows, append = self.stream()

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

    def test_mixed_manifests_survive_proof_and_recovery(self):
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")
        originals = [self.bytes, png, b"synthetic JPEG commitment"]
        for media, data in zip(("image/png", "image/jpeg"), originals[1:], strict=True):
            claim = dict(self.signed["originals"][0], type=media, length=str(len(data)), sha256=verifier.sha(data).hex())
            self.signed["originals"].append(claim)
            self.document[25].append(dict(claim, id=str(uuid.uuid4())))
        self.encode_capture()
        online = copy.deepcopy(self.document[:24] + self.document[25:])
        online[0], online[10], online[11] = verifier.ATTACHMENT_FORMAT, None, "browser"
        for document in (online, self.document):
            with self.subTest(format=document[0]), tempfile.TemporaryDirectory() as directory:
                rows, append = self.stream()
                append(document)
                head = rows[0]
                package = dict(format=document[0], algorithm=verifier.ALGORITHM, document=document,
                               checkpoint=head, nonce=self.nonce, siblings=[])
                verifier.check_proof(package, head["digest"])
                path = Path(directory) / "original"
                for file, data in zip(document[-1], originals, strict=True):
                    path.write_bytes(data)
                    verifier.check_original(document, file["id"], path)
                    path.write_bytes(data + b"!")
                    with self.assertRaises(ValueError):
                        verifier.check_original(document, file["id"], path)
                for change in (dict(type="image/gif"), dict(source="captured", capturedAt="2026-12-11T00:00:00.000000+00:00"),
                               dict(capturedAt=document[12]), dict(id=document[-1][0]["id"])):
                    invalid = copy.deepcopy(document)
                    invalid[-1][1].update(change)
                    with self.assertRaises(ValueError):
                        verifier.attachment_manifest(invalid)
                changed = copy.deepcopy(document)
                changed[-1][1]["type"] = "image/jpeg"
                with self.assertRaises(ValueError):
                    verifier.check_proof(dict(package, document=changed), head["digest"])
        self.signed["originals"].reverse()
        self.encode_capture()
        with self.assertRaisesRegex(ValueError, "description mismatch"):
            verifier.leaf_hash(self.document, self.nonce)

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
