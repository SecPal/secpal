// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64
import java.util.UUID

class OfflineEquipmentTest {
    private val catalog = """{
        "permissions":32985348833280,"revision":"site","policy":{"receipt":"required"},
        "parties":[{"id":"firm","kind":"company","name":"Technik"}],"places":[{"id":"A"}],
        "items":[{"id":"key","revision":"version","details":{"name":"K-017"},
        "rules":{"mode":"listed","allowed":[{"party":"firm","from":100,"until":110}]},
        "current":{"status":"stored","place":"A","condition":"good","usable":true}}]
    }"""
    private val interval = OfflineCaptureWindow(100, 109, 5)
    private fun issue() = JSONObject("""{
        "id":"a","kind":"issue","item":"key","revision":"version","policy":"site",
        "confirmed":true,"visitor":"Test","company":"firm","affiliation":true
    }""").put("ink", Base64.getEncoder().encodeToString(ByteArray(5120) { 1 }))
        .put("declaration", "Ich bestätige den Empfang von K-017 (key) als Test · Technik. " +
            "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: a.")

    @Test
    fun passkeyReceiptCannotUseTheOfflineQueueOrInk() {
        val view = JSONObject(catalog)
        view.getJSONObject("policy").put("receipt", "passkey")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, issue(), interval) }
        val unsigned = issue().apply { remove("ink"); remove("declaration") }
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, unsigned, interval) }
    }

    @Test
    fun onlineReceiptUsesThePinnedOriginAndExactServerChallenge() {
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 5 })
        val options = JSONObject().put("challenge", challenge).put("userVerification", "required")
            .put("rpId", WorkTransport.HOST)
        val handle = ByteArray(16) { it.toByte() }
        val offer = JSONObject().put("options", options).put("declaration", "Receipt")
            .put("userHandle", Base64.getEncoder().encodeToString(handle))
        val request = EquipmentFidoRequest(offer)
        assertEquals(1, request.display().length())
        assertEquals("Receipt", request.display().getString("declaration"))
        val other = handle.reversedArray()
        assertEquals(1, request.eligibleAssertionIndex(listOf(other, handle, other)))
        assertEquals(0, request.eligibleAssertionIndex(listOf(handle, other)))
        for (candidates in listOf(emptyList(), listOf(other), listOf(handle, other, handle))) {
            val rejected = EquipmentFidoRequest(offer)
            assertEquals(null, rejected.eligibleAssertionIndex(candidates))
            assertEquals(true, rejected.unmatched)
        }
        val data = JSONObject(String(request.clientDataJson, Charsets.UTF_8))
        assertEquals(WorkTransport.ORIGIN, data.getString("origin"))
        assertEquals(challenge, data.getString("challenge"))
        val proof = OfflineFidoAssertion(byteArrayOf(1), request.clientDataJson, byteArrayOf(2), byteArrayOf(3), handle)
        assertEquals("AQ", request.answer(proof).getString("rawId"))
        assertThrows(IllegalArgumentException::class.java) { request.answer(proof.copy(clientDataJson = byteArrayOf())) }
        for (wrong in listOf(null, other)) {
            val rejected = EquipmentFidoRequest(offer)
            assertThrows(IllegalArgumentException::class.java) { rejected.answer(proof.copy(userHandle = wrong)) }
            assertEquals(true, rejected.unmatched)
        }
        // A failed attempt does not poison a new server offer.
        assertEquals("AQ", EquipmentFidoRequest(offer).answer(proof).getString("rawId"))
        options.put("userVerification", "preferred")
        assertThrows(IllegalArgumentException::class.java) { EquipmentFidoRequest(offer) }
        options.put("userVerification", "required").put("rpId", "other.invalid")
        assertThrows(IllegalArgumentException::class.java) { EquipmentFidoRequest(offer) }
        options.put("rpId", WorkTransport.HOST)
        assertThrows(IllegalArgumentException::class.java) { EquipmentFidoRequest(offer.put("userHandle", "AQ==")) }
    }

    @Test
    fun approvalCoversWholeIntervalAndOriginalStatement() {
        val view = JSONObject(catalog)
        checkMovement(view, issue(), interval)
        for (invalid in listOf(
            issue().put("affiliation", false), issue().put("purpose", "changed"),
            issue().put("ink", ""), issue().put("missing", "refused"),
            issue().put("policy", "old"), issue().put("previous", "earlier")
        )) assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, interval) }
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(view, issue(), interval.copy(latestEpochMillis = 110))
        }
    }

    @Test
    fun scanNeedsUniqueLiveAssignmentAndKeepsLeadingZeroes() {
        assertEquals("4936155fe632843951d8b300cfe3d2b1b210a3e9efe86c89799d1144fad396a5",
            equipmentTagDigest("site", byteArrayOf(0, 1, 2, 3)))
        for (invalid in listOf(byteArrayOf(), byteArrayOf(8, 1, 2, 3), ByteArray(7))) {
            assertThrows(IllegalArgumentException::class.java) { equipmentTagDigest("site", invalid) }
        }
        val view = JSONObject(catalog)
        val label = JSONObject("""{"id":"one","item":"key","starts":100,"kind":"qr","digest":"abc"}""")
        val labels = org.json.JSONArray().put(label)
        view.put("labels", labels)
        val move = issue().put("label", "one")
        checkMovement(view, move, interval)
        label.put("item", "other")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        label.put("item", "key").put("ends", 104)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        label.remove("ends")
        labels.put(JSONObject("""{"id":"two","item":"other","kind":"qr","digest":"abc"}"""))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        checkMovement(view, issue(), interval)
    }

    private fun JSONObject.key() = getJSONArray("items").getJSONObject(0)
    private fun JSONObject.current() = key().getJSONObject("current")

    private fun stock() = JSONObject(catalog).apply {
        key().put("rules", JSONObject("""{"mode":"any","allowed":[],"receipt":"none"}"""))
    }

    private fun outgoing(id: String, previous: String? = null) = JSONObject()
        .put("id", id).put("kind", "issue").put("item", "key").put("previous", previous)
        .put("policy", "site").put("revision", "version").put("confirmed", true).put("visitor", "Guest")

    private val issuedAt = OfflineCaptureWindow(11999, 12001, 10)
    private val recordedAt = OfflineCaptureWindow(12999, 13001, 1010)

    private fun ids(vararg names: String) = JSONArray().apply { names.forEach { put(it) } }

    private fun keySet(vararg names: String) = stock().apply {
        key().put("id", "set").put("members", ids(*names))
        key().getJSONObject("details").put("kind", "keyset")
        for (name in names) {
            val member = stock().key().put("id", name).put("containedIn", "set")
            member.getJSONObject("details").put("kind", "key")
            member.getJSONObject("current").put("status", "contained").put("usable", false)
            getJSONArray("items").put(member)
        }
    }

    private fun JSONObject.member() = getJSONArray("items").getJSONObject(1)
    private fun setIssue(id: String, previous: String? = null) =
        outgoing(id, previous).put("item", "set").put("members", ids("key"))

    private fun intake(id: String, previous: String, inspection: String) = JSONObject()
        .put("id", id).put("previous", previous).put("kind", "found").put("confirmed", true)
        .put("policy", "site").put("revision", "version").put("item", "set")
        .put("members", ids("key")).put("place", "A").put("inspection", inspection)

    @Test
    fun transfersAndInspectionsKeepTheWholeSetTogether() {
        val view = keySet("key").sealable().put("stockEnabled", true)
        view.getJSONArray("places").put(JSONObject().put("id", "B"))
        val move = intake("transfer", "prior", "complete").put("kind", "transfer")
            .put("source", "A").put("place", "B")
        view.current().put("last", "prior").put("earliest", 10).put("latest", 20)
        for (invalid in listOf(
            JSONObject(move.toString()).put("source", "B"), JSONObject(move.toString()).put("place", "C"),
            JSONObject(move.toString()).put("members", ids()), JSONObject(move.toString()).put("place", "A")
        )) assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, interval) }
        projectEquipment(view, listOf(checkMovement(view, move, interval)))
        assertEquals("B", view.current().getString("place"))
        assertEquals("contained", view.member().getJSONObject("current").getString("status"))
        val check = intake("inspect", "transfer", "complete").put("kind", "inspect")
            .put("place", "B").put("source", "B").put("condition", "damaged").put("usable", true)
        projectEquipment(view, listOf(checkMovement(view, check, issuedAt)))
        assertEquals("damaged", view.current().getString("condition"))
        assertEquals(true, view.current().getBoolean("usable"))
        assertEquals(true, view.current().isNull("case"))
    }

    @Test
    fun stockUsesDecimalStringsAndMarksLateIncomingMoves() {
        val view = stock().sealable().put("stockEnabled", true).put("history", JSONArray())
        view.getJSONArray("places").put(JSONObject().put("id", "B"))
        view.key().getJSONObject("details").put("kind", "material").put("unit", "m")
        view.key().put("current", JSONObject("""{"status":"unchecked","last":"count","levels":[
            {"place":"A","balance":"9007199254740993.000001"},
            {"place":"B","balance":"8","last":"count","review":"count","reviewedThrough":80}]}"""))
        val move = JSONObject("""{"kind":"relocate","id":"move","item":"key","previous":"count",
            "policy":"site","revision":"version","confirmed":true,"occurred":71,"late":true,"reason":"Late",
            "stock":{"material":"key","previous":"count","amount":"0.000001","place":"A","destination":"B"}}""")
        assertThrows(IllegalArgumentException::class.java) {
            val missing = JSONObject(move.toString())
            missing.getJSONObject("stock").remove("destination")
            checkMovement(view, missing, interval)
        }
        for (bad in listOf("0", "-1", "1.0000001", "1e2", "1,5", ""))
            assertThrows(IllegalArgumentException::class.java) {
                val invalid = JSONObject(move.toString())
                invalid.getJSONObject("stock").put("amount", bad)
                checkMovement(view, invalid, interval)
            }
        val projection = checkMovement(view, move, interval)
        projectEquipment(view, listOf(projection))
        assertEquals(false, view.has("history"))
        val levels = view.current().rows("levels").associateBy { it.getString("place") }
        assertEquals("9007199254740993", levels.getValue("A").getString("balance"))
        assertEquals("8.000001", levels.getValue("B").getString("balance"))
        assertEquals("move", levels.getValue("B").getString("case"))
        assertEquals(true, levels.getValue("B").getBoolean("stale"))
        projectEquipment(view, listOf(projection))
        assertEquals(true, view.key().getBoolean("stockUncertain"))
        assertEquals("8.000001", view.current().rows("levels").single { it.field("place") == "B" }.getString("balance"))
    }

    @Test
    fun linkedSealDebitsOnlyOneWholePieceAtApplication() {
        val view = stock().sealable().put("stockEnabled", true)
        val material = JSONObject("""{"id":"seals","revision":"material","details":{"kind":"material",
            "unit":"seal","disposableSeal":true},"current":{"status":"unchecked","levels":[{"place":"A","balance":"5"}]}}""")
        view.getJSONArray("items").put(material)
        val input = JSONObject("""{"material":"seals","amount":"1","place":"A"}""")
        for (bad in listOf("0.5", "2")) assertThrows(IllegalArgumentException::class.java) {
            checkMovement(view, applyTag().put("stock", JSONObject(input.toString()).put("amount", bad)), interval)
        }
        val apply = checkMovement(view, applyTag().put("stock", input), interval)
        projectEquipment(view, listOf(apply))
        assertEquals("4", material.getJSONObject("current").rows("levels").single().getString("balance"))
        val check = sealMove("verify", "check", view.seal())
        check.getJSONObject("seal").put("status", "intact")
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(view, check.put("stock", input.put("previous", "original")), issuedAt)
        }
    }

    @Test
    fun scanAndManualSelectionRespectTheExactUnit() {
        val view = keySet("key")
        val label = JSONObject("""{"id":"one","item":"key","starts":100,"kind":"qr","digest":"abc"}""")
        view.put("labels", JSONArray().put(label))
        for (invalid in listOf(
            outgoing("single").put("kind", "found").put("place", "A"),
            outgoing("single").put("kind", "observe").put("reason", "Check").put("label", "one"),
            setIssue("wrong").put("label", "one"),
            setIssue("omitted").apply { remove("members") },
            setIssue("missing").put("members", ids()),
            setIssue("extra").put("members", ids("key", "extra")),
            setIssue("unchecked").put("inspection", "unchecked")
        )) assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, interval) }
        label.put("item", "set")
        checkMovement(view, setIssue("scan").put("label", "one"), interval)
        checkMovement(view, setIssue("manual"), interval)
        view.member().getJSONObject("details").put("kind", "radio")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, setIssue("radio"), interval) }
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(stock(), outgoing("bare").put("members", ids()), interval)
        }
    }

    @Test
    fun inspectionAndTimeReferToTheCurrentComposition() {
        val view = keySet("key")
        view.current().put("assembledAt", 101).put("last", "assembled")
        val move = intake("new", "assembled", "unchecked")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        checkMovement(view, move, issuedAt)
        move.put("late", true).put("reason", "Previous shift").put("occurred", 100)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, issuedAt) }
        move.put("occurred", 101)
        checkMovement(view, move, issuedAt)
        move.put("absent", ids("key"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, issuedAt) }
        move.remove("absent")
        move.remove("inspection")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, issuedAt) }
        val unregistered = keySet()
        val first = JSONObject("""{"id":"verified","kind":"verify","item":"set",
            "members":[],"inspection":"incomplete","place":"A","policy":"site","revision":"version",
            "confirmed":true,"reason":"One missing"}""")
        unregistered.current().put("status", "unchecked")
        val projected = checkMovement(unregistered, first, issuedAt)
        projectEquipment(unregistered, listOf(projected))
        assertEquals(0, unregistered.current().getJSONArray("absent").length())
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(unregistered, setIssue("again", "verified").put("members", ids()), recordedAt)
        }
    }

    @Test
    fun memberRequirementsStillApplyDuringASetEmergency() {
        val view = keySet("key")
        view.key().getJSONObject("rules").put("mode", "closed").put("emergency", JSONObject("""
            {"mode":"once","approval":"once","receipt":"none","reason":"Emergency",
             "recipient":{"party":"firm","from":100,"until":120}}
        """))
        val rule = JSONObject(catalog).key().getJSONObject("rules").put("receipt", "none")
        view.member().put("rules", rule)
        val move = setIssue("loan").put("emergency", true).put("company", "firm").put("affiliation", true)
        checkMovement(view, move, interval)
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(view, move, interval.copy(latestEpochMillis = 110))
        }
        rule.put("purpose", true).put("deadline", true)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        move.put("purpose", "Repair")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        move.put("due", 150)
        assertEquals("once", checkMovement(view, move, interval).getString("usedApproval"))
        rule.put("mode", "closed")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        checkMovement(view, move.put("kind", "discrepancy").put("reason", "Already handed out"), interval)
    }

    @Test
    fun theStrongestReceiptBindsEveryMemberOrExplicitlyNamesAnUnregisteredSet() {
        val view = keySet("a", "b")
        val memberRule = view.member().getJSONObject("rules")
        memberRule.put("receipt", "required")
        val move = setIssue("a").put("members", ids("a", "b"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        val statement = "Ich bestätige den Empfang von K-017 (set) als Guest. " +
            "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: a."
        move.put("ink", issue().getString("ink")).put("declaration", statement)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        move.put("declaration", "$statement Satzumfang: a, b.")
        val projection = checkMovement(view, move, interval)
        assertFalse(projection.has("ink") || projection.has("declaration"))
        memberRule.put("receipt", "optional")
        checkMovement(view, move, interval)
        memberRule.put("receipt", "none")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        val unregistered = keySet()
        unregistered.key().getJSONObject("rules").put("receipt", "required")
        move.put("members", ids())
        assertThrows(IllegalArgumentException::class.java) { checkMovement(unregistered, move, interval) }
        move.put("declaration", "$statement Satzumfang: ohne Einzelregistrierung.")
        checkMovement(unregistered, move, interval)
        move.remove("members")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(unregistered, move, interval) }
    }

    @Test
    fun largeSetBindsTheEntireSignedScope() {
        val members = Array(101) { java.util.UUID.randomUUID().toString() }.sortedArray()
        val view = keySet(*members)
        view.member().getJSONObject("rules").put("receipt", "required")
        val statement = "Ich bestätige den Empfang von K-017 (set) als Guest. " +
            "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: large. Satzumfang: " +
            members.joinToString(", ") + "."
        val signed = setIssue("large").put("members", ids(*members))
            .put("ink", issue().getString("ink")).put("declaration", statement)
        val projection = checkMovement(view, signed, issuedAt)
        projectEquipment(view, listOf(projection))
        assertEquals("large", view.current().getString("loan"))
        assertFalse(projection.has("ink"))
    }

    @Test
    fun partialFindingsAndDelayedCompleteChecksAreOrderedByObservation() {
        fun observe(view: JSONObject, time: Long, inspection: String, vararg absent: String) {
            val move = intake("at-$time", view.current().getString("last"), inspection)
                .put("members", ids("a", "b")).put("late", true).put("occurred", time).put("reason", "Check")
            if (inspection == "incomplete") move.put("absent", ids(*absent))
            projectEquipment(view, listOf(checkMovement(view, move, recordedAt)))
        }
        fun initial() = keySet("a", "b").apply {
            current().put("last", "base").put("earliest", 10).put("latest", 10)
        }
        for (reverse in listOf(false, true)) {
            for (other in listOf(arrayOf("b"), emptyArray<String>())) {
                val view = initial()
                if (reverse) observe(view, 110, "incomplete", *other)
                observe(view, 90, "incomplete", "a")
                if (!reverse) observe(view, 110, "incomplete", *other)
                assertEquals(1 + other.size, view.current().getJSONArray("absent").length())
                assertEquals("missing", view.member().getJSONObject("current").getString("status"))
                observe(view, 100, "complete")
                assertEquals(true, view.current().getBoolean("incomplete"))
                assertEquals(other.size, view.current().getJSONArray("absent").length())
                assertEquals(other.isEmpty(), view.current().has("unknownThrough"))
                assertEquals("contained", view.member().getJSONObject("current").getString("status"))
            }
            for (existingCase in listOf(false, true)) {
                val view = initial()
                observe(view, 130, "unchecked")
                if (!existingCase) view.current().remove("case")
                if (reverse) observe(view, 100, "complete")
                observe(view, 90, "incomplete", "a")
                if (!reverse) observe(view, 100, "complete")
                assertFalse(view.current().getBoolean("incomplete"))
                assertEquals(existingCase, view.current().has("case"))
                assertEquals("at-130", view.current().getString("last"))
                assertEquals("A", view.current().getString("place"))
                view.current().put("status", "issued").put("loan", "new").remove("place")
                observe(view, 110, "incomplete", "a")
                observe(view, 105, "complete")
                assertEquals("new", view.current().getString("loan"))
                assertEquals("missing", view.member().getJSONObject("current").getString("status"))
            }
        }
    }

    @Test
    fun lateShortageNeedsANewerCompleteInspection() {
        for (complete in listOf(false, true)) {
            val view = keySet("key")
            view.current().put("last", "later").put("earliest", 12000).put("latest", 12010)
            if (complete) view.current().put("completeFrom", 11000)
            val shortage = intake("gap", "later", "incomplete").put("absent", ids("key"))
                .put("reason", "Missing key").put("late", true).put("occurred", 10000)
            projectEquipment(view, listOf(checkMovement(view, shortage, recordedAt)))
            assertEquals("later", view.current().getString("last"))
            assertEquals(!complete, view.current().optBoolean("incomplete"))
            assertEquals(if (complete) "contained" else "missing", view.member().getJSONObject("current").getString("status"))
            if (complete) checkMovement(view, setIssue("loan", "later"), recordedAt)
            else assertThrows(IllegalArgumentException::class.java) {
                checkMovement(view, setIssue("loan", "later"), recordedAt)
            }
        }
    }

    @Test
    fun incompleteIntakeAcrossHandoverRetainsGapsUntilAnExplicitInspection() {
        val loan = checkMovement(keySet("key"), setIssue("loan"), issuedAt)
        val next = keySet("key").put("permissions", (1L shl 41) or (1L shl 43))
        projectEquipment(next, listOf(loan))
        assertEquals("closed", next.member().getJSONObject("rules").getString("mode"))
        assertEquals("issued", next.current().getString("status"))
        val returned = intake("return", "loan", "incomplete").put("kind", "return")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(next, returned, recordedAt) }
        returned.put("reason", "Key missing")
        for (absent in listOf(ids("unknown"), ids("key", "key"))) {
            assertThrows(IllegalArgumentException::class.java) {
                checkMovement(next, returned.put("absent", absent), recordedAt)
            }
        }
        val partial = checkMovement(next, returned.put("absent", ids("key")), recordedAt)
        assertFalse(partial.has("reason"))
        val view = keySet("key")
        projectEquipment(view, listOf(partial, loan))
        assertFalse(view.current().has("loan") || view.key().has("recipient"))
        assertEquals("return", view.current().getString("case"))
        assertEquals("missing", view.member().getJSONObject("current").getString("status"))
        val unchecked = checkMovement(view, intake("other", "return", "unchecked"), recordedAt)
        val newer = keySet("key")
        projectEquipment(newer, listOf(unchecked, loan, partial))
        assertEquals("missing", newer.member().getJSONObject("current").getString("status"))
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(newer, setIssue("again", "other"), recordedAt)
        }
        val checked = checkMovement(newer, intake("checked", "other", "complete"),
            OfflineCaptureWindow(13999, 14001, 2010))
        val rebuilt = keySet("key")
        projectEquipment(rebuilt, listOf(checked, unchecked, partial, loan))
        assertEquals("contained", rebuilt.member().getJSONObject("current").getString("status"))
        assertEquals("return", rebuilt.current().getString("case"))
        checkMovement(rebuilt, setIssue("again", "checked"), recordedAt)
    }

    @Test
    fun staleOrHiddenEvidenceProtectsOnlyTheOriginalKeysAndTheirCurrentSets() {
        val loan = checkMovement(keySet("key"), setIssue("loan"), issuedAt)
        for (move in listOf(loan, hiddenMovement(loan, "withheld"), hiddenMovement(loan, ""))) {
            val view = keySet()
            view.getJSONArray("items").put(stock().key()).put(stock().key().put("id", "other"))
            projectEquipment(view, listOf(move))
            assertEquals("uncertain", view.current().getString("status"))
            assertEquals("uncertain", view.member().getJSONObject("current").getString("status"))
            assertFalse(view.key().has("recipient") || view.member().has("recipient"))
            assertEquals("stored", view.getJSONArray("items").getJSONObject(2).getJSONObject("current").getString("status"))
        }
        val current = keySet("key")
        val individual = checkMovement(stock(), outgoing("old"), issuedAt)
        projectEquipment(current, listOf(individual))
        assertEquals("uncertain", current.current().getString("status"))
        assertEquals("contained", current.member().getJSONObject("current").getString("status"))
        assertFalse(current.member().has("recipient"))
    }

    @Test
    fun oldSingleKeyEvidenceCannotRestoreALoanAfterSeparation() {
        val original = checkMovement(stock(), outgoing("old"), issuedAt)
        for (legacy in listOf(false, true)) {
            val loan = JSONObject(original.toString())
            if (legacy) loan.remove("revision")
            for (at in listOf(12001L, 12002L)) {
                for (disposition in listOf("unsent", "interrupted", "withheld")) {
                    val view = stock()
                    view.key().put("revision", "separated")
                    view.current().put("assembledAt", at).put("earliest", at).put("latest", at)
                    val move = if (disposition == "unsent") loan else hiddenMovement(loan, disposition)
                    projectEquipment(view, listOf(move))
                    val stored = disposition == "withheld" && at > issuedAt.latestEpochMillis
                    assertEquals(if (stored) "stored" else "uncertain", view.current().getString("status"))
                    assertFalse(view.key().has("recipient") || view.current().has("loan"))
                }
            }
        }
    }

    @Test
    fun earlierOrOverlappingIntakeCannotReleaseALaterLoan() {
        val loan = checkMovement(stock(), outgoing("loan").put("due", 16000), issuedAt)
        for (kind in listOf("found", "return")) {
            for (instant in listOf(10000L, 11999L, 12000L, 12001L, 12500L)) {
                val next = stock().put("permissions", (1L shl 41) or (1L shl 43) or (1L shl 44))
                projectEquipment(next, listOf(loan))
                val move = JSONObject().put("id", "intake").put("kind", kind).put("previous", "loan")
                    .put("policy", "site").put("revision", "version").put("confirmed", true).put("item", "key")
                    .put("place", "A").put("late", true).put("occurred", instant).put("reason", "Prior shift")
                val intake = checkMovement(next, move, recordedAt)
                assertFalse(intake.has("reason"))
                // Rebuild after a user change from a local or a server-confirmed loan.
                for (confirmed in listOf(false, true)) {
                    val view = stock()
                    val pending = mutableListOf(JSONObject(intake.toString()))
                    if (confirmed) projectEquipment(view, listOf(loan)) else pending.add(JSONObject(loan.toString()))
                    projectEquipment(view, pending)
                    val state = view.current()
                    if (instant > issuedAt.latestEpochMillis) {
                        assertEquals("stored", state.getString("status"))
                        assertEquals(instant, state.getLong("earliest"))
                        assertEquals(instant, state.getLong("latest"))
                        assertFalse(state.has("loan"))
                        checkMovement(view, outgoing("new", "intake"), recordedAt)
                    } else {
                        assertEquals(if (instant < 11999L) "issued" else "uncertain", state.getString("status"))
                        assertEquals("loan", state.getString("loan"))
                        assertEquals("loan", state.getString("last"))
                        assertEquals(16000L, state.getLong("due"))
                        assertEquals("Guest", view.key().getString("recipient"))
                        assertThrows(IllegalArgumentException::class.java) {
                            checkMovement(view, outgoing("new", "loan"), recordedAt)
                        }
                    }
                }
                if (instant < 11999L) {
                    val actual = checkMovement(next, move.put("id", "actual").put("occurred", 12500), recordedAt)
                    val rebuilt = stock()
                    projectEquipment(rebuilt, listOf(actual, intake, loan))
                    assertEquals("actual", rebuilt.current().getString("last"))
                }
            }
        }
    }

    @Test
    fun hiddenIssueStaysUnavailableUntilLaterPhysicalCustody() {
        val issue = checkMovement(stock(), outgoing("sent"), issuedAt)
        for (disposition in listOf("withheld", "clarification")) {
            val hidden = hiddenMovement(issue, disposition)
            assertFalse(hidden.has("recipient") || hidden.has("id"))
            for (instant in listOf(10000L, 12001L, 12500L)) {
                val view = stock()
                view.getJSONArray("items").put(stock().key().put("id", "other"))
                view.current().put("last", "verification").put("earliest", instant).put("latest", instant)
                projectEquipment(view, listOf(hidden))
                assertEquals("stored", view.getJSONArray("items").getJSONObject(1).getJSONObject("current").getString("status"))
                if (instant > issuedAt.latestEpochMillis) {
                    checkMovement(view, outgoing("next", "verification"), recordedAt)
                } else {
                    assertEquals("uncertain", view.current().getString("status"))
                    assertFalse(view.current().getBoolean("usable") || view.key().has("recipient"))
                    assertThrows(IllegalArgumentException::class.java) {
                        checkMovement(view, outgoing("next", "verification"), recordedAt)
                    }
                }
            }
        }
    }

    @Test
    fun interruptedTransferCannotShowOldAvailability() {
        val view = JSONObject(catalog)
        projectEquipment(view, listOf(JSONObject("""{"item":"key","unconfirmed":true}""")))
        val item = view.getJSONArray("items").getJSONObject(0)
        assertEquals("uncertain", item.getJSONObject("current").getString("status"))
        assertFalse(item.has("recipient"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, issue(), interval) }
    }

    @Test
    fun successorReceivesSharedLoanWithoutOriginalOrReturner() {
        val projection = checkMovement(JSONObject(catalog), issue(), interval)
        assertFalse(projection.has("ink") || projection.has("declaration"))
        val next = JSONObject(catalog).put("permissions", (1L shl 41) or (1L shl 43))
        projectEquipment(next, listOf(projection))
        assertEquals(0, next.getJSONArray("parties").length())
        val intake = JSONObject("""{"id":"b","previous":"a","item":"key","kind":"return",
            "policy":"site","revision":"version","confirmed":true,"place":"A"}""")
        val receipt = checkMovement(next, intake, interval)
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(next, intake.put("visitor", "unknown"), interval)
        }
        val reopened = JSONObject(catalog)
        projectEquipment(reopened, listOf(receipt, projection))
        val current = reopened.getJSONArray("items").getJSONObject(0).getJSONObject("current")
        assertEquals("stored", current.getString("status"))
        assertEquals("b", current.getString("last"))
        assertFalse(current.has("loan"))
    }
    private fun JSONObject.sealable(vararg rules: String) = apply {
        put("labelScope", "site").put("labels", JSONArray())
        getJSONObject("policy").put("checks", ids(*rules))
    }

    private fun sealMove(id: String, action: String, current: JSONObject? = null, item: String = "key") =
        JSONObject().put("id", id).put("kind", "seal").put("item", item).put("confirmed", true)
            .put("policy", "site").put("revision", "version")
            .put("seal", JSONObject().put("action", action).put("assignment", current?.getString("id"))
                .put("previous", current?.getString("last")).put("expected", current?.getString("number")))

    private fun applyTag() = sealMove("original", "apply").apply {
        getJSONObject("seal").put("number", "0001").put("identify", true)
            .put("medium", JSONObject().put("kind", "nfc").put("value", "00010203"))
    }

    private fun JSONObject.seal() = key().getJSONObject("seal")

    private fun withTag(vararg checks: String) = stock().sealable(*checks).apply {
        projectEquipment(this, listOf(checkMovement(this, applyTag(), interval)))
    }

    @Test
    fun mediumWithoutIdentificationNeverBecomesAnItemLabel() {
        val move = applyTag()
        move.getJSONObject("seal").remove("identify")
        val medium = move.getJSONObject("seal").getJSONObject("medium")
        for ((kind, value) in listOf("qr" to " 00Ä ", "barcode" to " A-123 ", "ean8" to "00123456",
            "ean13" to "0012345678901", "nfc" to "00010203")) {
            medium.put("kind", kind).put("value", value)
            val view = stock().sealable()
            projectEquipment(view, listOf(checkMovement(view, move, interval)))
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest("site/$kind/$value".toByteArray())
            assertEquals(java.util.HexFormat.of().formatHex(digest), view.seal().getString("digest"))
            assertFalse(view.seal().has("label") || view.seal().has("medium"))
            assertEquals(0, view.getJSONArray("labels").length())
        }
        for ((kind, value) in listOf("barcode" to "Ä", "qr" to "a\nb", "ean8" to "ABC12345",
            "nfc" to "08010203", "nfc" to "00000000", "nfc" to "010203ff", "other" to "0001")) {
            medium.put("kind", kind).put("value", value)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(stock().sealable(), move, interval) }
        }
        move.getJSONObject("seal").put("identify", true).remove("medium")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(stock().sealable(), move, interval) }
    }

    @Test
    fun unprintedTagUsesOnlyTheSiteBoundDigestAndSharesCollisionChecks() {
        val digest = equipmentTagDigest("site", byteArrayOf(0, 1, 2, 3))
        val view = stock().sealable()
        val apply = applyTag()
        val input = apply.getJSONObject("seal").put("nfcDigest", digest)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, apply, interval) }
        input.remove("medium")
        for (invalid in listOf(digest.uppercase(), digest.drop(1), digest + "0", "z".repeat(64), true)) {
            input.put("nfcDigest", invalid)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, apply, interval) }
        }
        input.put("nfcDigest", digest)
        val unscoped = stock().sealable().apply { remove("labelScope") }
        assertThrows(IllegalArgumentException::class.java) { checkMovement(unscoped, apply, interval) }
        val collision = stock().sealable().put("labels", JSONArray().put(JSONObject().put("digest", digest)))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(collision, apply, interval) }
        projectEquipment(view, listOf(checkMovement(view, apply, interval)))
        assertEquals(digest, view.seal().getString("digest"))
        assertEquals("nfc", view.seal().getString("kind"))
        assertEquals("unchecked", view.seal().getString("status"))
        checkMovement(view, outgoing("scan").put("label", "original"), issuedAt)

        val next = equipmentTagDigest("site", byteArrayOf(0, 1, 2, 4))
        val check = sealMove("observe", "check", view.seal())
        check.getJSONObject("seal").put("nfcDigest", next).put("status", "intact")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, check, issuedAt) }
        val replace = sealMove("replace", "reseal", view.seal())
        val replacement = replace.getJSONObject("seal").put("number", "0002").put("nfcDigest", digest)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, replace, issuedAt) }
        replacement.put("nfcDigest", next)
        projectEquipment(view, listOf(checkMovement(view, replace, issuedAt)))
        assertEquals(next, view.seal().getString("digest"))
        assertFalse(view.seal().has("label"))
        val reused = sealMove("again", "reseal", view.seal())
        reused.getJSONObject("seal").put("number", "0003").put("nfcDigest", next).put("identify", true)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, reused, recordedAt) }
    }

    @Test
    fun replacementSwitchesOnlyOneLabelAndNeverTransfersCustody() {
        val stock = stock().sealable()
        val first = checkMovement(stock, applyTag(), interval)
        assertFalse(first.toString().contains("00010203"))
        val next = stock().sealable().put("permissions", (1L shl 41) or (1L shl 42))
        projectEquipment(next, listOf(first))
        assertEquals("0001", next.seal().getString("number"))
        assertEquals("unchecked", next.seal().getString("status"))
        assertEquals(equipmentTagDigest("site", byteArrayOf(0, 1, 2, 3)), next.seal().getString("digest"))
        assertEquals("original", next.seal().getString("label"))
        checkMovement(next, outgoing("scan").put("label", "original"), issuedAt)
        val reseal = sealMove("replacement", "reseal", next.seal()).put("label", "original")
        val medium = JSONObject().put("kind", "nfc").put("value", "00010203")
        reseal.getJSONObject("seal").put("number", "0002").put("identify", true).put("medium", medium)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(next, reseal, issuedAt) }
        medium.put("value", "00010204")
        val second = checkMovement(next, reseal, issuedAt)
        val rebuilt = stock().sealable()
        rebuilt.getJSONArray("labels").put(JSONObject("""{"id":"other","item":"key","digest":"abc","kind":"qr","starts":10}"""))
        projectEquipment(rebuilt, listOf(second, first))
        assertEquals("A", rebuilt.current().getString("place"))
        assertFalse(rebuilt.current().has("last") || rebuilt.current().has("loan"))
        assertEquals("0002", rebuilt.seal().getString("number"))
        assertEquals("replacement", rebuilt.seal().getString("label"))
        for (label in listOf("other", "replacement")) {
            checkMovement(rebuilt, outgoing("scan").put("label", label), recordedAt)
        }
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(rebuilt, outgoing("stale").put("label", "original"), recordedAt)
        }
        val open = sealMove("opened", "open", rebuilt.seal())
        assertThrows(IllegalArgumentException::class.java) { checkMovement(rebuilt, open, recordedAt) }
        projectEquipment(rebuilt, listOf(checkMovement(rebuilt, open.put("reason", "Inspection"), recordedAt)))
        assertEquals("opened", rebuilt.seal().getString("status"))
        assertFalse(rebuilt.seal().has("case") || rebuilt.seal().has("label"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(rebuilt, outgoing("manual"), recordedAt) }
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(rebuilt, outgoing("stale").put("label", "replacement"), recordedAt)
        }
    }

    @Test
    fun applyOnPlaceSetOrContainedKeyNeverChangesItsContents() {
        val view = keySet("key").sealable()
        val place = stock().key().put("id", "A")
        place.getJSONObject("details").put("kind", "place")
        view.getJSONArray("items").put(place)
        for (unit in listOf("key", "set", "A")) {
            val move = sealMove("applied-$unit", "apply", item = unit)
            move.getJSONObject("seal").put("number", "seal-$unit")
            projectEquipment(view, listOf(checkMovement(view, move, interval)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            checkMovement(view, outgoing("loan").put("item", "A"), issuedAt)
        }
        val opened = sealMove("opened", "open", place.getJSONObject("seal"), "A").put("reason", "Access")
        projectEquipment(view, listOf(checkMovement(view, opened, issuedAt)))
        assertEquals("opened", place.getJSONObject("seal").getString("status"))
        assertEquals("unchecked", view.seal().getString("status"))
        assertEquals("unchecked", view.member().getJSONObject("seal").getString("status"))
        assertEquals("contained", view.member().getJSONObject("current").getString("status"))
        assertEquals("stored", view.current().getString("status"))
    }

    @Test
    fun standaloneOperationsRequirePersonalScopeAndBothPredecessors() {
        val view = withTag().put("permissions", (1L shl 41) or (1L shl 44))
        view.current().put("last", "loan")
        fun action(kind: String) = sealMove("event", kind, view.seal()).put("previous", "loan").put("reason", "Report")
        val report = action("unauthorized")
        for (invalid in listOf(action("open"), action("resolve"), action("reseal"), report.apply { remove("previous") },
            action("unauthorized").put("place", "A"), action("unauthorized").put("members", ids("key")),
            action("unauthorized").put("late", true).put("occurred", 110L))) {
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, issuedAt) }
        }
        for (field in listOf("assignment", "previous", "expected")) {
            val stale = action("unauthorized")
            stale.getJSONObject("seal").put(field, "different")
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, stale, issuedAt) }
        }
        val projection = checkMovement(view, action("unauthorized"), issuedAt)
        projectEquipment(view, listOf(projection))
        assertEquals("unauthorized", view.seal().getString("status"))
        assertEquals("event", view.seal().getString("case"))
        assertEquals("loan", view.current().getString("last"))
        assertFalse(projection.has("reason"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(stock(), applyTag(), interval) }
    }

    @Test
    fun policyChecksRequireExplicitNumberAndInspectionEvenAfterSuccessfulScan() {
        val view = withTag("quantity", "identity", "condition", "number", "integrity")
        val issue = outgoing("issue").put("label", "original")
            .put("quantity", 1).put("identity", true).put("checkedCondition", "good")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, issue, issuedAt) }
        val check = sealMove("check", "check", view.seal()).getJSONObject("seal")
            .put("status", "intact").put("observed", "0001")
        issue.put("seal", check)
        for (field in listOf("quantity", "identity", "checkedCondition", "observed", "status")) {
            val invalid = JSONObject(issue.toString())
            (if (field == "observed" || field == "status") invalid.getJSONObject("seal") else invalid).remove(field)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, issuedAt) }
        }
        for ((key, value) in listOf("quantity" to 0, "identity" to false, "checkedCondition" to "defective")) {
            assertThrows(IllegalArgumentException::class.java) {
                checkMovement(view, JSONObject(issue.toString()).put(key, value), issuedAt)
            }
        }
        for ((key, value) in listOf("status" to "unchecked", "observed" to "1", "action" to "open")) {
            val invalid = JSONObject(issue.toString())
            invalid.getJSONObject("seal").put(key, value)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, issuedAt) }
        }
        val loan = checkMovement(view, issue, issuedAt)
        projectEquipment(view, listOf(loan))
        assertEquals("issue", view.seal().getString("last"))
        assertEquals("intact", view.seal().getString("status"))
        assertEquals("issue", view.current().getString("loan"))
        val returned = JSONObject("""{"id":"return","kind":"return","previous":"issue","place":"A","item":"key",
            "confirmed":true,"policy":"site","revision":"version","quantity":0,"identity":true,"checkedCondition":"good"}""")
            .put("seal", check.put("previous", "issue").put("status", "mismatch").put("observed", "01"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, returned, recordedAt) }
        val intake = checkMovement(view, returned.put("reason", "Incorrect seal"), recordedAt)
        assertFalse(intake.getJSONObject("seal").has("observed") || intake.has("reason"))
        projectEquipment(view, listOf(intake))
        assertEquals("stored", view.current().getString("status"))
        assertEquals("return", view.current().getString("case"))
        assertEquals("return", view.seal().getString("case"))
        assertEquals("mismatch", view.seal().getString("status"))
        assertFalse(view.seal().has("label"))
    }

    @Test
    fun competingAndConcealedChangesSuppressSealScansWithoutChangingCustody() {
        val view = withTag()
        fun replace(id: String) = checkMovement(view, sealMove(id, "reseal", view.seal()).apply {
            getJSONObject("seal").put("number", "secret-$id")
        }, issuedAt)
        val a = replace("a")
        val hidden = hiddenMovement(a, "withheld")
        assertFalse(hidden.toString().contains("secret") || hidden.has("id"))
        for (changes in listOf(listOf(a, replace("b")), listOf(hidden), listOf(hiddenMovement(a, "")))) {
            val successor = withTag()
            projectEquipment(successor, changes)
            assertEquals("stored", successor.current().getString("status"))
            assertEquals(true, successor.key().getBoolean("sealUncertain"))
            assertFalse(successor.key().has("seal") || successor.toString().contains("secret"))
            assertEquals(0, successor.getJSONArray("labels").length())
            assertThrows(IllegalArgumentException::class.java) { checkMovement(successor, outgoing("loan"), recordedAt) }
            assertThrows(IllegalArgumentException::class.java) { checkMovement(successor, applyTag(), recordedAt) }
        }
    }

    @Test
    fun onlyAConfirmedLaterAssignmentCanSupersedeAHeldReport() {
        val view = withTag()
        val invalidated = checkMovement(view, sealMove("alert", "unauthorized", view.seal())
            .put("reason", "Unclear opening"), issuedAt)
        for (disposition in listOf("withheld", "clarification", "interrupted")) {
            val refreshed = stock().sealable()
            refreshed.key().put("seal", JSONObject("""{"id":"new","last":"new","number":"002",
                "status":"unchecked","starts":13000,"latest":13000}"""))
            projectEquipment(refreshed, listOf(hiddenMovement(invalidated, disposition)))
            assertEquals(disposition == "interrupted", refreshed.key().optBoolean("sealUncertain"))
            assertEquals(disposition != "interrupted", refreshed.key().has("seal"))
        }
    }

    @Test
    fun historicalCheckCannotReplaceANewerDeviationOrAdvanceItsPredecessor() {
        val view = withTag("number")
        fun inspect(id: String, status: String) = sealMove(id, "check", view.seal()).put("reason", "Observation")
            .apply { getJSONObject("seal").put("status", status) }
        val broken = checkMovement(view, inspect("damage", "broken"), issuedAt)
        projectEquipment(view, listOf(broken))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, inspect("new", "intact"), recordedAt) }
        val late = inspect("late", "missing").put("late", true).put("occurred", 101)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, late, recordedAt) }
        val older = checkMovement(view, late.put("occurred", 120), recordedAt)
        val next = checkMovement(view, inspect("now", "unchecked"), recordedAt)
        val rebuilt = withTag()
        projectEquipment(rebuilt, listOf(next, older, broken))
        assertEquals("now", rebuilt.seal().getString("last"))
        assertEquals("broken", rebuilt.seal().getString("status"))
        assertEquals("damage", rebuilt.seal().getString("case"))
        assertThrows(IllegalArgumentException::class.java) { checkMovement(rebuilt, outgoing("loan"), recordedAt) }
    }

    private fun batchStock() = keySet("key").sealable("identity").apply {
        val radio = stock().key().put("id", "radio")
        radio.getJSONObject("details").put("kind", "radio").put("name", "R-03")
        getJSONArray("items").put(radio)
        getJSONArray("parties").put(JSONObject("""{"id":"staff","kind":"employee","name":"Sam"}"""))
        member().getJSONObject("rules").put("receipt", "required")
        getJSONArray("labels").put(JSONObject("""{"id":"tag","item":"set","starts":100,"kind":"qr","digest":"abc"}"""))
    }

    private fun assignment() = outgoing("radio-loan").apply {
        remove("visitor")
        put("item", "radio").put("person", "staff").put("personal", true).put("identity", true)
        val set = setIssue("set-loan").apply { remove("visitor") }
            .put("person", "staff").put("personal", true).put("label", "tag").put("identity", true)
        put("additional", JSONArray().put(set))
        put("ink", issue().getString("ink"))
        put("declaration", "Ich bestätige den Empfang von R-03 (radio) als Sam. " +
            "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: radio-loan. Persönliche Überlassung.\n" +
            "Ich bestätige den Empfang von K-017 (set) als Sam. " +
            "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: set-loan. Satzumfang: key. Persönliche Überlassung.")
    }

    @Test
    fun jointSignatureBindsOrderedScopeAndEveryIndependentCheck() {
        val view = batchStock()
        val signed = assignment()
        val projection = checkMovement(view, signed, interval)
        assertFalse(projection.toString().contains("ink") || projection.toString().contains("declaration"))
        val text = signed.getString("declaration")
        for (statement in listOf(text.substringBefore('\n'), text.replace(" Persönliche Überlassung.", ""),
            text.replace("Satzumfang: key.", ""), text.lines().reversed().joinToString("\n"), "$text\n")) {
            assertThrows(IllegalArgumentException::class.java) {
                checkMovement(view, assignment().put("declaration", statement), interval)
            }
        }
        for ((key, value) in listOf("id" to "radio-loan", "item" to "radio", "previous" to "stale",
            "personal" to false, "confirmed" to false, "person" to "other", "kind" to "return",
            "identity" to false, "revision" to "past", "place" to "A", "usable" to true, "target" to "unrelated", "members" to ids(), "late" to true,
            "additional" to JSONArray(), "missing" to "refused", "ink" to signed.getString("ink"),
            "declaration" to text, "purpose" to "changed", "policy" to "stale", "affiliation" to true)) {
            val changed = assignment()
            changed.rows("additional").single().put(key, value)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(view, changed, interval) }
        }
        val unsigned = assignment().apply {
            remove("declaration")
            remove("ink")
        }
        val rules = view.member().getJSONObject("rules")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, unsigned, interval) }
        rules.put("receipt", "optional")
        checkMovement(view, signed, interval)
        checkMovement(view, unsigned, interval)
        rules.put("receipt", "none")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, signed, interval) }
        rules.put("mode", "closed")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, unsigned, interval) }
        rules.put("mode", "any")
        view.rows("labels").single().put("ends", 101)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, unsigned, interval) }
    }

    @Test
    fun eachUnitKeepsItsOwnExceptionDeadlineAndPredecessor() {
        val view = batchStock()
        view.member().getJSONObject("rules").put("receipt", "none")
        view.key().getJSONObject("rules").put("mode", "closed").put("deadline", true).put("emergency", JSONObject("""
            {"mode":"once","approval":"approval","receipt":"none","reason":"Emergency",
             "recipient":{"party":"staff","from":100,"until":110}}
        """))
        val move = assignment().apply {
            remove("ink")
            remove("declaration")
        }
        val set = move.rows("additional").single()
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        set.put("emergency", true)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        set.put("due", 150)
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval.copy(latestEpochMillis = 110)) }
        val group = checkMovement(view, move, interval)
        projectEquipment(view, listOf(group))
        assertEquals("approval", view.current().getString("usedApproval"))
        assertEquals(150L, view.current().getLong("due"))
        val radio = view.rows("items").last().getJSONObject("current")
        assertFalse(radio.has("usedApproval") || radio.has("due"))
        assertEquals("radio-loan", radio.getString("last"))
        assertEquals("set-loan", view.current().getString("last"))
    }

    @Test
    fun manyIndependentUnitsRemainIndividuallyReturnable() {
        val view = stock().sealable()
        val additional = JSONArray()
        repeat(128) { index ->
            val item = UUID.randomUUID().toString()
            view.getJSONArray("items").put(stock().key().put("id", item))
            additional.put(outgoing("event-$index").put("item", item))
        }
        val move = outgoing("first").put("additional", additional)
        val group = checkMovement(view, move, interval)
        projectEquipment(view, listOf(group))
        assertEquals(move.movementLines().map { it.getString("id") },
            view.rows("items").map { it.getJSONObject("current").getString("loan") })
    }

    @Test
    fun personalCustodyNeedsAnEmployeeAndEndsPerReturnedUnit() {
        val view = batchStock()
        val loan = assignment().apply {
            remove("additional")
            remove("ink")
            remove("declaration")
        }
        checkMovement(view, loan, interval)
        for (invalid in listOf(
            JSONObject(loan.toString()).put("kind", "discrepancy").put("reason", "unexpected"),
            JSONObject(loan.toString()).put("company", "firm").put("affiliation", true),
            JSONObject(loan.toString()).put("visitor", "Sam").apply { remove("person") },
            outgoing("other").put("personal", true)
        )) assertThrows(IllegalArgumentException::class.java) { checkMovement(view, invalid, interval) }
        val staff = view.rows("parties").last()
        staff.put("kind", "external")
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, loan, interval) }

        val pending = checkMovement(batchStock(), assignment(), interval)
        val item = JSONObject().put("membership", "first").put("movement", pending)
        val next = batchStock().put("permissions", (1L shl 41) or (1L shl 43))
        val shared = pendingMovements(item, pending.movementLines(), true, "second")
        projectEquipment(next, shared)
        assertFalse(next.toString().contains("Sam") || next.toString().contains("staff"))
        assertEquals(true, next.current().getBoolean("personal"))
        val radio = next.rows("items").last().getJSONObject("current")
        assertEquals("radio-loan", radio.getString("loan"))
        val intake = intake("set-received", "set-loan", "complete").put("kind", "return").put("identity", true)
        val first = checkMovement(next, intake, issuedAt)
        val rest = JSONObject("""{"id":"radio-received","kind":"return","item":"radio","previous":"radio-loan",
            "policy":"site","revision":"version","confirmed":true,"place":"A","identity":true}""")
        val both = intake.put("additional", JSONArray().put(rest))
        val returns = checkMovement(next, both, issuedAt)
        for ((field, value) in listOf("visitor" to "Sam", "personal" to true, "ink" to "ink", "identity" to false)) {
            rest.put(field, value)
            assertThrows(IllegalArgumentException::class.java) { checkMovement(next, both, issuedAt) }
            rest.put(field, if (field == "identity") true else null)
        }
        projectEquipment(next, listOf(first))
        assertFalse(next.current().has("loan") || next.current().has("personal"))
        assertEquals(true, radio.getBoolean("personal"))
        val rebuilt = batchStock()
        projectEquipment(rebuilt, listOf(returns) + shared)
        for (unit in rebuilt.rows("items").filter { it.isNull("containedIn") }) {
            val current = unit.getJSONObject("current")
            assertEquals("stored", current.getString("status"))
            assertFalse(current.has("loan") || current.has("personal"))
        }
    }

    @Test
    fun confirmedMixedReceiptOnlyMasksTheUnresolvedUnitAndItsSeal() {
        val view = batchStock()
        view.key().put("seal", JSONObject("""{"id":"tag","last":"tag","number":"002","label":"tag",
            "status":"unchecked","starts":100,"latest":100}"""))
        view.getJSONObject("policy").put("checks", ids("identity", "number", "integrity"))
        val move = assignment()
        assertThrows(IllegalArgumentException::class.java) { checkMovement(view, move, interval) }
        move.rows("additional").single().put("seal", sealMove("check", "check", view.seal()).getJSONObject("seal")
            .put("status", "intact").put("observed", "002"))
        val projection = checkMovement(view, move, interval)
        fun receipt(first: String, second: String) = JSONObject().put("state", "withheld").put("outcomes", JSONArray()
            .put(JSONObject().put("id", "radio-loan").put("state", first))
            .put(JSONObject().put("id", "set-loan").put("state", second)))
        val mixed = receipt("accepted", "withheld")
        val unresolved = withheldLines(projection, mixed)
        assertEquals(listOf("set-loan"), unresolved)
        for (invalid in listOf(receipt("accepted", "accepted"), receipt("unknown", "withheld"),
            receipt("accepted", "withheld").apply { rows("outcomes").last().put("id", "radio-loan") },
            receipt("accepted", "withheld").apply { rows("outcomes").last().put("id", "foreign") },
            receipt("accepted", "withheld").put("outcomes", JSONArray()))) {
            assertThrows(IllegalArgumentException::class.java) { withheldLines(projection, invalid) }
        }
        assertEquals(emptyList<String>(), withheldLines(projection, receipt("declined", "purged").put("state", "declined")))
        val item = JSONObject().put("state", "withheld").put("unresolved", JSONArray(unresolved))
        val protected = pendingMovements(item, projection.movementLines(), false, "second")
        assertFalse(protected.toString().contains("Sam") || protected.toString().contains("set-loan"))
        projectEquipment(view, protected)
        assertFalse(view.rows("items").last().has("pending"))
        assertEquals("uncertain", view.current().getString("status"))
        assertEquals(true, view.member().getBoolean("pending"))
        assertEquals(true, view.key().getBoolean("sealUncertain"))
        assertEquals(0, view.getJSONArray("labels").length())
    }

    @Test
    fun replayJoinsCustodyAndSealAncestorsBeforeTheirCombinedInspection() {
        val (root, loan, seal, inspection) = List(4) { UUID.randomUUID() }
        val all = listOf(inspection, seal, loan, root)
        val edges = mapOf(inspection to listOf(loan, seal), loan to listOf(root), seal to listOf(root))
        assertEquals(listOf(root, loan, seal, inspection), causalOrder(all, edges))
        assertEquals(listOf(root, loan, inspection, seal), causalOrder(all, edges + (inspection to listOf(loan, loan))))
        assertThrows(IllegalStateException::class.java) {
            causalOrder(all, edges + (root to listOf(inspection)))
        }
    }
}
