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
}
