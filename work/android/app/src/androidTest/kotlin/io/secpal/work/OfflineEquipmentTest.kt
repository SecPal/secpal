// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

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
