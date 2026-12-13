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
