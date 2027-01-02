// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineStaticNfcTest {
    @Test
    fun onlySimpleTypeAProfilesReachTheStaticBadgeCallback() {
        val nfcA = "android.nfc.tech.NfcA"
        val ultralight = "android.nfc.tech.MifareUltralight"
        val isoDep = "android.nfc.tech.IsoDep"
        fun accepts(vararg tech: String, sak: Int = 0, atqa: Int = 0, size: Int = 7, manufacturer: Int = 4) =
            isSimpleBadge(ByteArray(size).apply { this[0] = manufacturer.toByte() },
                tech, sak, byteArrayOf(0x44, atqa.toByte()))

        assertTrue(accepts(nfcA))
        assertTrue(accepts(ultralight, nfcA))
        assertFalse(accepts(nfcA, isoDep, sak = 0x20, atqa = 3))
        assertFalse(accepts(isoDep, nfcA))
        assertFalse(accepts(nfcA, ultralight, isoDep))
        assertFalse(accepts(nfcA, sak = 0x20))
        assertFalse(accepts(nfcA, atqa = 3))
        assertFalse(accepts(nfcA, "android.nfc.tech.MifareClassic"))
        assertFalse(accepts(nfcA, nfcA))
        assertFalse(accepts(ultralight))
        assertFalse(accepts(nfcA, size = 4))
        assertFalse(accepts(nfcA, manufacturer = 8))
    }

    @Test
    fun assignmentPromptKeepsItsEnrollmentWhenTheServerReplacesIt() {
        val original = UUID.randomUUID().toString()
        val replacement = UUID.randomUUID().toString()
        val status = JSONObject().put("enrollment", original)
        val firstPrompt = checkNotNull(bindBadgeEnrollment(status, original))
        val badge = ByteArray(7) { 1 }
        assertEquals(original, firstPrompt(badge).getString("enrollment"))

        status.put("enrollment", replacement)
        assertNull(bindBadgeEnrollment(status, original))
        assertNull(bindBadgeEnrollment(status, null))
        val activePrompt = checkNotNull(bindBadgeEnrollment(status, replacement))
        // The server compares the submitted reference against its current pending reference.
        val stale = firstPrompt(badge)
        assertEquals(original, stale.getString("enrollment"))
        assertFalse(stale.getString("enrollment") == replacement)
        assertEquals(replacement, activePrompt(badge).getString("enrollment"))
        assertEquals(setOf("enrollment", "identifier"), stale.keys().asSequence().toSet())
        assertNull(bindBadgeEnrollment(JSONObject(), original))
    }

    @Test
    fun eachPresentationMustMatchExactlyOneEligibleStaticNfcAssignment() {
        val firstBadge = ByteArray(7) { 1 }
        val secondBadge = ByteArray(7) { 2 }
        val unassignedBadge = ByteArray(7) { 3 }
        val first = credential("first", firstBadge, 10)
        val second = credential("second", secondBadge, 11)
        val fido = JSONObject().put("membership", "fido")
        val roster = listOf(first, second, fido)

        assertEquals("first", OfflineWork.matchStaticNfc(roster, firstBadge).getString("membership"))
        assertEquals("second", OfflineWork.matchStaticNfc(roster, secondBadge).getString("membership"))
        assertTrue(runCatching { OfflineWork.matchStaticNfc(roster, unassignedBadge) }.isFailure)
        assertTrue(runCatching { OfflineWork.matchStaticNfc(listOf(second, fido), firstBadge) }.isFailure)
        val ambiguousRoster = roster + credential("duplicate", firstBadge, 12)
        assertTrue(runCatching { OfflineWork.matchStaticNfc(ambiguousRoster, firstBadge) }.isFailure)
    }

    private fun credential(membership: String, badge: ByteArray, saltByte: Byte): JSONObject {
        val salt = ByteArray(32) { saltByte }
        val expected = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(salt, "HmacSHA256"))
            doFinal(badge)
        }
        val encoder = Base64.getEncoder()
        return JSONObject().put("membership", membership).put("staticNfc", JSONObject()
            .put("salt", encoder.encodeToString(salt)).put("match", encoder.encodeToString(expected)))
    }
}
