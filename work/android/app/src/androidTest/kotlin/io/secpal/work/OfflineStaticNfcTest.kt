// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineStaticNfcTest {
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
