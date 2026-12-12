// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.IOException
import java.security.MessageDigest
import java.util.UUID
import java.util.Base64
import java.util.HexFormat

class OfflineGuardFilesTest {
    @Test
    fun receiptUsesOriginalCommitmentWithoutSendingReportAndRefusesSubstitution() {
        val request = UUID.randomUUID()
        val target = UUID.randomUUID().toString()
        val files = OfflineGuardFiles.prepare(JSONArray().put(imported("%PDF-1.4 synthetic".toByteArray())))
        val record = JSONObject().put("requestId", request.toString()).put("confidential", true)
            .put("expectedRecipient", target).put("content", "synthetic medical incident")
        val payload = JSONObject().put("record", record).put("originals", files.originals).toString().toByteArray()
        val submission = JSONObject().put("ticket", "ticket").put("signature", "proof")
            .put("payload", Base64.getEncoder().encodeToString(payload)).put("attachments", files.uploads)
        val item = JSONObject().put("submission", submission).put("recipient", target)
        val probe = privateProbe(request, item, true)
        assertEquals(setOf("request", "recipient", "signature", "ticket", "digest", "register"), probe.keys().asSequence().toSet())
        val response = JSONObject().put("request", request.toString()).put("digest", probe.getString("digest"))
        for (state in listOf("unconfirmed", "authorized", "archived", "accepted", "purged")) {
            assertEquals(state, privateReceiptState(probe, response.put("state", state)))
        }
        assertThrows(IOException::class.java) { privateReceiptState(probe, response.put("state", "unknown")) }
        response.put("state", "accepted")
        for (field in listOf("request", "digest")) {
            assertThrows(IOException::class.java) { privateReceiptState(probe, JSONObject(response.toString()).put(field, "different")) }
        }
        assertThrows(IllegalStateException::class.java) { privateProbe(UUID.randomUUID(), item, true) }
        submission.put("attachments", JSONArray().put(imported("%PDF-1.4 altered".toByteArray())))
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, true) }
    }

    @Test
    fun descriptorBindsExactBytesAndIgnoresProviderClaims() {
        val original = "%PDF-1.4\nSynthetic bytes\n%%EOF\n".toByteArray()
        val result = OfflineGuardFiles.prepare(JSONArray().put(imported(original).put("type", "image/jpeg")))
        val upload = result.uploads.getJSONObject(0)
        val descriptor = result.originals.getJSONObject(0)
        assertArrayEquals(original, Base64.getDecoder().decode(upload.getString("bytes")))
        assertEquals("application/pdf", descriptor.getString("type"))
        assertEquals(original.size.toString(), descriptor.getString("length"))
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(original)), descriptor.getString("sha256"))
        assertFalse(descriptor.has("bytes"))
        assertFalse(upload.has("type"))
    }

    @Test
    fun unsupportedDuplicateOversizeAndMislabelledCameraInputAreRejected() {
        val pdf = "%PDF-1.4\nSynthetic bytes\n%%EOF\n".toByteArray()
        listOf(
            JSONArray().put(imported("not an attachment".toByteArray())),
            JSONArray().put(imported(pdf)).put(imported(pdf)),
            JSONArray().put(imported(ByteArray(OfflineGuardFiles.FILE_BYTES + 1))),
            JSONArray().put(imported(pdf).put("source", "captured").put("capturedAt", "2026-12-11T12:00:00Z")),
        ).forEach { files ->
            assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.prepare(files) }
        }
    }

    private fun imported(bytes: ByteArray) = JSONObject().put("source", "imported")
        .put("bytes", Base64.getEncoder().encodeToString(bytes))
}
