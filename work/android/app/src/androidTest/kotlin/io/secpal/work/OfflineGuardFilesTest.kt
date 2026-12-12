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
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat

class OfflineGuardFilesTest {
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
