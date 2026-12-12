// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.util.Base64
import java.util.HexFormat

internal object OfflineGuardFiles {
    const val FILE_BYTES = 4 * 1024 * 1024
    const val TOTAL_BYTES = 8 * 1024 * 1024
    private const val COUNT = 3

    // Neither the provider name nor its MIME hint is evidence of the original format.
    fun media(bytes: ByteArray): String = when {
        bytes.size in 8..FILE_BYTES && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte()
            && bytes[bytes.lastIndex - 1] == 0xff.toByte() && bytes.last() == 0xd9.toByte() -> "image/jpeg"
        bytes.size in 8..FILE_BYTES && bytes.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray()) -> "application/pdf"
        else -> throw IllegalArgumentException("Unsupported attachment content")
    }

    data class Submission(val uploads: JSONArray, val originals: JSONArray)

    fun prepare(files: JSONArray): Submission {
        require(files.length() <= COUNT)
        val uploads = JSONArray()
        val originals = JSONArray()
        val seen = mutableSetOf<String>()
        var total = 0
        for (index in 0 until files.length()) {
            val input = files.getJSONObject(index)
            val original = input.getString("bytes")
            require(original.length in 1..((FILE_BYTES + 2) / 3 * 4))
            val bytes = Base64.getDecoder().decode(original)
            try {
                total += bytes.size
                require(total <= TOTAL_BYTES)
                val type = media(bytes)
                val source = input.getString("source")
                val capturedAt = input.optString("capturedAt").ifBlank { null }
                require(when (source) {
                    "imported" -> capturedAt == null
                    "captured" -> type == "image/jpeg" && capturedAt != null && OffsetDateTime.parse(capturedAt).year in 1900..9998
                    else -> false
                })
                val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
                require(seen.add(digest))
                val claim = JSONObject().put("source", source).put("capturedAt", capturedAt)
                val upload = JSONObject().put("source", source).put("capturedAt", capturedAt).put("bytes", original)
                originals.put(claim.put("type", type).put("length", bytes.size.toString()).put("sha256", digest))
                uploads.put(upload)
            } finally {
                bytes.fill(0)
            }
        }
        return Submission(uploads, originals)
    }
}
