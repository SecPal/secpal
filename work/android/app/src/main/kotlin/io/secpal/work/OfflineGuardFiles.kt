// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.util.Base64
import java.util.HexFormat
import java.util.zip.CRC32

internal object OfflineGuardFiles {
    const val FILE_BYTES = 4 * 1024 * 1024
    const val TOTAL_BYTES = 8 * 1024 * 1024
    private const val COUNT = 3

    fun pngGranted(response: JSONObject): Boolean =
        response.opt("attachments") == true && response.opt("pngAttachments") == true

    // Reject malformed envelopes and animation before sealing an offline draft.
    // Never inflate or display imported bytes here. Full validation is server-side.
    private fun staticPng(bytes: ByteArray): Boolean {
        val data = ByteBuffer.wrap(bytes)
        if (data.long != 0x89504e470d0a1a0aUL.toLong()) return false
        var pixels = false
        val crc = CRC32()
        while (data.remaining() >= 12) {
            val first = data.position() == 8
            val length = data.int
            if (length !in 0..(data.remaining() - 8)) return false
            crc.reset()
            crc.update(bytes, data.position(), length + 4)
            val chunk = data.int
            data.position(data.position() + length)
            if (crc.value.toInt() != data.int) return false
            if (first && chunk != 0x49484452) return false
            when (chunk) {
                0x49484452 -> if (!first || length != 13) return false // IHDR
                0x6163544c, 0x6663544c, 0x66644154 -> return false // acTL, fcTL, fdAT
                0x49444154 -> if (length > 0) pixels = true // IDAT
                0x49454e44 -> return pixels && length == 0 && !data.hasRemaining() // IEND
            }
        }
        return false
    }

    // Neither the provider name nor its MIME hint is evidence of the original format.
    fun media(bytes: ByteArray, allowPng: Boolean = false): String = when {
        bytes.size in 8..FILE_BYTES && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte()
            && bytes[bytes.lastIndex - 1] == 0xff.toByte() && bytes.last() == 0xd9.toByte() -> "image/jpeg"
        bytes.size in 8..FILE_BYTES && bytes.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray()) -> "application/pdf"
        allowPng && bytes.size in 8..FILE_BYTES && staticPng(bytes) -> "image/png"
        else -> throw IllegalArgumentException("Unsupported attachment content")
    }

    data class Submission(val uploads: JSONArray, val originals: JSONArray)

    fun prepare(files: JSONArray, allowPng: Boolean = false): Submission {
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
                val type = media(bytes, allowPng)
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
