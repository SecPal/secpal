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

    // Only the current snapshot can authorize new captures. Historical
    // tickets belong to their sealed outbox items, never to a new session.
    fun formats(response: JSONObject): JSONArray? {
        if (response.has("attachments") || response.has("photoAttachments") || response.has("pngAttachments")) return null
        val types = response.optJSONArray("attachmentFormats") ?: return null
        if (types.length() > 2 || types.length() > 0 && types.opt(0) != "image/jpeg" ||
            types.length() == 2 && types.opt(1) != "image/png") return null
        return types
    }

    // Keep the original framing checks for already sealed evidence. A newer
    // admission profile must not prevent a digest-only receipt for old bytes.
    private fun staticPng(bytes: ByteArray, sealedEvidence: Boolean): Boolean {
        val profile = if (sealedEvidence) null else OfflinePng()
        val data = ByteBuffer.wrap(bytes)
        data.position(8)
        var pixels = false
        val crc = CRC32()
        while (data.remaining() >= 12) {
            val first = data.position() == 8
            val length = data.int
            if (length !in 0..(data.remaining() - 8)) return false
            crc.reset()
            crc.update(bytes, data.position(), length + 4)
            val chunk = data.int
            val start = data.position()
            data.position(start + length)
            if (crc.value.toInt() != data.int) return false
            if (first && chunk != 0x49484452) return false
            when (chunk) {
                0x49484452 -> if (!first || length != 13) return false // IHDR
                0x6163544c, 0x6663544c, 0x66644154 -> return false // acTL, fcTL, fdAT
                0x49444154 -> if (length > 0) pixels = true // IDAT
                0x49454e44 -> return pixels && length == 0 && !data.hasRemaining() // IEND
            }
            if (profile != null && !profile.accepts(String(bytes, start - 4, 4, Charsets.ISO_8859_1),
                    ByteBuffer.wrap(bytes, start, length).slice())) return false
        }
        return false
    }

    // Neither the provider name nor its MIME hint is evidence of the original format.
    fun media(bytes: ByteArray, allowPng: Boolean = false): String = media(bytes, allowPng, sealedEvidence = false)

    private fun media(bytes: ByteArray, allowPng: Boolean, sealedEvidence: Boolean): String = when {
        bytes.size in 8..FILE_BYTES && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte()
            && bytes[bytes.lastIndex - 1] == 0xff.toByte() && bytes.last() == 0xd9.toByte() -> "image/jpeg"
        sealedEvidence && bytes.size in 8..FILE_BYTES && bytes.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray()) -> "application/pdf"
        allowPng && bytes.size in 8..FILE_BYTES && ByteBuffer.wrap(bytes).long == 0x89504e470d0a1a0aUL.toLong() -> {
            if (!staticPng(bytes, sealedEvidence)) throw UnsupportedOfflinePng()
            "image/png"
        }
        else -> throw IllegalArgumentException("Unsupported attachment content")
    }

    data class Submission(val uploads: JSONArray, val originals: JSONArray)

    fun prepare(files: JSONArray, allowPng: Boolean = false): Submission =
        describe(files, allowPng, sealedEvidence = false)

    fun sealedOriginals(files: JSONArray, requiresPng: Boolean): JSONArray =
        describe(files, requiresPng, sealedEvidence = true).originals

    private fun describe(files: JSONArray, allowPng: Boolean, sealedEvidence: Boolean): Submission {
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
                val type = media(bytes, allowPng, sealedEvidence)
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
