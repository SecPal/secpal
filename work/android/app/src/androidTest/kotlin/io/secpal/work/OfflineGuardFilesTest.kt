// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.Base64
import java.util.HexFormat

class OfflineGuardFilesTest {
    @Test
    fun confidentialAmendmentProbeBindsRecipientAndOpaqueTargetWithoutDisclosingContent() {
        val request = UUID.randomUUID()
        val change = JSONObject().put("entryId", "private").put("expectedVersion", "base").put("kind", "corrected")
        val record = JSONObject().put("requestId", request.toString()).put("confidential", true)
            .put("expectedRecipient", "named").put("route", "entry").put("content", "synthetic observation")
        val capture = JSONObject().put("record", record).put("amendment", change).put("membership", "named")
            .put("routeRevision", "base").put("target", "opaque")
        val submission = JSONObject().put("ticket", "ticket").put("signature", "proof")
            .put("payload", Base64.getEncoder().encodeToString(capture.toString().toByteArray()))
        val item = JSONObject().put("submission", submission).put("amendment", change)
            .put("recipient", "named").put("confidential", true)
        val probe = privateProbe(request, item, true)
        assertEquals("opaque", probe.getString("target"))
        assertFalse(probe.toString().contains("synthetic observation"))
        assertFalse(probe.has("amendment"))
        val receipt = JSONObject().put("request", request.toString()).put("digest", probe.getString("digest"))
        assertEquals("archived", privateReceiptState(probe, receipt.put("state", "archived")))
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item.put("recipient", "other"), false) }
    }

    @Test
    fun changesRespectCreatorAndNeverDependOnCreate() {
        val read = (1L shl 18) or (1L shl 24)
        val editOwn = read or (1L shl 26)
        val editOther = read or (1L shl 27)
        val edit = listOf("corrected", "supplemented")
        assertEquals(edit, offlineActions(editOwn, true))
        assertEquals(edit, offlineActions(editOther, false))
        assertEquals(emptyList<String>(), offlineActions(editOwn, false))
        assertEquals(emptyList<String>(), offlineActions(editOther, true))
        assertEquals(emptyList<String>(), offlineActions(read or (1L shl 25), true))
        assertEquals(emptyList<String>(), offlineActions(1L shl 26, true))
        assertEquals(listOf("cancelled"), offlineActions(read or (1L shl 28), true))
        assertEquals(emptyList<String>(), offlineActions(read or (1L shl 29), true))
        assertEquals(listOf("flagged"), offlineActions(read or (1L shl 29), false))
    }

    @Test
    fun returningWorkerUsesGrantAliasAndNeverFallsBackToMembership() {
        val token = UUID.randomUUID().toString()
        val rights = JSONObject().put("ownerToken", token)
            .put("permissions", (1L shl 18) or (1L shl 24) or (1L shl 26) or (1L shl 29))
        val historical = JSONObject().put("ownerToken", token).put("creator", "former membership")
        assertEquals(listOf("corrected", "supplemented"), offlineActions(rights, historical))
        assertEquals(listOf("flagged"), offlineActions(rights, JSONObject().put("ownerToken", UUID.randomUUID().toString())))
        historical.remove("ownerToken")
        assertEquals(emptyList<String>(), offlineActions(rights, historical))
    }

    @Test
    fun amendmentProbeBindsTheOriginalAndCannotRegisterConfidentialCustody() {
        val request = UUID.randomUUID()
        val change = JSONObject().put("entryId", UUID.randomUUID().toString()).put("kind", "supplemented")
            .put("expectedVersion", UUID.randomUUID().toString())
        val record = JSONObject().put("requestId", request.toString()).put("confidential", false)
        val payload = JSONObject().put("record", record).put("amendment", change).toString().toByteArray()
        val submission = JSONObject().put("ticket", "ticket").put("signature", "proof")
            .put("payload", Base64.getEncoder().encodeToString(payload))
        val item = JSONObject().put("submission", submission).put("amendment", change)
        val probe = privateProbe(request, item, false)
        assertFalse(probe.toString().contains(change.getString("entryId")))
        val response = JSONObject().put("request", request.toString()).put("digest", probe.getString("digest"))
        for (state in listOf("unconfirmed", "withheld", "clarification", "accepted", "declined", "purged")) {
            assertEquals(state, privateReceiptState(probe, response.put("state", state)))
        }
        assertThrows(IOException::class.java) { privateReceiptState(probe, response.put("state", "archived")) }
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, true) }
        change.put("expectedVersion", UUID.randomUUID().toString())
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, false) }
    }

    @Test
    fun receiptUsesOriginalCommitmentWithoutSendingReportAndRefusesSubstitution() {
        val request = UUID.randomUUID()
        val target = UUID.randomUUID().toString()
        val uploads = JSONArray().put(imported("%PDF-1.4 synthetic".toByteArray()))
        val files = OfflineGuardFiles.Submission(uploads, OfflineGuardFiles.sealedOriginals(uploads, false))
        val record = JSONObject().put("requestId", request.toString()).put("confidential", true)
            .put("expectedRecipient", target).put("content", "synthetic medical incident")
        val payload = JSONObject().put("record", record).put("originals", files.originals).toString().toByteArray()
        val submission = JSONObject().put("ticket", "ticket").put("signature", "proof")
            .put("payload", Base64.getEncoder().encodeToString(payload)).put("attachments", files.uploads)
        val item = JSONObject().put("confidential", true).put("submission", submission).put("recipient", target)
        assertTrue(hasGuardPdf(item))
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, true) }
        val probe = privateProbe(request, item, false, retirePdf = true)
        assertFalse(probe.getBoolean("register"))
        assertEquals(setOf("request", "recipient", "signature", "ticket", "digest", "register", "retirePdf"), probe.keys().asSequence().toSet())
        val response = JSONObject().put("request", request.toString()).put("digest", probe.getString("digest"))
        for (state in listOf("pdf-closed", "pdf-aborted"))
            assertEquals(state, privateReceiptState(probe, response.put("state", state)))
        for (state in listOf("unconfirmed", "authorized", "archived", "accepted", "purged"))
            assertThrows(IOException::class.java) { privateReceiptState(probe, response.put("state", state)) }
        assertThrows(IOException::class.java) { privateReceiptState(probe, response.put("state", "unknown")) }
        response.put("state", "pdf-aborted")
        for (field in listOf("request", "digest")) {
            assertThrows(IOException::class.java) { privateReceiptState(probe, JSONObject(response.toString()).put(field, "different")) }
        }
        assertThrows(IllegalStateException::class.java) { privateProbe(UUID.randomUUID(), item, false, retirePdf = true) }
        submission.put("attachments", JSONArray().put(imported("%PDF-1.4 altered".toByteArray())))
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, false, retirePdf = true) }
    }

    @Test
    fun descriptorBindsExactBytesAndIgnoresProviderClaims() {
        val original = byteArrayOf(-1, -40, -1, 0, 1, 2, -1, -39)
        val result = OfflineGuardFiles.prepare(JSONArray().put(imported(original).put("type", "application/pdf")))
        val upload = result.uploads.getJSONObject(0)
        val descriptor = result.originals.getJSONObject(0)
        assertArrayEquals(original, Base64.getDecoder().decode(upload.getString("bytes")))
        assertEquals("image/jpeg", descriptor.getString("type"))
        assertEquals(original.size.toString(), descriptor.getString("length"))
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(original)), descriptor.getString("sha256"))
        assertFalse(descriptor.has("bytes"))
        assertFalse(upload.has("type"))
    }

    @Test
    fun pdfIsOnlyRecognizedForAlreadySealedEvidence() {
        val pdf = "%PDF-1.4\nSynthetic\n%%EOF".toByteArray()
        val input = JSONArray().put(imported(pdf).put("type", "image/jpeg"))
        for (png in listOf(false, true)) {
            assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.media(pdf, png) }
            assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.prepare(input, png) }
            assertEquals("application/pdf", OfflineGuardFiles.sealedOriginals(input, png).getJSONObject(0).getString("type"))
        }
    }

    @Test
    fun onlyCurrentOfflineFormatsAuthorizeCapture() {
        for (key in listOf("attachments", "photoAttachments", "pngAttachments")) {
            val obsolete = JSONObject().put(key, true)
            assertEquals(null, OfflineGuardFiles.formats(obsolete))
            assertEquals(null, OfflineGuardFiles.formats(obsolete.put("attachmentFormats", JSONArray().put("image/jpeg"))))
        }
        for (invalid in listOf(null, "image/jpeg", true, JSONArray().put("image/png"), JSONArray().put("application/pdf"),
                JSONArray().put("image/jpeg").put("image/jpeg"), JSONArray().put("image/jpeg").put("image/png").put("application/pdf"))) {
            assertEquals(null, OfflineGuardFiles.formats(JSONObject().put("attachmentFormats", invalid)))
        }
        val types = JSONArray()
        for (type in listOf(null, "image/jpeg", "image/png")) {
            if (type != null) types.put(type)
            assertEquals(types, OfflineGuardFiles.formats(JSONObject().put("attachmentFormats", types)))
        }
    }

    @Test
    fun onlyExplicitlyGrantedStaticPngImportsBecomeOriginals() {
        val png = Base64.getDecoder().decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
        val input = JSONArray().put(imported(png).put("type", "image/jpeg"))
        val result = OfflineGuardFiles.prepare(input, allowPng = true)
        assertEquals("image/png", result.originals.getJSONObject(0).getString("type"))
        assertArrayEquals(png, Base64.getDecoder().decode(result.uploads.getJSONObject(0).getString("bytes")))
        assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.prepare(input) }
        val animation = Base64.getDecoder().decode("AAAACGFjVEwAAAACAAAAAYSKo+Y=")
        for (bad in listOf(png.copyOf(8), png + 0.toByte(), png.copyOf(png.size - 1),
                png.clone().apply { this[42] = 0 }, png.copyOfRange(0, 33) + animation + png.copyOfRange(33, png.size))) {
            assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.media(bad, true) }
        }
        input.getJSONObject(0).put("source", "captured").put("capturedAt", "2026-12-11T12:00:00Z")
        assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.prepare(input, true) }
    }

    @Test
    fun pngDimensionsAndAdam7PaddingAreCheckedBeforeSealing() {
        // Real compressed scanlines on both sides; no oversized local bitmap.
        accept(png(5000, 5000, 1, 0, 626 * 5000))
        reject(png(5001, 5000, 1, 0, 627 * 5000))
        // Four bytes below 64 MiB. The same image interlaced has 1,593
        // extra row filters. One more ordinary column also exceeds the limit.
        accept(png(4609, 1820, 16, 6, 67_108_860))
        reject(png(4609, 1820, 16, 6, 67_110_453, interlace = 1))
        reject(png(4610, 1820, 16, 6, 67_123_420))
        accept(png(1, 1, 8, 2, 4, interlace = 1))
        for (invalid in listOf(
                png(0, 1), png(-1, 1), png(Int.MAX_VALUE, Int.MAX_VALUE),
                png(depth = 4), png(type = 1), png(type = 5), png(type = 3, depth = 16),
                png(compression = 1), png(filter = 1), png(interlace = 2))) reject(invalid)
    }

    @Test
    fun onlySupportedOrderedPngMetadataAndPalettesPass() {
        val palette = chunk("PLTE", ByteArray(6))
        val alpha = chunk("tRNS", byteArrayOf(0, -1))
        val gamma = chunk("gAMA", byteArrayOf(0, 0, 0, 1))
        val text = chunk("tEXt", "Name\u0000Value".toByteArray())
        val exif = HexFormat.of().parseHex("49492a0008000000010012010300010000000800000000000000")
        accept(png(before = gamma + chunk("eXIf", exif) + text + text))
        accept(png(type = 3, depth = 1, raw = 2, before = palette + alpha))
        for (bad in listOf(ByteArray(0), alpha + palette, chunk("PLTE", ByteArray(9)),
                palette + palette, palette + gamma, palette + chunk("tRNS", ByteArray(3)))) {
            reject(png(type = 3, depth = 1, raw = 2, before = bad))
        }
        for (bad in listOf(gamma + gamma, chunk("gAMA", ByteArray(4)),
                chunk("sRGB", byteArrayOf(4)), chunk("sBIT", byteArrayOf(8, 8, 9)),
                chunk("bKGD", byteArrayOf(1, 0, 0, 0, 0, 0)), chunk("pHYs", ByteArray(8)),
                chunk("tEXt", " Bad\u0000Text".toByteArray()), chunk("zTXt", ByteArray(3)),
                chunk("eXIf", exif.clone().apply { this[18] = 9 }), chunk("abcd", ByteArray(0)))) {
            reject(png(before = bad))
        }
        reject(png(after = gamma))
        reject(png(after = text + chunk("IDAT", ByteArray(0))))
    }

    @Test
    fun unsupportedProfileCannotBeSealedButAnOldReceiptStillBindsEveryByte() {
        val bytes = png(before = chunk("iCCP", "Color\u0000\u0000".toByteArray() + compressed(128)))
        reject(bytes)
        val files = JSONArray().put(imported(bytes))
        val request = UUID.randomUUID()
        val change = JSONObject().put("entryId", "entry").put("expectedVersion", "base").put("kind", "supplemented")
        val claim = JSONObject().put("source", "imported").put("type", "image/png").put("length", bytes.size.toString())
            .put("sha256", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)))
        val capture = JSONObject().put("amendment", change).put("originals", JSONArray().put(claim))
            .put("record", JSONObject().put("requestId", request.toString()).put("confidential", false))
        val submission = JSONObject().put("ticket", "original").put("signature", "proof").put("attachments", files)
            .put("payload", Base64.getEncoder().encodeToString(capture.toString().toByteArray()))
        val item = JSONObject().put("requiresPng", true).put("submission", submission).put("amendment", change)
        assertEquals("original", privateProbe(request, item, false).getString("ticket"))
        submission.put("attachments", JSONArray().put(imported(png())))
        assertThrows(IllegalStateException::class.java) { privateProbe(request, item, false) }
    }

    private fun accept(bytes: ByteArray) {
        val result = OfflineGuardFiles.prepare(JSONArray().put(imported(bytes)), true)
        assertEquals("image/png", result.originals.getJSONObject(0).getString("type"))
    }

    private fun reject(bytes: ByteArray) {
        assertThrows(UnsupportedOfflinePng::class.java) {
            OfflineGuardFiles.prepare(JSONArray().put(imported(bytes)), true)
        }
    }

    private fun png(width: Int = 1, height: Int = 1, depth: Int = 8, type: Int = 2, raw: Int = 4,
        interlace: Int = 0, compression: Int = 0, filter: Int = 0,
        before: ByteArray = ByteArray(0), after: ByteArray = ByteArray(0)): ByteArray {
        val header = ByteBuffer.allocate(13).putInt(width).putInt(height).put(depth.toByte()).put(type.toByte())
            .put(compression.toByte()).put(filter.toByte()).put(interlace.toByte()).array()
        return HexFormat.of().parseHex("89504e470d0a1a0a") + chunk("IHDR", header) + before +
            chunk("IDAT", compressed(raw)) + after + chunk("IEND", ByteArray(0))
    }

    private fun chunk(tag: String, data: ByteArray): ByteArray {
        val content = tag.toByteArray() + data
        val crc = CRC32().apply { update(content) }
        return ByteBuffer.allocate(12 + data.size).putInt(data.size).put(content).putInt(crc.value.toInt()).array()
    }

    private fun compressed(length: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val block = ByteArray(8192)
        DeflaterOutputStream(output).use { stream ->
            for (offset in 0 until length step block.size) stream.write(block, 0, minOf(block.size, length - offset))
        }
        return output.toByteArray()
    }

    @Test
    fun unsupportedDuplicateOversizeAndMislabelledCameraInputAreRejected() {
        val pdf = "%PDF-1.4\nSynthetic bytes\n%%EOF\n".toByteArray()
        val jpeg = byteArrayOf(-1, -40, -1, 0, 1, 2, -1, -39)
        listOf(
            JSONArray().put(imported("not an attachment".toByteArray())),
            JSONArray().put(imported(jpeg)).put(imported(jpeg)),
            JSONArray().put(imported(ByteArray(OfflineGuardFiles.FILE_BYTES + 1))),
            JSONArray().put(imported(pdf).put("source", "captured").put("capturedAt", "2026-12-11T12:00:00Z")),
        ).forEach { files ->
            assertThrows(IllegalArgumentException::class.java) { OfflineGuardFiles.prepare(files) }
        }
    }

    private fun imported(bytes: ByteArray) = JSONObject().put("source", "imported")
        .put("bytes", Base64.getEncoder().encodeToString(bytes))
}
