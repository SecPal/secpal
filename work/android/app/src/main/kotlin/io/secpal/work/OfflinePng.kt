// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import java.nio.ByteBuffer
import java.nio.ByteOrder

internal class UnsupportedOfflinePng : IllegalArgumentException("Unsupported offline PNG profile")

// Structural profile of scripts/guard-png.h. Never inflate or render a provider's
// bytes here. Compressed data, filters and pixel indices need the isolated server.
internal class OfflinePng {
    private var type = 0
    private var depth = 0
    private var channels = 0
    private var colors = 0
    private var data = false
    private var ended = false
    private val seen = mutableSetOf<String>()

    // Called in file order after framing, length and CRC checks. The caller
    // enforces a single leading IHDR, nonempty IDAT stream and terminal IEND.
    fun accepts(tag: String, p: ByteBuffer): Boolean {
        val n = p.remaining()
        if (tag == "IDAT") {
            if (ended || type == 3 && colors == 0) return false
            data = true
            return true
        }
        if (data) ended = true
        if (tag != "tEXt" && !seen.add(tag)) return false
        return when (tag) {
            "IHDR" -> header(p)
            "PLTE" -> {
                if (data || colors != 0 || "tRNS" in seen || "bKGD" in seen || type == 0 || type == 4 ||
                    n !in 3..768 || n % 3 != 0 || type == 3 && n / 3 > (1 shl depth)) return false
                colors = n / 3
                true
            }
            "tRNS" -> !data && type <= 3 && if (type == 3) n in 1..colors else samples(p, channels)
            "bKGD" -> !data && if (type == 3) n == 1 && p.u8(0) < colors
                else samples(p, if (type == 0 || type == 4) 1 else 3)
            "sBIT" -> !data && colors == 0 && n == (if (type == 3) 3 else channels) &&
                (0 until n).all { p.u8(it) in 1..(if (type == 3) 8 else depth) }
            "tIME" -> n == 7 && p.u8(2) in 1..12 && p.u8(3) in 1..31 && p.u8(4) <= 23 &&
                p.u8(5) <= 59 && p.u8(6) <= 60
            "eXIf" -> orientation(p)
            "pHYs" -> !data && n == 9 && p.getInt(0) >= 0 && p.getInt(4) >= 0 && p.u8(8) <= 1
            "gAMA" -> !data && colors == 0 && n == 4 && p.getInt(0) > 0
            "sRGB" -> !data && colors == 0 && n == 1 && p.u8(0) <= 3
            "cHRM" -> !data && colors == 0 && n == 32 && (0 until 32 step 4).all { p.getInt(it) >= 0 }
            "tEXt" -> text(p)
            else -> false // Includes iCCP, other compressed metadata, APNG and unknown chunks.
        }
    }

    private fun header(p: ByteBuffer): Boolean {
        val width = p.getInt(0)
        val height = p.getInt(4)
        depth = p.u8(8)
        type = p.u8(9)
        channels = when (type) {
            0, 3 -> 1
            2 -> 3
            4 -> 2
            6 -> 4
            else -> return false
        }
        if (width <= 0 || height <= 0 || width.toLong() * height > 25_000_000 ||
            p.u8(10) != 0 || p.u8(11) != 0 || p.u8(12) > 1) return false
        when (depth) {
            1, 2, 4 -> if (type != 0 && type != 3) return false
            8 -> Unit
            16 -> if (type == 3) return false
            else -> return false
        }
        // Filter byte and padding belong to each row of each non-empty pass.
        fun pass(x: Int, y: Int, dx: Int, dy: Int): Long {
            if (width <= x || height <= y) return 0L
            val columns = (width - x + dx - 1) / dx
            val rows = (height - y + dy - 1) / dy
            return rows * (1L + (columns.toLong() * channels * depth + 7) / 8)
        }
        val raw = if (p.u8(12) == 0) pass(0, 0, 1, 1) else
            pass(0, 0, 8, 8) + pass(4, 0, 8, 8) + pass(0, 4, 4, 8) + pass(2, 0, 4, 4) +
                pass(0, 2, 2, 4) + pass(1, 0, 2, 2) + pass(0, 1, 1, 2)
        return raw <= 64L * 1024 * 1024
    }

    private fun samples(p: ByteBuffer, count: Int) = p.remaining() == 2 * count &&
        (0 until count).all { p.u16(it * 2) < (1 shl depth) }

    private fun orientation(p: ByteBuffer): Boolean {
        val n = p.remaining()
        if (n < 8) return false
        when (p.u16(0)) {
            0x4949 -> p.order(ByteOrder.LITTLE_ENDIAN)
            0x4d4d -> Unit
            else -> return false
        }
        val directory = p.getInt(4)
        if (p.u16(2) != 42 || directory !in 8..(n - 2)) return false
        val count = p.u16(directory)
        if (count > (n - directory - 2) / 12) return false
        var found = false
        for (index in 0 until count) {
            val at = directory + 2 + index * 12
            if (p.u16(at) != 0x112) continue
            if (found || p.u16(at + 2) != 3 || p.getInt(at + 4) != 1 || p.u16(at + 8) !in 1..8) return false
            found = true
        }
        return true
    }

    private fun text(p: ByteBuffer): Boolean {
        var separator = -1
        for (i in 0 until p.remaining()) {
            val c = p.u8(i)
            if (c == 0) {
                if (separator >= 0 || i !in 1..79 || p.u8(i - 1) == 32) return false
                separator = i
            } else if (separator < 0 && (c < 32 || c in 127..160 || c == 32 && (i == 0 || p.u8(i - 1) == 32))) {
                return false
            }
        }
        return separator >= 0
    }

    private fun ByteBuffer.u8(i: Int) = get(i).toInt() and 255
    private fun ByteBuffer.u16(i: Int) = getShort(i).toInt() and 65535
}
