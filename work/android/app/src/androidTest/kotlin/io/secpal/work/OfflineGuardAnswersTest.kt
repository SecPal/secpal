// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class OfflineGuardAnswersTest {
    private fun form(kind: String): JSONObject {
        val choices = if (kind == "multiple") JSONArray("""[{"key":"a"},{"key":"b"}]""") else JSONArray()
        val field = JSONObject().put("key", "field").put("required", true).put("kind", kind).put("choices", choices)
        return JSONObject().put("fields", JSONArray().put(field))
    }

    @Test
    fun onlyDefinedAnswersAndDistinctChoicesAreAccepted() {
        val form = form("multiple")
        val answers = JSONObject("""{"field":["a","b"]}""")
        assertSame(answers, guardAnswers(form, answers))
        for (invalid in listOf("{}", """{"field":["a"],"unknown":"b"}""", """{"field":["a","a"]}""",
            """{"field":["missing"]}""", """{"field":[]}""", """{"field":[1]}""")) {
            assertThrows(IllegalStateException::class.java) { guardAnswers(form, JSONObject(invalid)) }
        }
    }

    @Test
    fun supplementBudgetsTheServerVersionButSignsOnlyTheDelta() {
        val fields = JSONArray()
        val answers = JSONObject()
        for (i in 0..10) {
            fields.put(JSONObject().put("key", "f$i").put("required", false).put("kind", "long").put("choices", JSONArray()))
            if (i < 10) answers.put("f$i", "x".repeat(4000))
        }
        val form = JSONObject().put("fields", fields)
        val prior = JSONObject().put("title", "A").put("notes", "N").put("answers", answers)
        assertEquals(40117, guardContentBytes("A", "N", answers))
        fun add(value: String) {
            val delta = JSONObject().put("f10", value)
            assertSame(delta, guardSupplement(form, prior, "M", delta))
            assertEquals(10, answers.length())
        }
        for (blank in listOf("\u0085", " \u0085 ")) {
            assertThrows(IllegalStateException::class.java) { add(blank) }
        }
        add("x\u0085")
        assertThrows(IllegalArgumentException::class.java) { add("x".repeat(4000)) }
        // 40,129 before the last value (includes the escaped joining newline).
        add("x".repeat(830))
        add("x".repeat(831))
        assertThrows(IllegalArgumentException::class.java) { add("x".repeat(832)) }
        add("ä".repeat(138) + "///")
        assertThrows(IllegalArgumentException::class.java) { add("ä".repeat(139)) }

        prior.put("notes", JSONObject.NULL)
        add("x".repeat(834))
        assertThrows(IllegalArgumentException::class.java) { add("x".repeat(835)) }
        // Without new text the merged notes remain null (four JSON bytes).
        val unchanged = JSONObject().put("f10", "x".repeat(833))
        assertSame(unchanged, guardSupplement(form, prior, "", unchanged))
        assertSame(unchanged, guardSupplement(form, prior, "\u0085", unchanged))
        assertThrows(IllegalArgumentException::class.java) {
            guardSupplement(form, prior, "", JSONObject().put("f10", "x".repeat(834)))
        }
        prior.put("notes", "N".repeat(8000))
        assertThrows(IllegalArgumentException::class.java) { add("x") }
    }

    @Test
    fun compactContentUsesWebJsonEscapesNotAndroidWireEscapes() {
        val choices = JSONArray().put("a").put("b")
        val answers = JSONObject().put("p", choices).put("q", "é🥾")
        assertEquals(136, guardContentBytes("A+&<>'`", "\\\"\b\u000c\n\r\t/\u001f", answers))
        assertEquals(39, guardContentBytes("A", null, JSONObject()))
    }

    @Test
    fun signedScalarValuesRespectServerBounds() {
        fun verify(kind: String, valid: String, vararg invalid: String) {
            val form = form(kind)
            val answers = JSONObject().put("field", valid)
            assertSame(answers, guardAnswers(form, answers))
            for (value in invalid) {
                assertThrows(IllegalStateException::class.java) { guardAnswers(form, answers.put("field", value)) }
            }
        }
        verify("short", "a".repeat(160), " ", "a".repeat(161), "a\u0000b")
        verify("long", "a".repeat(4000), "a".repeat(4001))
        for (kind in listOf("short", "long")) {
            verify(kind, "x\u0085", "\u0085", " \u0085 ", "\t\u0085\u00a0\u2028")
        }
        verify("number", "-12345678901234567890.12345678", "01", "1.123456789", "1e2", "1".repeat(21))
        verify("date", "2024-02-29", "2025-02-29", "0000-01-01", "2026-2-01")
        verify("time", "23:59:59", "24:00", "12:60", "00:00:60")
        verify("ternary", "unknown", "true")
    }
}
