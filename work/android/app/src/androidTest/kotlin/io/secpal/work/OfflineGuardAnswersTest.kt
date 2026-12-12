// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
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
        verify("number", "-12345678901234567890.12345678", "01", "1.123456789", "1e2", "1".repeat(21))
        verify("date", "2024-02-29", "2025-02-29", "0000-01-01", "2026-2-01")
        verify("time", "23:59:59", "24:00", "12:60", "00:00:60")
        verify("ternary", "unknown", "true")
    }
}
