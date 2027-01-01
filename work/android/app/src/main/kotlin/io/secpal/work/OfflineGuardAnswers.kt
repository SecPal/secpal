// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalDate

private val guardNumber = Regex("-?(0|[1-9][0-9]{0,19})(\\.[0-9]{1,8})?")
private val guardDate = Regex("(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}")
private val guardTime = Regex("([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9])?")

internal const val MAX_GUARD_CONTENT_BYTES = 40_960

// GuardInput.Text and supplements use String.IsNullOrWhiteSpace. In
// particular, Kotlin's isBlank misses NEXT LINE and includes U+001C..U+001F.
internal fun String.hasGuardText(): Boolean =
    any { it !in '\t'..'\r' && it != '\u0085' && !Character.isSpaceChar(it) }

// GuardContent.IsValid measures compact System.Text.Json (Web), not JSONObject
// on the wire. The default encoder emits ASCII, escaping each non-ASCII UTF-16
// code unit (including both halves of a supplementary character) as \uXXXX.
private fun quotedBytes(text: String): Int {
    var size = 2
    for (c in text) size += when (c) {
        '\\', '\b', '\u000c', '\n', '\r', '\t' -> 2
        '"', '&', '\'', '+', '<', '>', '`' -> 6
        in ' '..'~' -> 1
        else -> 6
    }
    return size
}

internal fun guardContentBytes(title: String, notes: String?, answers: JSONObject): Int {
    var size = """{"title":,"notes":,"answers":{}}""".length
    size += quotedBytes(title) + (notes?.let(::quotedBytes) ?: 4) // null
    size += (answers.length() - 1).coerceAtLeast(0)
    for (key in answers.keys()) {
        size += quotedBytes(key) + 1
        when (val value = answers.get(key)) {
            is String -> size += quotedBytes(value)
            is JSONArray -> {
                size += 2 + (value.length() - 1).coerceAtLeast(0)
                for (i in 0 until value.length()) size += quotedBytes(value.getString(i))
            }
            else -> error("Invalid answer")
        }
    }
    return size
}

internal fun guardSupplement(form: JSONObject, prior: JSONObject, notes: String, delta: JSONObject): JSONObject {
    val combined = JSONObject(prior.getJSONObject("answers").toString())
    for (field in delta.keys()) {
        check(!combined.has(field))
        combined.put(field, delta.get(field))
    }
    guardAnswers(form, combined)
    val before = if (prior.isNull("notes")) null else prior.getString("notes")
    val merged = when {
        !notes.hasGuardText() -> before
        before.isNullOrEmpty() -> notes
        else -> "$before\n$notes"
    }
    require((merged?.length ?: 0) <= 8000)
    require(guardContentBytes(prior.getString("title"), merged, combined) <= MAX_GUARD_CONTENT_BYTES)
    return delta
}

internal fun guardAnswers(form: JSONObject, answers: JSONObject): JSONObject {
    val definitions = form.getJSONArray("fields")
    val fields = (0 until definitions.length()).map(definitions::getJSONObject).associateBy { it.getString("key") }
    check(fields.values.none { it.getBoolean("required") && !answers.has(it.getString("key")) })
    for (key in answers.keys()) {
        val field = checkNotNull(fields[key])
        val kind = field.getString("kind")
        val choices = field.getJSONArray("choices")
        val allowed = (0 until choices.length()).map { choices.getJSONObject(it).getString("key") }.toSet()
        val value = answers.get(key)
        if (kind == "multiple") {
            check(value is JSONArray && value.length() in 1..30)
            val selected = (0 until value.length()).map(value::get)
            check(selected.distinct().size == selected.size && selected.all { it is String && it in allowed })
            continue
        }
        check(value is String && value.hasGuardText() && '\u0000' !in value)
        check(when (kind) {
            "short" -> value.length <= 160
            "long" -> value.length <= 4000
            "ternary" -> value in setOf("yes", "no", "unknown")
            "single" -> value in allowed
            "number" -> guardNumber.matches(value)
            "date" -> guardDate.matches(value) && runCatching { LocalDate.parse(value) }.isSuccess
            "time" -> guardTime.matches(value)
            else -> false
        })
    }
    return answers
}
