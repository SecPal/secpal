// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalDate

private val guardNumber = Regex("-?(0|[1-9][0-9]{0,19})(\\.[0-9]{1,8})?")
private val guardDate = Regex("(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}")
private val guardTime = Regex("([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9])?")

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
        check(value is String && value.isNotBlank() && '\u0000' !in value)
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
