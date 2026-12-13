// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONObject
import java.time.Instant
import java.time.format.DateTimeFormatterBuilder
import java.util.Base64

private fun JSONObject.rows(key: String) = getJSONArray(key).let { values ->
    (0 until values.length()).map(values::getJSONObject)
}
private fun JSONObject.field(key: String): String? = if (isNull(key)) null else getString(key)
private fun JSONObject.allows(bit: Int) = getLong("permissions") and (1L shl bit) != 0L

// Called only on a fresh copy. The bridge never receives a predecessor's original or proof.
internal fun projectEquipment(view: JSONObject, pending: List<JSONObject>) {
    if (!view.allows(42)) view.put("parties", org.json.JSONArray())
    for (item in view.rows("items")) {
        if (!view.allows(42)) item.put("rules", JSONObject().put("mode", "closed").put("allowed", org.json.JSONArray()))
        val moves = pending.filter { it.getString("item") == item.getString("id") }.toMutableList()
        val state = item.getJSONObject("current")
        if (moves.any { it.optBoolean("unconfirmed") }) {
            item.put("pending", true)
            state.put("status", "uncertain")
            continue
        }
        while (moves.isNotEmpty()) {
            val next = moves.singleOrNull { it.field("previous") == state.field("last") }
            if (next == null) {
                item.put("pending", true)
                state.put("status", "uncertain")
                break
            }
            moves.remove(next)
            item.put("pending", true)
            val id = next.getString("id")
            state.put("last", id)
            when (next.getString("kind")) {
                "issue", "discrepancy" -> {
                    state.put("status", "issued").put("loan", id).put("due", next.opt("due"))
                    state.remove("place")
                    item.put("recipient", next.opt("recipient"))
                    if (!next.isNull("usedApproval")) state.put("usedApproval", next.getString("usedApproval"))
                }
                "verify", "found", "return" -> {
                    state.put("status", "stored").put("place", next.getString("place"))
                    state.remove("loan")
                    state.remove("due")
                    item.remove("recipient")
                }
                else -> state.put("status", "uncertain")
            }
            if (!next.isNull("condition")) state.put("condition", next.getString("condition"))
            if (!next.isNull("usable")) state.put("usable", next.getBoolean("usable"))
            if (state.optString("condition") !in setOf("good", "damaged")) state.put("usable", false)
        }
    }
}

internal fun checkMovement(view: JSONObject, move: JSONObject, at: OfflineCaptureWindow): JSONObject {
    val action = move.getString("kind")
    val bit = when (action) {
        "issue" -> 42
        "return" -> 43
        "verify", "found", "observe", "discrepancy" -> 44
        else -> error("Online action")
    }
    require(view.allows(41) && view.allows(bit) && move.getBoolean("confirmed"))
    val item = view.rows("items").single { it.getString("id") == move.getString("item") }
    val state = item.getJSONObject("current")
    require(view.getString("revision") == move.getString("policy") && !view.isNull("policy"))
    require(item.getString("revision") == move.getString("revision") && move.field("previous") == state.field("last"))
    require(move.field("previous") != move.getString("id"))
    require(move.isNull("occurred") == !move.optBoolean("late"))
    if (move.optBoolean("late")) require(action != "issue" && move.getLong("occurred") in 1..at.latestEpochMillis)
    if (action in setOf("discrepancy", "observe") || move.optBoolean("late"))
        require(move.getString("reason").isNotBlank())
    val projection = JSONObject()
    for (field in listOf("id", "item", "previous", "kind", "condition", "usable", "place", "due"))
        if (!move.isNull(field)) projection.put(field, move.get(field))
    if (action !in setOf("issue", "discrepancy")) {
        require(listOf("person", "company", "visitor", "ink", "declaration", "purpose", "due", "missing").all(move::isNull))
        require(!move.optBoolean("affiliation") && !move.optBoolean("emergency"))
        if (action != "observe") require(view.rows("places").any { it.getString("id") == move.field("place") })
        if (action == "return") require(!state.isNull("loan"))
        if (action == "verify") require(state.getString("status") == "unchecked")
        return projection
    }
    val rule = item.getJSONObject("rules")
    val person = move.field("person")
    val company = move.field("company")
    val parties = view.rows("parties")
    val name = if (person != null) {
        require(move.isNull("visitor"))
        parties.single { it.getString("kind") != "company" && it.getString("id") == person }.getString("name")
    } else move.field("visitor")
    require((company != null) == move.optBoolean("affiliation"))
    val firm = company?.let { id -> parties.single { it.getString("kind") == "company" && it.getString("id") == id }.getString("name") }
    val recipient = name?.let { if (firm == null) it else "$it · $firm" }
    projection.put("recipient", recipient)
    fun eligible(window: JSONObject) = window.getString("party") in listOf(person, company) &&
        (window.isNull("from") || window.getLong("from") <= at.earliestEpochMillis) &&
        (window.isNull("until") || at.latestEpochMillis < window.getLong("until"))
    val exception = if (move.optBoolean("emergency")) rule.getJSONObject("emergency") else null
    if (action == "issue") {
        require(!recipient.isNullOrBlank() && state.getString("status") == "stored" && state.optBoolean("usable"))
        require(!rule.optBoolean("purpose") || !move.field("purpose").isNullOrBlank())
        require(!rule.optBoolean("deadline") || !move.isNull("due"))
        if (exception != null) {
            require(eligible(exception.getJSONObject("recipient")))
            if (exception.getString("mode") == "once") {
                val approval = exception.getString("approval")
                require(approval != state.field("usedApproval"))
                projection.put("usedApproval", approval)
            }
        } else require(rule.getString("mode") == "any" || rule.getString("mode") == "listed" && rule.rows("allowed").any(::eligible))
    }
    val due = if (move.isNull("due")) null else move.getLong("due")
    require(due == null || due > at.latestEpochMillis)
    val proof = exception?.field("receipt") ?: rule.field("receipt") ?: view.getJSONObject("policy").getString("receipt")
    if (!move.isNull("ink")) {
        val ink = Base64.getDecoder().decode(move.getString("ink"))
        require(proof != "none" && move.isNull("missing") && ink.size == 5120 && ink.sumOf { it.countOneBits() } in 16..40959)
        val until = due?.let { DateTimeFormatterBuilder().appendInstant(3).toFormatter().format(Instant.ofEpochMilli(it)) } ?: "–"
        val title = item.getJSONObject("details").getString("name")
        val statement = "Ich bestätige den Empfang von $title (${item.getString("id")}) als $recipient. " +
            "Zweck: ${move.field("purpose") ?: "–"}. Rückgabe (UTC): $until. " +
            "Ausnahme: ${exception?.getString("reason") ?: "–"}. Vorgang: ${move.getString("id")}."
        require(move.getString("declaration") == statement)
    } else require(move.isNull("declaration") && (action != "issue" || proof != "required"))
    return projection
}
