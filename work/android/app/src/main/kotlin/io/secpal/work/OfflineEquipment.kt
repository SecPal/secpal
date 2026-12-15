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

// Both ends of the qualified interval are inclusive. A reported historical
// instant is not causally ordered by the time the employee entered it.
private enum class Order { EARLIER_INTAKE, OVERLAP, NEXT }

private fun order(state: JSONObject, move: JSONObject): Order {
    if (move.isNull("earliest") || move.isNull("latest")) return Order.OVERLAP
    if (state.isNull("last") && state.getString("status") != "uncertain") return Order.NEXT
    if (state.isNull("earliest") || state.isNull("latest")) return Order.OVERLAP
    val late = move.optBoolean("late")
    val first = if (late) move.getLong("occurred") else move.getLong("earliest")
    val last = if (late) first else move.getLong("latest")
    if (last < state.getLong("earliest")) {
        return if (move.getString("kind") in setOf("found", "return") &&
            state.getString("status") in setOf("stored", "issued")) Order.EARLIER_INTAKE else Order.OVERLAP
    }
    if ((late || state.getString("status") == "uncertain" && !move.isNull("place")) &&
        first <= state.getLong("latest")) return Order.OVERLAP
    return Order.NEXT
}

// Do not expose a hidden original. A disposition alone does not establish
// physical custody. Only a later, independently confirmed intake supersedes it.
internal fun hiddenMovement(move: JSONObject, disposition: String): JSONObject {
    val result = JSONObject().put("item", move.getString("item")).put("unconfirmed", true)
    if (disposition == "withheld" || disposition == "clarification") {
        result.put("previous", move.opt("previous")).put("latest", move.opt("latest"))
    }
    return result
}

private fun JSONObject.uncertain() {
    put("status", "uncertain").put("usable", false)
    remove("place")
}

// Called only on a fresh copy. The bridge never receives a predecessor's original or proof.
internal fun projectEquipment(view: JSONObject, pending: List<JSONObject>) {
    if (!view.allows(42)) view.put("parties", org.json.JSONArray())
    for (item in view.rows("items")) {
        if (!view.allows(42)) item.put("rules", JSONObject().put("mode", "closed").put("allowed", org.json.JSONArray()))
        val moves = pending.filter { it.getString("item") == item.getString("id") }.toMutableList()
        val state = item.getJSONObject("current")
        moves.removeAll { move ->
            move.optBoolean("unconfirmed") && !move.isNull("latest") &&
                state.getString("status") == "stored" && state.field("last") != move.field("previous") &&
                !state.isNull("earliest") && state.getLong("earliest") > move.getLong("latest")
        }
        if (moves.any { it.optBoolean("unconfirmed") }) {
            item.put("pending", true)
            state.uncertain()
            continue
        }
        while (moves.isNotEmpty()) {
            // History-only observations share the current predecessor with a
            // subsequent real intake. They must never advance that predecessor.
            val matching = moves.filter { it.field("previous") == state.field("last") }
            val history = matching.filter { order(state, it) == Order.EARLIER_INTAKE }
            moves.removeAll(history)
            if (moves.isEmpty()) break
            val next = matching.singleOrNull { it !in history }
            item.put("pending", true)
            if (next == null || order(state, next) != Order.NEXT) {
                state.uncertain()
                break
            }
            moves.remove(next)
            val id = next.getString("id")
            val occurred = next.opt("occurred")
            state.put("last", id).put("earliest", occurred ?: next.getLong("earliest"))
                .put("latest", occurred ?: next.getLong("latest"))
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
                else -> state.uncertain()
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
    if (!move.isNull("label")) {
        val labels = view.rows("labels")
        val label = labels.single { it.getString("id") == move.getString("label") }
        val starts = label.getLong("starts")
        require(label.getString("item") == item.getString("id") && label.isNull("ends"))
        require(starts <= at.earliestEpochMillis && (move.isNull("occurred") || starts <= move.getLong("occurred")))
        require(labels.count { it.getString("kind") == label.getString("kind") &&
            it.getString("digest") == label.getString("digest") } == 1)
    }
    val state = item.getJSONObject("current")
    require(view.getString("revision") == move.getString("policy") && !view.isNull("policy"))
    require(item.getString("revision") == move.getString("revision") && move.field("previous") == state.field("last"))
    require(move.field("previous") != move.getString("id"))
    require(move.isNull("occurred") == !move.optBoolean("late"))
    if (move.optBoolean("late")) require(action != "issue" && move.getLong("occurred") in 1..at.latestEpochMillis)
    if (action in setOf("discrepancy", "observe") || move.optBoolean("late"))
        require(move.getString("reason").isNotBlank())
    val projection = JSONObject().put("earliest", at.earliestEpochMillis).put("latest", at.latestEpochMillis)
    for (field in listOf("id", "item", "previous", "kind", "condition", "usable", "place", "due", "late", "occurred"))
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

// Android Tag.id order is part of the registration format, including zeroes.
// Reject absent IDs and the ISO 14443 Type A random ID prefix.
internal fun equipmentTagDigest(site: String, id: ByteArray): String {
    require(id.size in setOf(4, 7, 8, 10) && id.any { it.toInt() != 0 })
    require(id.size != 4 || id[0].toInt() != 8)
    val hex = java.util.HexFormat.of().withUpperCase().formatHex(id)
    return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
        .digest("$site/nfc/$hex".toByteArray(Charsets.UTF_8)))
}
