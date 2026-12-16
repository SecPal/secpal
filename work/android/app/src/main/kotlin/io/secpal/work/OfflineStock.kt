// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigDecimal

internal val stockActions = setOf("consume", "relocate", "count", "adjust", "settle", "supply")
private val decimal = Regex("-?[0-9]{1,21}(\\.[0-9]{1,6})?")

private fun JSONObject.levels() = if (isNull("levels")) emptyList() else rows("levels")

internal fun checkStock(view: JSONObject, move: JSONObject, projection: JSONObject) {
    val kind = move.getString("kind")
    val stock = move.getJSONObject("stock")
    val material = stock.getString("material")
    val item = view.rows("items").single { it.field("id") == material }
    val details = item.getJSONObject("details")
    val current = item.getJSONObject("current")
    require(view.optBoolean("stockEnabled") && !item.optBoolean("stockUncertain"))
    require(details.field("kind") == "material" && !details.field("unit").isNullOrBlank())
    require(stock.field("previous") == current.field("last") && stock.field("previous") != move.field("id"))
    val places = view.rows("places").map { it.getString("id") }
    val place = stock.getString("place")
    val to = stock.field("destination")
    require(place in places && if (kind == "relocate") to != null && to in places && place != to else to == null)
    val raw = requireNotNull(stock.opt("amount") as? String)
    require(decimal.matches(raw))
    val amount = BigDecimal(raw)
    if (details.optBoolean("disposableSeal")) require(amount.stripTrailingZeros().scale() <= 0)
    if (kind == "seal") {
        require(details.optBoolean("disposableSeal") && details.field("unit") == "seal" && raw == "1")
        require(move.getJSONObject("seal").field("action") in setOf("apply", "reseal"))
    } else {
        require(kind in stockActions && material == move.field("item"))
        require(listOf("target", "quantity", "place", "source", "condition", "usable", "identity", "checkedCondition",
            "person", "company", "visitor", "purpose", "due", "ink", "declaration", "missing", "label", "seal").all(move::isNull))
        require(!move.optBoolean("emergency") && !move.optBoolean("affiliation"))
    }
    val correction = kind == "adjust" || kind == "settle"
    val level = current.levels().singleOrNull { it.field("place") == place }
    if (correction || kind == "count") {
        require(stock.field("basis") == level?.field("last"))
        require(stock.field("expected") == (level?.field("balance") ?: "0"))
    } else require(stock.isNull("basis") && stock.isNull("expected"))
    if (correction) {
        require(!move.field("reason").isNullOrBlank() && !move.optBoolean("late"))
        require(stock.field("case") == level?.field("case"))
    } else require(stock.isNull("case"))
    require(when (kind) {
        "count" -> amount.signum() >= 0
        "adjust" -> amount.signum() != 0
        "settle" -> amount.signum() == 0 && !stock.isNull("case") && !stock.getString("expected").startsWith("-")
        else -> amount.signum() > 0
    })
    projection.put("stock", stock)
    applyStock(JSONObject(current.toString()), projection)
}

private fun applyStock(current: JSONObject, move: JSONObject) {
    val input = move.getJSONObject("stock")
    val id = move.getString("id")
    val kind = move.getString("kind")
    val levels = current.levels().associateBy { it.getString("place") }.toMutableMap()
    fun update(place: String, delta: BigDecimal) {
        val level = levels.getOrPut(place) { JSONObject().put("place", place) }
        val balance = BigDecimal(level.field("balance") ?: "0") + delta
        val text = balance.stripTrailingZeros().toPlainString()
        require(decimal.matches(text))
        level.put("balance", text).put("last", id)
        val at = if (move.isNull("occurred")) move.getLong("earliest") else move.getLong("occurred")
        val through = level.optLong("reviewedThrough")
        val review = kind in setOf("count", "adjust", "settle")
        if (review) {
            val end = if (move.isNull("occurred")) move.getLong("latest") else at
            level.put("reviewedThrough", maxOf(through, end)).put("review", id)
        } else if (at <= through && (move.optBoolean("late") || input.field("previous") != level.field("review"))) {
            level.put("stale", true)
            if (level.isNull("case")) level.put("case", id)
        }
        if (kind == "count") {
            level.put("counted", input.getString("amount")).put("expected", input.getString("expected"))
            level.put("stale", move.optBoolean("late"))
        }
        if (kind in setOf("adjust", "settle")) {
            for (key in listOf("counted", "expected", "stale")) level.remove(key)
            if (balance.signum() >= 0) level.remove("case")
        }
        if (level.isNull("case") && (balance.signum() < 0 || kind == "count" &&
                (move.optBoolean("late") || balance.compareTo(BigDecimal(input.getString("amount"))) != 0)))
            level.put("case", id)
    }
    val amount = BigDecimal(input.getString("amount"))
    update(input.getString("place"), when (kind) {
        "supply", "adjust" -> amount
        "count", "settle" -> BigDecimal.ZERO
        else -> -amount
    })
    input.field("destination")?.let { update(it, amount) }
    current.put("levels", JSONArray(levels.values.toList())).put("last", id)
}

// A refresh may already include an original whose response was lost.
// Never add an unlinked delta a second time to an authoritative snapshot.
internal fun projectStock(view: JSONObject, items: List<JSONObject>, pending: List<JSONObject>) {
    val groups = pending.groupBy { it.optJSONObject("stock")?.field("material") ?: it.field("stockBlocked") }
    val history = if (view.isNull("history")) mutableListOf() else view.rows("history").toMutableList()
    for (item in items) {
        val id = item.getString("id")
        val moves = groups[id]?.toMutableList() ?: continue
        item.put("pending", true)
        val current = item.getJSONObject("current")
        while (moves.isNotEmpty()) {
            val next = moves.singleOrNull { it.optJSONObject("stock")?.field("previous") == current.field("last") }
            if (next == null || next.isNull("stock") || next.optBoolean("unconfirmed")) {
                item.put("stockUncertain", true)
                break
            }
            moves.remove(next)
            applyStock(current, next)
            if (view.has("history")) {
                val input = next.getJSONObject("stock")
                val level = current.levels().single { it.field("place") == input.field("place") }
                history.add(0, JSONObject().put("id", next.getString("id")).put("kind", next.getString("kind"))
                    .put("input", input).put("balance", level.getString("balance"))
                    .put("stale", level.optBoolean("stale"))
                    .put("destinationBalance", input.field("destination")?.let { to ->
                        current.levels().single { it.field("place") == to }.getString("balance")
                    })
                    .put("at", next.opt("occurred") ?: next.getLong("earliest"))
                    .put("unit", item.getJSONObject("details").getString("unit")))
            }
        }
    }
    if (view.has("history")) view.put("history", JSONArray(history))
}
