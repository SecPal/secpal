// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.HexFormat

private val discrepancies = setOf("broken", "missing", "mismatch", "unauthorized")
private val intactPossible = setOf("intact", "unchecked")
private val checks = listOf("quantity", "identity", "checkedCondition")

private fun JSONObject.numberText(key: String): String {
    val value = requireNotNull(opt(key) as? String)
    require(value.length in 1..100 && value == value.trim() && value.none(Char::isISOControl))
    return value
}

// Keep raw media in the signed original only. Use the same scoped comparison
// as camera and reader mode, including Android byte order and leading zeroes.
private fun JSONObject.mediumDigest(site: String): String {
    val kind = getString("kind")
    val value = requireNotNull(opt("value") as? String)
    require(value.isNotBlank() && value.length <= 256 && value.none(Char::isISOControl))
    when (kind) {
        "qr" -> Unit
        "barcode" -> require(value.all { it in ' '..'~' })
        "ean8", "ean13" -> require(value.length == kind.drop(3).toInt() && value.all { it in '0'..'9' })
        "nfc" -> {
            require(value.all { it in 'A'..'F' || it in '0'..'9' })
            return equipmentTagDigest(site, HexFormat.of().parseHex(value))
        }
        else -> throw IllegalArgumentException("Invalid seal medium")
    }
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
        .digest("$site/$kind/$value".toByteArray(Charsets.UTF_8)))
}

internal fun checkInspections(
    view: JSONObject, item: JSONObject, move: JSONObject, projection: JSONObject, at: OfflineCaptureWindow,
) {
    val kind = move.getString("kind")
    val standalone = kind == "seal"
    val policy = view.getJSONObject("policy")
    val required = if (standalone) emptyList() else policy.ids("checks").orEmpty()
    val current = item.optJSONObject("seal")
    require(current?.field("last") != move.getString("id"))
    val reason = !move.field("reason").isNullOrBlank()
    if (!standalone && kind !in setOf("issue", "return", "verify", "found", "inspect", "transfer", "receive")) {
        require(move.isNull("seal") && checks.all(move::isNull))
        return
    }
    if (standalone) {
        move.field("reason")?.let { require(it.length in 1..250 && it == it.trim() && it.none(Char::isISOControl)) }
        require((checks + listOf("place", "condition", "usable", "members", "inspection", "absent", "target",
            "person", "company", "visitor", "ink", "declaration", "purpose", "due", "missing")).all(move::isNull))
        require(!move.optBoolean("emergency") && !move.optBoolean("affiliation"))
    }
    if (kind == "issue") {
        require(!item.optBoolean("sealUncertain") && move.field("checkedCondition") != "defective")
        require(current == null || current.isNull("case") && current.field("status") in intactPossible)
    }
    if ("quantity" in required || !move.isNull("quantity")) {
        val quantity = move.opt("quantity")
        require(quantity is Int && quantity in 0..1_000_000)
        val count = item.ids("members").orEmpty().size.coerceAtLeast(1)
        if (quantity != count) {
            require(kind != "issue" && reason)
            projection.put("countMismatch", true)
        }
    }
    if ("identity" in required || !move.isNull("identity")) require(move.opt("identity") == true)
    if ("condition" in required || !move.isNull("checkedCondition")) {
        val condition = move.field("checkedCondition")
        require(condition in setOf("good", "damaged", "defective"))
        require(move.isNull("condition") || move.getString("condition") == condition)
    }
    val sealRequired = "number" in required || "integrity" in required
    if (move.isNull("seal")) {
        require(!standalone && (!sealRequired || current == null && !item.optBoolean("sealUncertain")))
        return
    }
    require(!policy.isNull("checks") && !item.optBoolean("sealUncertain"))
    val input = move.getJSONObject("seal")
    val action = input.getString("action")
    require(standalone || action == "check")
    require(!move.optBoolean("late") || action == "check")
    require((action == "apply") == (current == null))
    require(input.field("assignment") == current?.field("id") && input.field("previous") == current?.field("last"))
    require(input.field("expected") == current?.field("number"))
    val through = if (move.optBoolean("late")) move.getLong("occurred") else at.latestEpochMillis
    val historical = current != null && through < current.getLong("latest")
    if (current != null) {
        require(!historical || action == "check")
        val first = if (move.optBoolean("late")) move.getLong("occurred") else at.earliestEpochMillis
        require(first >= current.getLong("starts"))
    }

    val change = JSONObject().put("assignment", current?.getString("id"))
        .put("previous", current?.getString("last"))
    if (action != "check") require(input.isNull("status") && input.isNull("observed"))
    if (action !in setOf("apply", "reseal")) {
        require(input.isNull("number") && input.isNull("medium") && input.isNull("nfcDigest") &&
            !input.optBoolean("identify"))
    }
    when (action) {
        "apply", "reseal" -> {
            val number = input.numberText("number")
            require(number != current?.field("number"))
            change.put("number", number)
            val medium = if (input.isNull("medium")) null else input.getJSONObject("medium")
            if (medium != null || !input.isNull("nfcDigest")) {
                val site = requireNotNull(view.field("labelScope"))
                require(site.isNotBlank())
                val digest = if (medium != null) {
                    require(input.isNull("nfcDigest"))
                    medium.mediumDigest(site)
                } else {
                    // Reader mode returns the site-bound comparison value only.
                    val read = requireNotNull(input.opt("nfcDigest") as? String)
                    require(read.length == 64 && read.all { it in '0'..'9' || it in 'a'..'f' })
                    read
                }
                require(view.rows("labels").none { it.field("digest") == digest })
                require(view.rows("items").none { it.optJSONObject("seal")?.field("digest") == digest })
                change.put("kind", medium?.getString("kind") ?: "nfc").put("digest", digest)
            }
            if (input.optBoolean("identify")) {
                require(!change.isNull("digest"))
                change.put("label", move.getString("id"))
            }
        }
        "check" -> {
            val status = input.field("status")
            require(status in setOf("intact", "broken", "missing", "mismatch", "unchecked"))
            require(status != "intact" || historical || current?.field("status") in intactPossible)
            require("integrity" !in required || status != "unchecked")
            if (status in discrepancies) require(reason && kind != "issue")
            if (status == "missing") require(input.isNull("observed"))
            else if (status == "mismatch" || "number" in required || !input.isNull("observed")) {
                require((input.numberText("observed") != current?.field("number")) == (status == "mismatch"))
            }
            change.put("status", status)
        }
        "open", "unauthorized" -> {
            require(reason && (action != "open" || current?.field("status") in intactPossible))
            change.put("status", if (action == "open") "opened" else "unauthorized")
        }
        else -> throw IllegalArgumentException("Online action")
    }
    if (!historical && current?.field("label") != null && change.field("status") !in intactPossible) {
        require(through > current.getLong("starts"))
    }
    projection.put("seal", change)
}

// Custody and seal predecessors are independent. Never turn opening a
// container into a change to its contents or a handover of the container.
internal fun projectSeals(view: JSONObject, items: List<JSONObject>, pending: List<JSONObject>) {
    val changes = pending.filter { !it.isNull("seal") || it.optBoolean("sealUncertain") }
        .groupBy { it.getString("item") }
    if (changes.isEmpty()) return
    val labels = if (view.isNull("labels")) mutableListOf() else view.rows("labels").toMutableList()
    for (item in items) {
        val id = item.getString("id")
        val moves = changes[id]?.toMutableList() ?: continue
        var seal = item.optJSONObject("seal")
        // A confirmed new assignment can supersede an earlier held observation.
        // An interrupted upload has no disposition and must remain protected.
        val starts = seal?.getLong("starts")
        if (starts != null) moves.removeAll {
            it.optBoolean("sealUncertain") && !it.isNull("latest") && it.getLong("latest") < starts
        }
        if (moves.isEmpty()) continue
        item.put("pending", true)
        fun retire(end: Long) {
            val label = seal?.field("label") ?: return
            labels.singleOrNull { it.field("id") == label }?.put("ends", end)
            seal?.remove("label")
        }
        while (moves.isNotEmpty()) {
            val previous = seal?.field("last")
            val candidates = moves.filter {
                val change = it.optJSONObject("seal")
                change != null && it.field("revision") == item.field("revision") &&
                    change.field("assignment") == seal?.field("id") && change.field("previous") == previous
            }
            if (candidates.isEmpty()) break
            // A historical inspection shares a predecessor but cannot advance it.
            val through = seal?.getLong("latest")
            if (through != null) {
                val historical = candidates.filter { it.optBoolean("late") && it.getLong("occurred") < through }
                if (moves.removeAll(historical)) continue
            }
            val move = candidates.singleOrNull() ?: break
            val event = move.getString("id")
            val change = move.getJSONObject("seal")
            val latest = if (move.optBoolean("late")) move.getLong("occurred") else move.getLong("latest")
            if (!change.isNull("number")) {
                val digest = change.field("digest")
                if (digest != null && (labels.any { it.field("digest") == digest } ||
                    items.any { it.optJSONObject("seal")?.field("digest") == digest })) break
                retire(latest)
                seal = JSONObject().put("id", event).put("number", change.getString("number"))
                    .put("status", "unchecked").put("starts", latest)
                    .put("kind", change.field("kind")).put("digest", digest)
                if (!change.isNull("label")) {
                    labels.add(JSONObject().put("id", event).put("item", id).put("starts", latest)
                        .put("kind", change.getString("kind")).put("digest", digest))
                    seal.put("label", event)
                }
                item.put("seal", seal)
            } else {
                val current = seal ?: break
                val status = change.getString("status")
                if (status !in intactPossible) retire(latest)
                if (status in discrepancies && current.isNull("case")) current.put("case", event)
                if (status != "unchecked") current.put("status", status)
            }
            seal.put("last", event).put("latest", latest)
            moves.remove(move)
        }
        if (moves.isNotEmpty()) {
            // Hidden evidence or competing assignments cannot supply a usable scan.
            labels.removeAll { it.field("id") == seal?.field("label") }
            item.remove("seal")
            item.put("sealUncertain", true)
        }
    }
    view.put("labels", JSONArray().apply { labels.forEach { put(it) } })
}
