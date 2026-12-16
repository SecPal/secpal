// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.format.DateTimeFormatterBuilder
import java.util.Base64

internal fun JSONObject.rows(key: String) = getJSONArray(key).let { values ->
    (0 until values.length()).map(values::getJSONObject)
}
internal fun JSONObject.field(key: String): String? = if (isNull(key)) null else getString(key)
internal fun JSONObject.ids(key: String): List<String>? = if (isNull(key)) null else getJSONArray(key).let { values ->
    List(values.length()) { requireNotNull(values.get(it) as? String) }
}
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
        .put("members", move.opt("members"))
    move.optJSONObject("stock")?.let { result.put("stockBlocked", it.getString("material")) }
    if (move.optString("kind") == "seal") result.put("kind", "seal")
    if (!move.isNull("seal")) result.put("sealUncertain", true)
    if (disposition == "withheld" || disposition == "clarification") {
        result.put("previous", move.opt("previous")).put("latest", move.opt("latest"))
    }
    return result
}

// A refreshed catalog may have split the set or attached a former standalone
// key. Never apply the old loan to its new owner or release the original keys.
private fun pendingByItem(items: List<JSONObject>, pending: List<JSONObject>): Map<String, List<JSONObject>> {
    val byId = items.associateBy { it.getString("id") }
    val result = mutableMapOf<String, MutableList<JSONObject>>()
    for (move in pending) {
        val id = move.getString("item")
        val item = byId[id]
        val members = move.ids("members")
        // Legacy individual projections have no revision. They remain valid
        // until a key has participated in a composition.
        if (item != null && item.isNull("containedIn") && item.ids("members") == members &&
            (move.optBoolean("unconfirmed") || move.field("revision") == item.field("revision") ||
                members == null && item.getJSONObject("current").isNull("assembledAt"))) {
            result.getOrPut(id) { mutableListOf() }.add(move)
            continue
        }
        val affected = (members.orEmpty() + id).map { byId[it]?.field("containedIn") ?: it }.toSet()
        val hidden = if (move.optBoolean("unconfirmed")) move else hiddenMovement(move, "")
        for (root in affected) result.getOrPut(root) { mutableListOf() }.add(hidden)
    }
    return result
}

private fun JSONObject.uncertain() {
    remove("historicalGapCase")
    put("status", "uncertain").put("usable", false)
    remove("place")
}

// Keep inspection evidence independent of the latest custody observation.
// Each timestamp parallels one sorted absent ID, plus an unnamed gap.
private fun JSONObject.inspect(move: JSONObject) {
    val inspection = move.field("inspection")
    if (inspection != "complete" && inspection != "incomplete") return
    val occurred = if (move.optBoolean("late")) move.getLong("occurred") else null
    val through = occurred ?: move.getLong("latest")
    var complete = if (isNull("completeFrom")) 0L else getLong("completeFrom")
    if (complete > through) return
    if (inspection == "complete") {
        complete = maxOf(complete, occurred ?: move.getLong("earliest"))
        put("completeFrom", complete)
    }
    val missing = sortedMapOf<String, Long>()
    val prior = ids("absent").orEmpty()
    val fallback = if (isNull("latest")) Long.MAX_VALUE else getLong("latest")
    var unknown = when {
        !isNull("unknownThrough") -> getLong("unknownThrough")
        optBoolean("incomplete") && prior.isEmpty() -> fallback
        else -> 0L
    }
    val times = if (isNull("absentThrough")) null else getJSONArray("absentThrough")
    for ((index, id) in prior.withIndex()) {
        val last = times?.get(index)?.toString()?.toLong() ?: fallback
        if (last >= complete) missing[id] = last
    }
    if (inspection == "incomplete") {
        val observed = move.ids("absent").orEmpty()
        if (observed.isEmpty()) unknown = maxOf(unknown, through)
        for (id in observed) missing[id] = maxOf(missing[id] ?: 0L, through)
    }
    if (unknown > 0 && unknown >= complete) put("unknownThrough", unknown) else remove("unknownThrough")
    val incomplete = !isNull("unknownThrough") || missing.isNotEmpty()
    put("incomplete", incomplete)
    if (incomplete) {
        put("absent", JSONArray().apply { missing.keys.forEach { put(it) } })
        put("absentThrough", JSONArray().apply { missing.values.forEach { put(it) } })
        if (isNull("case")) put("case", move.getString("id"))
    } else {
        remove("absent")
        remove("absentThrough")
    }
}

// Called only on a fresh copy. The bridge never receives a predecessor's original or proof.
internal fun projectEquipment(view: JSONObject, groups: List<JSONObject>) {
    val pending = groups.flatMap { it.movementLines() }
    if (!view.allows(42)) view.put("parties", JSONArray())
    val items = view.rows("items")
    if (!view.allows(49)) view.remove("history")
    projectStock(view, items, pending)
    projectSeals(view, items, pending)
    val movesByItem = pendingByItem(items, pending.filter { it.optString("kind") != "seal" && it.optString("kind") !in stockActions && it.isNull("stockBlocked") })
    for (item in items) {
        if (!view.allows(42)) item.put("rules", JSONObject().put("mode", "closed").put("allowed", JSONArray()))
        val moves = movesByItem[item.getString("id")]?.toMutableList() ?: continue
        val state = item.getJSONObject("current")
        moves.removeAll { move ->
            move.optBoolean("unconfirmed") && !move.isNull("latest") &&
                state.getString("status") == "stored" && !state.isNull("earliest") &&
                state.getLong("earliest") > move.getLong("latest") &&
                (state.field("last") != move.field("previous") ||
                    !state.isNull("assembledAt") && state.getLong("assembledAt") > move.getLong("latest"))
        }
        if (moves.any { it.optBoolean("unconfirmed") }) {
            item.put("pending", true)
            state.uncertain()
            continue
        }
        while (moves.isNotEmpty()) {
            // History-only observations share the current predecessor with a
            // subsequent real intake. They must never advance that predecessor.
            val previous = state.field("last")
            moves.removeAll { move ->
                val earlier = (move.field("previous") == previous || !move.isNull("inspection")) &&
                    order(state, move) == Order.EARLIER_INTAKE
                if (earlier && !move.isNull("inspection")) {
                    val hadCase = !state.isNull("case")
                    state.inspect(move)
                    if (!hadCase && state.optBoolean("incomplete")) state.put("historicalGapCase", true)
                    if (state.optBoolean("historicalGapCase") && !state.optBoolean("incomplete")) {
                        state.remove("historicalGapCase")
                        state.remove("case")
                    }
                    item.put("pending", true)
                }
                earlier
            }
            if (moves.isEmpty()) break
            val next = moves.singleOrNull { it.field("previous") == previous }
            item.put("pending", true)
            if (next == null || order(state, next) != Order.NEXT) {
                state.uncertain()
                break
            }
            moves.remove(next)
            val id = next.getString("id")
            val occurred = next.opt("occurred")
            state.inspect(next)
            state.remove("historicalGapCase")
            state.put("last", id).put("earliest", occurred ?: next.getLong("earliest"))
                .put("latest", occurred ?: next.getLong("latest"))
            when (next.getString("kind")) {
                "issue", "discrepancy" -> {
                    state.put("status", "issued").put("loan", id).put("due", next.opt("due"))
                    state.put("personal", next.opt("personal"))
                    state.remove("place")
                    item.put("recipient", next.opt("recipient"))
                    if (!next.isNull("usedApproval")) state.put("usedApproval", next.getString("usedApproval"))
                }
                "retire" -> {
                    state.put("status", "retired").put("usable", false)
                    state.remove("place")
                }
                "verify", "found", "return", "inspect", "transfer", "receive" -> {
                    state.put("status", "stored").put("place", next.getString("place"))
                    state.remove("loan")
                    state.remove("personal")
                    state.remove("due")
                    item.remove("recipient")
                    if (state.isNull("case") && (next.getString("kind") == "found" ||
                        state.optBoolean("incomplete") || next.optBoolean("countMismatch")))
                        state.put("case", id)
                }
                else -> state.uncertain()
            }
            if (!next.isNull("checkedCondition")) state.put("condition", next.getString("checkedCondition"))
            else if (!next.isNull("condition")) state.put("condition", next.getString("condition"))
            if (!next.isNull("usable")) state.put("usable", next.getBoolean("usable"))
            if (state.optString("condition") !in setOf("good", "damaged")) state.put("usable", false)
        }
    }
    val sets = items.filter { !it.isNull("members") }.associateBy { it.getString("id") }
    val absent = sets.mapValues { it.value.getJSONObject("current").ids("absent").orEmpty().toHashSet() }
    for (key in items) {
        val parent = sets[key.field("containedIn")] ?: continue
        val missing = key.getString("id") in absent.getValue(parent.getString("id"))
        key.getJSONObject("current").put("status", if (missing) "missing" else "contained").put("usable", false)
            .remove("place")
        if (parent.optBoolean("pending")) key.put("pending", true)
    }
}

// Each movement line covers exactly one unit. Individual labels cannot
// identify a set, and neither a missing key nor a contained one moves alone.
private fun memberRules(items: List<JSONObject>, item: JSONObject, move: JSONObject): List<JSONObject> {
    val id = item.getString("id")
    require(item.isNull("containedIn") && items.none { id in it.ids("members").orEmpty() })
    val members = item.ids("members")
    require((item.getJSONObject("details").optString("kind") == "keyset") == (members != null))
    require(move.ids("members") == members)
    if (members == null || move.getString("kind") !in setOf("verify", "found", "return", "inspect", "transfer", "receive")) {
        require(move.isNull("inspection") && move.isNull("absent"))
    } else {
        when (move.field("inspection")) {
            "unchecked", "complete" -> require(move.isNull("absent"))
            "incomplete" -> {
                val absent = move.ids("absent").orEmpty()
                require(absent.distinct().size == absent.size && members.toHashSet().containsAll(absent))
                require(!move.field("reason").isNullOrBlank())
            }
            else -> throw IllegalArgumentException("Invalid inspection")
        }
    }
    if (members == null) return emptyList()
    val keys = items.filter { it.field("containedIn") == id }
    require(members.zipWithNext().all { (left, right) -> left < right })
    require(keys.map { it.getString("id") }.sorted() == members)
    return keys.map {
        require(it.getJSONObject("details").getString("kind") == "key" && it.isNull("members"))
        it.getJSONObject("rules")
    }
}

internal fun JSONObject.movementLines(): List<JSONObject> =
    if (isNull("additional")) listOf(this) else listOf(this) + rows("additional")

// A fresh copy of the pending file is used for each session. A successor
// can take back a loan without seeing the previous employee's recipient.
internal fun pendingMovements(item: JSONObject, lines: List<JSONObject>, visible: Boolean, member: String): List<JSONObject> {
    val unresolved = item.ids("unresolved")?.toSet()
    if (visible && unresolved == null) {
        if (item.getString("membership") != member) lines.forEach { it.remove("recipient") }
        return listOf(lines.first())
    }
    return lines.filter { unresolved == null || it.getString("id") in unresolved }
        .map { hiddenMovement(it, item.optString("state")) }
}

// A group remains one encrypted original until all of its lines have
// terminal receipts. The server may resolve them independently on retry.
internal fun withheldLines(movement: JSONObject, receipt: JSONObject): List<String> {
    val lines = movement.movementLines()
    val outcomes = receipt.rows("outcomes")
    val expected = lines.map { it.getString("id") }
    val byId = outcomes.associate { it.getString("id") to it.getString("state") }
    require(outcomes.size == lines.size && byId.keys == expected.toSet())
    val priority = listOf("withheld", "declined", "purged", "accepted")
    require(byId.values.all { it in priority })
    require(receipt.field("state") == priority.first { it in byId.values })
    return expected.filter { byId[it] == "withheld" }
}

// Validate a single receipt against the effective rules of every unit and
// every member. No line enters the outbox until the whole operation is valid.
internal fun checkMovement(view: JSONObject, move: JSONObject, at: OfflineCaptureWindow): JSONObject {
    val lines = move.movementLines()
    val signed = !move.isNull("ink")
    val personal = move.optBoolean("personal")
    if (personal || !move.isNull("additional")) require(!view.getJSONObject("policy").isNull("checks"))
    if (!move.isNull("additional")) {
        require(lines.size > 1 && move.field("kind") in setOf("issue", "return"))
        require(lines.map { it.getString("id") }.distinct().size == lines.size)
        val units = mutableSetOf<String>()
        for (line in lines) {
            require(units.add(line.getString("item")) && line.ids("members").orEmpty().all(units::add))
            require(!line.optBoolean("late") && line.isNull("occurred"))
            require(listOf("kind", "person", "company", "visitor", "policy").all { line.field(it) == move.field(it) })
            require(line.optBoolean("personal") == personal && line.optBoolean("affiliation") == move.optBoolean("affiliation"))
            if (line !== move) require(line.isNull("additional") && line.isNull("ink") && line.isNull("declaration"))
        }
    }
    val statements = mutableListOf<String>()
    var acceptsInk = false
    val projections = lines.map { line ->
        require(!line.has("personal") || line.opt("personal") is Boolean)
        require(!personal || line.getString("kind") == "issue")
        checkLine(view, line, at, signed) { statement, allowed ->
            acceptsInk = acceptsInk || allowed
            statements.add(statement)
        }
    }
    if (signed) {
        require(acceptsInk && statements.size == lines.size && move.field("declaration") == statements.joinToString("\n"))
        val ink = Base64.getDecoder().decode(move.getString("ink"))
        require(ink.size == 5120 && ink.sumOf { it.countOneBits() } in 16..40959)
    } else require(move.isNull("declaration"))
    val first = projections.first()
    if (projections.size > 1) first.put("additional", JSONArray(projections.drop(1)))
    return first
}

private fun checkLine(
    view: JSONObject, move: JSONObject, at: OfflineCaptureWindow, signed: Boolean,
    statement: (String, Boolean) -> Unit,
): JSONObject {
    val action = move.getString("kind")
    val bit = when (action) {
        "issue", "consume", "relocate", "transfer" -> 42
        "return", "supply", "receive" -> 43
        "adjust", "settle", "retire" -> 48
        "count", "inspect" -> 44
        "verify", "found", "observe", "discrepancy" -> 44
        "seal" -> when (move.optJSONObject("seal")?.field("action")) {
            "apply", "open", "reseal" -> 42
            "check", "unauthorized" -> 44
            else -> throw IllegalArgumentException("Online action")
        }
        else -> error("Online action")
    }
    require(view.allows(41) && view.allows(bit) && move.opt("confirmed") == true)
    require(move.isNull("target"))
    require(move.field("missing") in setOf(null, "refused", "cancelled", "unavailable"))
    require(move.field("condition") in setOf(null, "good", "damaged", "unchecked", "defective"))
    if (action in setOf("issue", "discrepancy", "observe")) {
        require(move.isNull("place") && move.isNull("condition") && move.isNull("usable"))
    }
    for ((field, max) in listOf("purpose" to 160, "reason" to 250, "visitor" to 100)) {
        if (move.isNull(field)) continue
        val text = requireNotNull(move.opt(field) as? String)
        require(text.length in 1..max && text == text.trim() && text.none(Char::isISOControl))
    }
    val items = view.rows("items")
    val item = items.single { it.getString("id") == move.getString("item") }
    require(action == "seal" || item.getJSONObject("details").field("kind") != "place")
    val members = if (action == "seal") emptyList() else memberRules(items, item, move)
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
    if (!state.isNull("assembledAt")) {
        val first = if (move.isNull("occurred")) at.earliestEpochMillis else move.getLong("occurred")
        require(first >= state.getLong("assembledAt"))
    }
    if (action in setOf("discrepancy", "observe") || move.optBoolean("late"))
        require(move.getString("reason").isNotBlank())
    val projection = JSONObject().put("earliest", at.earliestEpochMillis).put("latest", at.latestEpochMillis)
    for (field in listOf("id", "item", "previous", "kind", "condition", "usable", "place", "due", "late", "occurred",
        "revision", "members", "inspection", "absent", "checkedCondition"))
        if (!move.isNull(field)) projection.put(field, move.get(field))
    if (action in setOf("transfer", "inspect", "receive", "retire")) require(view.optBoolean("stockEnabled"))
    if (action in setOf("transfer", "inspect", "retire")) {
        require(state.field("status") == "stored" && state.isNull("loan"))
        require(move.field("source") == state.field("place") && !move.isNull("source"))
        require(view.rows("places").any { it.field("id") == move.field("source") })
        require(action == "inspect" || !state.optBoolean("incomplete"))
        require((action == "inspect") == (move.field("place") == move.field("source")))
        if (action == "retire") require(listOf("condition", "usable", "place").all(move::isNull))
    } else require(move.isNull("source"))
    if (action in setOf("transfer", "retire")) require(move.field("inspection") != "incomplete")
    if (action in stockActions || !move.isNull("stock")) checkStock(view, move, projection)
    if (action in stockActions) return projection
    require(item.getJSONObject("details").field("kind") != "material")
    checkInspections(view, item, move, projection, at)
    if (action == "seal") return projection
    if (action !in setOf("issue", "discrepancy")) {
        require(listOf("person", "company", "visitor", "ink", "declaration", "purpose", "due", "missing").all(move::isNull))
        require(!move.optBoolean("affiliation") && !move.optBoolean("emergency"))
        if (action !in setOf("observe", "retire")) require(view.rows("places").any { it.getString("id") == move.field("place") })
        if (action == "return") require(!state.isNull("loan"))
        if (action == "receive") require(state.field("status") in setOf("unchecked", "retired"))
        if (action == "verify") require(state.getString("status") == "unchecked")
        return projection
    }
    val rule = item.getJSONObject("rules")
    val person = move.field("person")
    val company = move.field("company")
    val parties = view.rows("parties")
    if (move.optBoolean("personal")) {
        require(company == null && person != null && parties.any { it.field("id") == person && it.field("kind") == "employee" })
        projection.put("personal", true)
    }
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
    fun permits(r: JSONObject) = r.getString("mode") == "any" ||
        r.getString("mode") == "listed" && r.rows("allowed").any(::eligible)
    val exception = if (move.optBoolean("emergency")) rule.getJSONObject("emergency") else null
    if (action == "issue") {
        require(!recipient.isNullOrBlank() && state.getString("status") == "stored" && state.optBoolean("usable"))
        require(!state.optBoolean("incomplete") && state.ids("absent").isNullOrEmpty())
        require(members.all(::permits))
        for (r in members + rule) {
            require(!r.optBoolean("purpose") || !move.field("purpose").isNullOrBlank())
            require(!r.optBoolean("deadline") || !move.isNull("due"))
        }
        if (exception != null) {
            require(eligible(exception.getJSONObject("recipient")))
            if (exception.getString("mode") == "once") {
                val approval = exception.getString("approval")
                require(approval != state.field("usedApproval"))
                projection.put("usedApproval", approval)
            }
        } else require(permits(rule))
    }
    val due = if (move.isNull("due")) null else move.getLong("due")
    require(due == null || due > at.latestEpochMillis && due <= 253402300799999L)
    val standard = view.getJSONObject("policy").getString("receipt")
    val proofs = members.map { it.field("receipt") ?: standard } + (exception?.field("receipt") ?: rule.field("receipt") ?: standard)
    require(action != "issue" || "passkey" !in proofs)
    if (signed) {
        require(!recipient.isNullOrBlank() && move.isNull("missing"))
        val until = due?.let { DateTimeFormatterBuilder().appendInstant(3).toFormatter().format(Instant.ofEpochMilli(it)) } ?: "–"
        val title = item.getJSONObject("details").getString("name")
        val scope = item.ids("members")?.let {
            " Satzumfang: ${if (it.isEmpty()) "ohne Einzelregistrierung" else it.joinToString(", ")}."
        }.orEmpty()
        val text = "Ich bestätige den Empfang von $title (${item.getString("id")}) als $recipient. " +
            "Zweck: ${move.field("purpose") ?: "–"}. Rückgabe (UTC): $until. " +
            "Ausnahme: ${exception?.getString("reason") ?: "–"}. Vorgang: ${move.getString("id")}.$scope"
        statement(if (move.optBoolean("personal")) "$text Persönliche Überlassung." else text, proofs.any { it != "none" })
    } else require(action != "issue" || "required" !in proofs)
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
