// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.HexFormat
import java.util.UUID

// Index only identifiers from authenticated outbox records. A check can
// point to one line in a signed group. Only the complete group can travel.
internal class DutyTransfers(private val endpoint: UUID) {
    private data class Line(val scope: List<String>, val id: String)
    private val owners = mutableMapOf<Line, UUID>()
    private val dependencies = mutableMapOf<UUID, List<Line>>()
    private val roots = mutableSetOf<UUID>()

    fun include(id: UUID, item: JSONObject) {
        if (item.optString("state", "pending") != "pending" || item.has("dutyReceipt") ||
            item.has("amendment") || item.optBoolean("confidential")) return
        val duty = item.optJSONObject("duty")
        val movement = item.optJSONObject("movement")
        if (duty == null && movement == null) return
        if (item.field("endpoint") != endpoint.toString()) return
        if (duty != null) roots.add(id)
        val scope = listOf("installation", "tenant", "site").map { item.getString(it) }
        if (movement != null) {
            val lines = movement.movementLines()
            check(lines.first().getString("id") == id.toString())
            for (line in lines) check(owners.put(Line(scope, line.getString("id")), id) == null)
            if (!item.isNull("dutyRevision")) roots.add(id)
            dependencies[id] = (item.ids("movementAfter") ?: listOfNotNull(item.field("matterAfter"), item.field("sealAfter"))).map { Line(scope, it) }
        } else if (duty != null && !duty.isNull("checks")) {
            // A linked local booking has journal=entry. A server booking
            // has no pending posting and must never select a local record.
            dependencies[id] = duty.rows("checks").filter { it.field("journal") == "entry" }
                .mapNotNull { it.field("movement") }.map { Line(scope, it) }
        }
    }

    fun selected(incomplete: Boolean = false): Map<UUID, List<UUID>> {
        val result = mutableMapOf<UUID, List<UUID>>()
        val pending = ArrayDeque(roots)
        while (pending.isNotEmpty()) {
            val id = pending.removeFirst()
            if (id in result) continue
            val parents = dependencies[id].orEmpty().mapNotNull { owners[it] }.distinct()
            result[id] = parents
            pending.addAll(parents)
        }
        if (incomplete) {
            // An unreadable group can own a referenced secondary line. A
            // missing owner is only evidence of prior delivery after a full scan.
            for (id in causalOrder(result.keys.toList(), result)) {
                if (dependencies[id].orEmpty().any { owners[it] !in result }) result.remove(id)
            }
        }
        return result
    }
}

private fun digest(bytes: ByteArray) = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

// Bind only visible lines. The digest covers the sealed payload of the
// complete batch without copying recipient, notes, signature or user details.
internal fun dutySources(lines: List<JSONObject>, payload: ByteArray): List<JSONObject> {
    val hash = digest(payload)
    return lines.map { line ->
        val stock = line.optJSONObject("stock")
        val seal = line.optJSONObject("seal")
        JSONObject().put("id", line.getString("id")).put("item", line.getString("item"))
            .put("kind", line.getString("kind")).put("previous", line.field("previous"))
            .put("material", stock?.field("material")).put("stockPrevious", stock?.field("previous"))
            .put("amount", stock?.field("amount")).put("from", stock?.field("place")).put("destination", stock?.field("destination"))
            .put("seal", seal != null).put("sealPrevious", seal?.field("previous")).put("digest", hash)
    }
}

internal class DutyStockSnapshot(val base: JSONObject, view: JSONObject, references: List<JSONObject>) {
    private val changes = mutableListOf<JSONObject>()
    private val sources = mutableListOf<JSONObject>()
    val effective: JSONObject
    val revision: String
    val size: Int

    init {
        val catalog = base.rows("units").groupBy { it.getString("item") }
        val items = view.rows("items").associateBy { it.getString("id") }
        val units = JSONArray()
        for ((id, rows) in catalog) {
            val item = items.getValue(id)
            val state = item.getJSONObject("current")
            val first = rows.first()
            val kind = first.getString("kind")
            val parent = first.field("parent") ?: id
            val lines = references.filter { if (kind == "material") it.field("material") == id else it.field("item") == parent }
            val pending = item.optBoolean("pending")
            if (!pending) {
                for (row in rows) if (row.field("status") != "retired") units.put(row)
                continue
            }
            sources.addAll(lines)
            fun include(row: JSONObject) {
                if (lines.isEmpty() || item.optBoolean("stockUncertain") || item.optBoolean("sealUncertain") ||
                    state.field("status") == "uncertain") row.put("unresolved", true)
                changes.add(row.put("pending", true).put("uncertain", true))
                units.put(row)
            }
            if (kind == "material") {
                val levels = if (state.isNull("levels")) emptyList() else state.rows("levels")
                val byPlace = levels.associateBy { it.getString("place") }
                val prepared = rows.associateBy { it.getString("place") }
                val affectedPlaces = lines.flatMap { listOfNotNull(it.field("from"), it.field("destination")) }.toSet()
                for (place in prepared.keys + (byPlace.keys + affectedPlaces).sorted()) {
                    val original = prepared[place]
                    val level = byPlace[place]
                    if (place in affectedPlaces) {
                        include(JSONObject((original ?: first).toString()).put("place", place)
                            .put("balance", level?.getString("balance") ?: original?.field("balance") ?: "0").put("last", level?.field("last"))
                            .put("case", level?.field("case")))
                    } else if (original != null) {
                        if (lines.isEmpty() || item.optBoolean("stockUncertain")) include(JSONObject(original.toString()))
                        else units.put(original)
                    }
                }
            } else {
                val changed = JSONObject(first.toString())
                if (lines.isNotEmpty()) {
                    val seal = item.optJSONObject("seal")
                    val status = when {
                        kind == "place" -> "place"
                        state.getString("status") == "issued" && state.optBoolean("personal") -> "personal"
                        else -> state.getString("status")
                    }
                    val place = when (status) {
                        "place" -> id
                        "stored" -> state.field("place")
                        else -> null
                    }
                    changed.put("status", status).put("place", place).put("last", state.field("last"))
                        .put("condition", state.getString("condition")).put("usable", state.getBoolean("usable"))
                        .put("case", state.field("case")).put("incomplete", state.optBoolean("incomplete"))
                        .put("seal", seal?.field("number")).put("integrity", seal?.field("status"))
                        .put("sealCase", seal?.field("case")).put("sealVersion", seal?.field("last"))
                }
                include(changed)
            }
        }
        effective = JSONObject(base.toString()).put("units", units)
        val evidence = JSONObject().put("stock", base)
        attach(evidence)
        revision = digest(evidence.toString().toByteArray())
        size = evidence.toString().toByteArray().size
    }

    fun attach(duty: JSONObject) {
        duty.put("stock", base)
        if (changes.isNotEmpty()) duty.put("changes", JSONArray(changes))
        if (sources.isNotEmpty()) duty.put("movements", JSONArray(sources.distinctBy { it.field("id") }.sortedBy { it.getString("id") }))
    }

    private fun bookings(book: String?): List<JSONObject> = if (effective.isNull("bookings")) emptyList()
        else effective.rows("bookings").filter { booking ->
            booking.field("book") == book && effective.rows("units").any { unit ->
                unit.field("item") == booking.field("item") && !unit.optBoolean("pending") && !unit.optBoolean("uncertain") &&
                    booking.getString("movement") in listOf(unit.field("last"), unit.field("sealVersion"))
            }
        }

    private fun localMovements(book: String?): List<JSONObject> {
        if (book == null || book != base.field("journalBook")) return emptyList()
        val rows = effective.rows("units")
        return sources.distinctBy { it.getString("id") }.filter { source ->
            val id = source.getString("id")
            rows.any { row ->
                row.optBoolean("pending") && !row.optBoolean("unresolved") && row.isNull("parent") &&
                    id in listOf(row.field("last"), row.field("sealVersion")) &&
                    if (row.field("kind") == "material") source.field("material") == row.field("item") &&
                        row.field("place") in listOf(source.field("from"), source.field("destination"))
                    else source.field("item") == row.field("item")
            }
        }
    }

    fun validateBookings(statement: JSONObject) {
        if (statement.isNull("checks")) return
        val ids = bookings(statement.field("book")).map { it.getString("movement") }.toSet()
        val local = localMovements(statement.field("book")).map { it.getString("id") }.toSet()
        require(statement.rows("checks").all { check ->
            val movement = check.field("movement") ?: return@all true
            if (check.isNull("journal")) movement in ids else check.field("journal") == "entry" && movement in local
        })
    }

    fun show(projection: JSONObject, grant: JSONObject) {
        projection.put("stockRevision", revision)
        for (area in projection.rows("areas")) {
            if (area.isNull("revision")) continue
            val prepared = grant.rows("duty").single { it.field("book") == area.field("book") }
            if (prepared.toString().toByteArray().size + size > 32000) {
                area.remove("revision")
                val old = area.getJSONObject("brief")
                area.put("brief", JSONObject().put("book", old.field("book")))
            } else {
                val stock = JSONObject(effective.toString())
                val local = localMovements(area.field("book"))
                if (local.isEmpty()) stock.remove("journalBook")
                else stock.put("movements", JSONArray(local.map { line ->
                    JSONObject().apply {
                        for (key in listOf("id", "item", "material", "kind", "from", "destination", "amount")) put(key, line.field(key))
                    }
                }))
                val links = bookings(area.field("book"))
                if (links.isEmpty()) stock.remove("bookings") else stock.put("bookings", JSONArray(links))
                area.getJSONObject("brief").put("stock", stock)
            }
        }
    }

    fun readings(statement: JSONObject): JSONArray? {
        if (statement.isNull("readings")) return null
        val available = effective.rows("units").associateBy { it.field("item") to it.field("place") }.toMutableMap()
        val places = effective.rows("places").map { it.getString("id") }
        val result = JSONArray()
        for (r in statement.rows("readings")) {
            val item = r.getString("item")
            val place = r.field("place")
            val unit = requireNotNull(available.remove(item to place))
            val material = unit.field("kind") == "material"
            val identity = r.field("identity")
            require(identity in listOf(null, "seen", "missing", "different"))
            if (identity != null) require(!material && unit.field("kind") != "place")
            require((identity == "different") == !r.isNull("other"))
            r.field("found")?.let { require(identity in listOf("seen", "different") && it in places) }
            require(r.field("access") in listOf(null, "yes", "limited", "no"))
            require(r.field("condition") in listOf(null, "good", "damaged", "defective"))
            require(r.field("function") in listOf(null, "working", "failed"))
            require(r.field("usability") in listOf(null, "yes", "no"))
            require(r.field("integrity") in listOf(null, "missing", "broken", "intact"))
            if (r.field("integrity") == "missing") require(r.isNull("number"))
            for (field in listOf("other", "number", "note")) r.field(field)?.let {
                require(it.length <= (if (field == "note") 500 else 120) && '\u0000' !in it && (field == "note" || it.isNotBlank()))
            }
            r.field("quantity")?.let {
                if (material) {
                    require(Regex("[0-9]{1,21}([.][0-9]{1,6})?").matches(it))
                    if (unit.optBoolean("indivisible")) require(it.toBigDecimal().stripTrailingZeros().scale() <= 0)
                } else {
                    require(unit.isNull("parent") && unit.field("status") == "stored" &&
                        "quantity" in effective.ids("checks").orEmpty())
                    require(Regex("[0-9]{1,7}").matches(it) && it.toInt() <= 1000000)
                }
            }
            val reading = JSONObject().put("item", item).put("place", place)
            for (field in listOf("identity", "other", "found", "access", "condition", "function", "usability",
                    "integrity", "number", "quantity", "note")) reading.put(field, r.field(field))
            result.put(reading)
        }
        return result
    }
}
