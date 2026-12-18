// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

internal val dutyChanges = setOf("corrected", "supplemented", "cancelled")

// A private projection is always rebuilt from the personally verified
// credential. No other user's rows, signing tickets or grant enter the view.
internal class OfflineDutyHistory(
    private val grant: OfflineWork.Grant,
    private val credential: JSONObject,
    private val sample: WorkBootTime,
    private val outdated: Set<String>,
) {
    private val member = credential.getString("membership")
    private val history = credential.optJSONObject("dutyHistory")?.takeIf {
        credential.getBoolean("canRead") && grant.deadline(it.getLong("until")).at(sample) != null
    }
    private val rows = history?.rows("rows").orEmpty().filter {
        val document = it.getJSONObject("document")
        document.getString("membership") == member &&
            listOf("tenant", "site").all { field -> document.getString(field) == grant.response.getString(field) } &&
            (document.getJSONObject("brief").isNull("stock") || valid(history, "stockUntil"))
    }

    private fun valid(source: JSONObject?, key: String) = source != null && !source.isNull(key) &&
        grant.deadline(source.getLong(key)).at(sample) != null

    private fun editable(row: JSONObject): Boolean {
        val id = row.getJSONObject("document").getString("id")
        return !row.optBoolean("cancelled") && !row.isNull("ticket") && valid(row, "amendUntil") &&
            row.optJSONObject("change")?.field("original") == id && "target/$member/$id" !in outdated
    }

    fun projection(pending: List<Pair<UUID, JSONObject>>): JSONObject? {
        val authority = history ?: return null
        var remaining = grant.deadline(authority.getLong("until")).remainingMillis(sample)
        if (valid(authority, "stockUntil"))
            remaining = minOf(remaining, grant.deadline(authority.getLong("stockUntil")).remainingMillis(sample))
        val equipment = credential.optJSONObject("equipment")?.takeIf {
            valid(it, "expiresAt") && it.optLong("permissions") and (1L shl 49) != 0L
        }
        val visible = JSONArray()
        for (row in rows) {
            val document = row.getJSONObject("document")
            val id = document.getString("id")
            val receipts = pending.mapNotNull { (request, item) ->
                if (item.getJSONObject("duty").field("target") != id) null
                else dutyPendingReceipt(request, item, grant.response, member, id)
            }
            val change = editable(row) && receipts.isEmpty()
            if (change) remaining = minOf(remaining, grant.deadline(row.getLong("amendUntil")).remainingMillis(sample))
            // A refreshed assessment has a separate, possibly shorter life
            // than the immutable personal receipt. Old grants have none.
            val assessment = row.optJSONObject("assessment")?.takeIf {
                equipment != null && !document.getJSONObject("brief").isNull("stock") && valid(authority, "stockUntil")
            }
            if (assessment != null && equipment != null)
                remaining = minOf(remaining, grant.deadline(equipment.getLong("expiresAt")).remainingMillis(sample))
            visible.put(JSONObject().put("document", document).put("assessment", assessment).put("photos", row.getInt("photos"))
                .put("closed", row.field("closed")).put("cancelled", row.getBoolean("cancelled"))
                .put("head", if (change) row.getJSONObject("change").getString("head") else null)
                .put("pending", JSONArray(receipts)))
        }
        return JSONObject().put("rows", visible).put("prepared", grant.response.getLong("issuedAt"))
            .put("validForMillis", remaining).put("outdated", "history/$member" in outdated)
            .put("truncated", authority.getBoolean("truncated"))
    }

    fun target(request: JSONObject): JSONObject {
        val id = request.getJSONObject("statement").getString("target")
        val row = rows.single { it.getJSONObject("document").getString("id") == id }
        check(editable(row) && request.getString("head") == row.getJSONObject("change").getString("head"))
        return row
    }
}

internal fun privateDutyChange(row: JSONObject, request: JSONObject): Pair<UUID, JSONObject> {
    val input = request.getJSONObject("statement")
    val id = UUID.fromString(input.getString("requestId"))
    val action = input.getString("decision")
    val change = row.getJSONObject("change")
    require(id.version() == 4 && id.toString() == input.getString("requestId"))
    require(input.getBoolean("confirmed") && action in dutyChanges && input.getString("target") == change.getString("original"))
    require(input.getString("revision") == change.getString("revision") && input.field("book") == change.field("book"))
    require(!request.optBoolean("shared") && request.isNull("attachments") && input.isNull("checks") &&
        input.isNull("readings") && input.isNull("minutes"))
    val reason = input.getString("reason")
    val note = input.field("note")
    require(!input.isNull("reason") && reason.isNotBlank() && reason.length <= 500 && '\u0000' !in reason)
    require(if (action == "cancelled") note == null else !note.isNullOrBlank() && note.length <= 2000 && '\u0000' !in note)
    val statement = JSONObject().put("requestId", id.toString()).put("decision", action).put("confirmed", true)
        .put("book", change.field("book")).put("revision", change.getString("revision"))
        .put("target", change.getString("original")).put("reason", reason).put("note", note)
    val source = row.getJSONObject("document").getJSONObject("brief")
    val brief = JSONObject().put("sources", JSONArray()).put("notices", JSONArray())
    for (field in listOf("company", "site", "book", "zone")) brief.put(field, source.field(field))
    return id to JSONObject().put("statement", statement).put("active", JSONArray()).put("brief", brief).put("change", change)
}
