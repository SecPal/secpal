// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

// Keep the rotating outbox order for unrelated work. A child always brings
// its outstanding ancestors into the batch first, even after process death.
internal fun causalOrder(
    requests: List<UUID>,
    predecessors: Map<UUID, UUID>,
    sealPredecessors: Map<UUID, UUID> = emptyMap(),
): List<UUID> {
    val remaining = requests.toMutableSet()
    val result = mutableListOf<UUID>()
    val path = mutableSetOf<UUID>()
    val stack = ArrayDeque<UUID>()
    for (request in requests) {
        stack.addLast(request)
        while (stack.isNotEmpty()) {
            val id = stack.last()
            if (id !in remaining) {
                stack.removeLast()
            } else if (path.add(id)) {
                // A combined inspection can join two independent histories.
                for (parent in listOfNotNull(sealPredecessors[id], predecessors[id])) {
                    check(parent !in path)
                    if (parent in remaining) stack.addLast(parent)
                }
            } else {
                path.remove(id)
                stack.removeLast()
                remaining.remove(id)
                result.add(id)
            }
        }
    }
    return result
}

private fun matterRows(grant: JSONObject, recipient: String?): List<JSONObject> {
    val rows = (if (recipient == null) grant.optJSONArray("matters")
        else grant.optJSONObject("privateMatters")?.optJSONObject(recipient)?.optJSONArray("entries")) ?: return emptyList()
    return (0 until rows.length()).map(rows::getJSONObject)
}

private fun JSONObject.amendableFor(recipient: String?): Boolean =
    !optBoolean("cancelled") && !isNull("target") && !isNull("ownerToken") &&
        (if (recipient == null) isNull("recipient") else optString("recipient") == recipient)

internal fun matterTargets(grant: JSONObject, recipient: String? = null): List<JSONObject> =
    matterRows(grant, recipient).filter { it.amendableFor(recipient) }

// Never mix the shared projection with the personally addressed projection.
// A link advances the causal cursor but does not change the root stream version.
internal class OfflineMatters(
    private val grant: JSONObject,
    private val recipient: String? = null,
    edits: (JSONObject) -> List<String> = { emptyList() },
) {
    private val roots = linkedMapOf<String, JSONObject>()
    private val pending = mutableMapOf<UUID, JSONObject>()
    private val predecessors = mutableMapOf<UUID, UUID>()

    init {
        for (entry in matterRows(grant, recipient)) {
            val row = JSONObject(entry.toString())
            if (entry.amendableFor(recipient)) row.put("actions", JSONArray(edits(entry)))
            for (field in listOf("target", "originalMember", "ownerToken", "recipient")) row.remove(field)
            val root = row.getString("root")
            if (row.getString("id") == root) {
                roots[root] = row.put("confirmedState", row.getString("state"))
                    .put("confirmedVersion", row.getString("version")).put("events", JSONArray())
            } else {
                roots[root]?.getJSONArray("events")?.put(row)
            }
        }
    }

    fun include(id: UUID, item: JSONObject, visible: Boolean) {
        if (!visible || item.optBoolean("confidential") != (recipient != null) || item.has("state") ||
            recipient != null && item.optString("recipient") != recipient ||
            item.optString("matterGrant") != grant.getString("id") ||
            item.getString("site") != grant.getString("site") || item.getString("policy") != grant.getString("policy")) return
        val operation = item.getJSONObject("amendment")
        val row = JSONObject(item.getJSONObject("visibleRecord").toString())
        val templates = grant.optJSONObject("logbook")?.optJSONArray(if (recipient == null) "templates" else "confidentialTemplates")
        if (templates != null && operation.getString("kind") in setOf("opened", "linked")) {
            (0 until templates.length()).map(templates::getJSONObject).firstOrNull {
                it.getString("version") == row.getString("templateVersion")
            }?.let { row.put("form", it.getJSONObject("form")) }
        } else if (row.has("capturedAt")) {
            row.put("occurredAt", row.getString("capturedAt"))
        }
        check(row.getBoolean("confidential") == (recipient != null) && row.getString("requestId") == id.toString())
        if (recipient != null) {
            check(row.getString("expectedRecipient") == recipient)
            row.remove("expectedRecipient")
            row.remove("route")
        }
        pending[id] = row.put("operation", operation).put("pending", true)
        if (item.has("matterAfter")) predecessors[id] = UUID.fromString(item.getString("matterAfter"))
    }

    fun view(): JSONArray {
        for (id in causalOrder(pending.keys.toList(), predecessors)) {
            val row = pending.getValue(id)
            val operation = row.getJSONObject("operation")
            val kind = operation.getString("kind")
            val root = operation.getString("entryId")
            val request = id.toString()
            if (kind == "opened") {
                if (root != request || root in roots || id in predecessors) continue
                roots[root] = row.put("id", root).put("state", "open").put("version", request)
                    .put("after", request).put("events", JSONArray())
                continue
            }
            val matter = roots[root] ?: continue
            if (matter.optBoolean("cancelled") || matter.getString("version") != operation.getString("expectedVersion") ||
                matter.optString("after") != (predecessors[id]?.toString() ?: "")) continue
            when (kind) {
                "closed", "reopened" -> {
                    val state = if (kind == "closed") "closed" else "open"
                    if (matter.getString("state") == state) continue
                    matter.remove("actions")
                    matter.put("state", state).put("version", request)
                }
                "linked" -> Unit
                else -> continue
            }
            matter.getJSONArray("events").put(row)
            matter.put("after", request)
        }
        return JSONArray(roots.values.sortedBy { it.getString("state") != "open" })
    }
}
