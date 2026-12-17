// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.UUID

// The WebView sees only the effective subset. The complete prepared area
// stays bound to its protected grant and is part of the signed original.
internal fun dutyNotices(area: JSONObject, latest: Long): List<JSONObject> =
    area.getJSONObject("brief").rows("notices").filter { notice ->
        notice.field("until")?.let { Instant.parse(it).toEpochMilli() > latest } ?: true
    }

internal fun dutyProjection(
    grant: JSONObject, latest: Long, remaining: Long, pending: JSONArray, draft: JSONObject?,
): JSONObject {
    var refresh = remaining
    val areas = grant.rows("duty").map { area ->
        val notices = dutyNotices(area, latest)
        for (notice in notices) notice.field("until")?.let {
            refresh = minOf(refresh, (Instant.parse(it).toEpochMilli() - latest) * 1000 / 1001)
        }
        val copy = JSONObject(area.toString())
        copy.getJSONObject("brief").put("notices", JSONArray(notices))
        copy
    }
    return JSONObject().put("areas", JSONArray(areas)).put("prepared", grant.getLong("issuedAt"))
        .put("pending", pending).put("validForMillis", refresh).put("draft", draft)
}

// An unsent online draft can resume after the same worker signs in.
// A review or request identity never crosses into a new confirmation.
internal fun dutyNoticeDraft(area: JSONObject, draft: JSONObject, latest: Long): JSONObject {
    val action = draft.getString("decision")
    val target = draft.field("target")
    val note = draft.getString("note")
    val reason = draft.field("reason").orEmpty()
    val minutes = draft.field("minutes").orEmpty()
    require(action == "notice" || (action == "withdrawn" && target != null && note.isEmpty() && minutes.isEmpty()))
    require(draft.field("book") == area.field("book") && !area.isNull("revision"))
    require(note.length <= 500 && reason.length <= 500 && minutes.length <= 32)
    require(if (target == null) reason.isEmpty() else dutyNotices(area, latest).any { it.getString("id") == target })
    return JSONObject().put("decision", action).put("book", area.field("book")).put("target", target)
        .put("note", note).put("reason", reason).put("minutes", minutes)
}

internal fun dutyDeclaration(grant: JSONObject, request: JSONObject, latest: Long, noticeWriter: Boolean = false): Pair<UUID, JSONObject> {
    val statement = request.getJSONObject("statement")
    val id = UUID.fromString(statement.getString("requestId"))
    require(id.version() == 4 && id.toString() == statement.getString("requestId"))
    val decision = statement.getString("decision")
    require(statement.getBoolean("confirmed") && decision in
        if (noticeWriter) setOf("notice", "withdrawn") else setOf("accepted", "refused"))
    val note = statement.field("note").orEmpty()
    require(note.length <= 2000 && '\u0000' !in note)
    val area = grant.rows("duty").single { it.field("book") == statement.field("book") }
    require(area.getString("revision") == statement.getString("revision") && !area.isNull("revision"))
    val active = dutyNotices(area, latest).map { it.getString("id") }
    check(request.ids("active") == active)
    val exact = JSONObject().put("requestId", id.toString()).put("decision", statement.getString("decision"))
        .put("confirmed", true).put("book", area.field("book")).put("revision", area.getString("revision"))
        .put("note", statement.field("note"))
    val brief = area.getJSONObject("brief")
    if (noticeWriter) {
        val target = statement.field("target")
        val reason = statement.field("reason")
        val minutes = statement.field("minutes")
        require(if (target == null) reason == null else target in active && !reason.isNullOrBlank() &&
            reason.length <= 500 && '\u0000' !in reason)
        require(if (decision == "withdrawn") target != null && statement.isNull("note") && minutes == null
            else note.isNotBlank() && note.length <= 500 && (minutes == null ||
                minutes.all { it in '0'..'9' } && (minutes.toIntOrNull() ?: 0) in 1..525600))
        require(statement.isNull("checks") && statement.isNull("readings") && request.isNull("stockRevision") &&
            !request.optBoolean("shared") && request.ids("observations").orEmpty().isEmpty() && request.isNull("attachments"))
        exact.put("target", target).put("reason", reason).put("minutes", minutes)
        return id to JSONObject().put("statement", exact).put("brief", brief).put("active", JSONArray(active))
    }
    val points = brief.optJSONObject("plan")?.rows("points").orEmpty()
    val answers = if (statement.isNull("checks")) emptyList() else statement.rows("checks")
    require(points.size == answers.size)
    val checks = JSONArray()
    for ((index, point) in points.withIndex()) {
        val answer = answers[index]
        require(point.getString("id") == answer.getString("point"))
        val state = answer.getString("state")
        require(state in setOf("pending", "ok", "exception", "skipped", "na"))
        require(state != "na" || point.getBoolean("allowNa"))
        val collective = answer.getBoolean("collective")
        require(!collective || state == "ok" && point.getBoolean("collective") && brief.rows("sources").none {
            it.getBoolean("open") && point.getString("id") in it.ids("knownFor").orEmpty()
        })
        val text = answer.field("observation")
        require(text == null || text.length <= 500 && '\u0000' !in text)
        if (state in setOf("exception", "skipped")) require(!text.isNullOrBlank())
        if (state in setOf("pending", "ok")) require(text == null)
        val photo = answer.field("photo")
        if (photo != null) require(state == "exception" && photo in listOf("1", "2", "3") &&
            photo.toInt() <= (request.optJSONArray("attachments")?.length() ?: 0))
        val source = answer.field("source")
        if (source != null) require(state == "exception" && brief.rows("sources").any {
            it.getBoolean("open") && it.getString("entry") == source
        })
        val movement = answer.field("movement")
        if (movement != null) require(state == "exception" && source == null && point.optJSONObject("journal")?.field("kind") == "entry")
        // The stock snapshot validates the exact movement and whether its
        // posting is already known or still needs server reconciliation.
        val journal = if (movement != null) answer.field("journal")?.also { require(it == "entry") }
            else if (state == "exception" && source == null) point.optJSONObject("journal")?.getString("kind") else null
        require(answer.field("journal") == journal)
        val rule = if (state == "exception" && source == null) point.optJSONObject("report") else null
        val report = if (answer.isNull("report")) null else answer.get("report") as Boolean
        require(if (rule == null) report == null else report != null && (!rule.getBoolean("required") || report))
        checks.put(JSONObject().put("movement", movement).put("report", report).put("journal", journal).put("point", point.getString("id")).put("state", state)
            .put("collective", collective).put("observation", text).put("source", source).put("photo", photo))
    }
    if (points.isNotEmpty()) exact.put("checks", checks)
    return id to JSONObject().put("statement", exact).put("brief", area.getJSONObject("brief")).put("active", JSONArray(active))
}

internal val dutyScope = listOf("installation", "tenant", "policy", "endpoint", "site")

// Only the statement and its review inputs participate in a local retry.
// The second capture can have a different proof and sampling interval.
internal fun dutyRetryDigest(item: JSONObject): String {
    val input = JSONArray()
    for (field in dutyScope + listOf("membership", "duty", "stockRevision", "sharedGrant", "observations", "active"))
        input.put(item.opt(field) ?: JSONObject.NULL)
    input.put(item.optJSONArray("photos") ?: JSONArray())
    if (item.optBoolean("outdatedNotices")) input.put(true)
    item.field("head")?.let { input.put(it) }
    val bytes = input.toString().toByteArray(Charsets.UTF_8)
    return try {
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))
    } finally {
        bytes.fill(0)
    }
}

// Only after the server acknowledges protected custody of this exact request
// can the local status replace its sealed upload. Keep the scope for a later
// personal sign-in, never the attachment, authentication proof or free text.
internal fun withheldDutyReceipt(request: UUID, item: JSONObject): JSONObject {
    val original = item.getJSONObject("duty")
    val receipt = dutyReceiptDetails(request, item).put("state", "withheld")
    val retained = JSONObject().put("state", "withheld").put("retry", dutyRetryDigest(item))
        .put("dutyReceipt", receipt).put("duty", JSONObject()
            .put("decision", original.getString("decision")).put("book", original.field("book"))
            .put("target", original.field("target")?.takeIf { original.field("decision") in dutyChanges }))
    for (field in dutyScope + "membership") retained.put(field, item.getString(field))
    return retained
}

// Derive a personal receipt from the original in the encrypted queue. A
// replacement grant cannot turn it into a shared observation or reveal an
// area no longer in scope. Never forward the signed envelope to the WebView.
internal fun dutyPendingReceipt(request: UUID, item: JSONObject, grant: JSONObject, viewer: String, personal: String? = null): JSONObject? {
    if (item.field("membership") != viewer || dutyScope.any { item.getString(it) != grant.getString(it) }) return null
    val statement = item.getJSONObject("duty")
    if (statement.field("decision") in dutyChanges) {
        if (personal == null || personal != statement.field("target")) return null
    } else if (personal != null || grant.rows("duty").none { it.field("book") == statement.field("book") }) return null
    item.optJSONObject("dutyReceipt")?.let { receipt ->
        check(item.getString("state") == "withheld" && receipt.getString("state") == "withheld" &&
            receipt.getString("requestId") == request.toString() && receipt.getString("decision") == statement.getString("decision"))
        return receipt
    }
    return dutyReceiptDetails(request, item)
}

// A personal receipt records intent, never delivery. Match only the checks
// and rules in this sealed capture, even after a new plan is prepared.
private fun dutyReportSummary(original: JSONObject, brief: JSONObject): JSONObject? {
    if (original.field("decision") !in setOf("accepted", "refused") || original.isNull("checks")) return null
    val orders = original.rows("checks").filter {
        it.opt("report") == true && it.field("state") == "exception" && it.isNull("source")
    }
    if (orders.isEmpty()) return null
    val points = brief.optJSONObject("plan")?.rows("points")?.associateBy { it.getString("id") } ?: return null
    val rules = orders.map { points[it.getString("point")]?.optJSONObject("report") ?: return null }
    return JSONObject().put("count", rules.size).put("urgent", rules.any { it.opt("urgent") == true })
}

private fun dutyReceiptDetails(request: UUID, item: JSONObject): JSONObject {
    val statement = item.getJSONObject("duty")
    val payload = Base64.getDecoder().decode(item.getJSONObject("submission").getString("payload"))
    try {
        val capture = JSONObject(payload.toString(Charsets.UTF_8))
        val duty = capture.getJSONObject("duty")
        val original = duty.getJSONObject("statement")
        check((dutyScope + "membership").all { capture.getString(it) == item.getString(it) })
        check(original.getString("requestId") == request.toString() && original.getBoolean("confirmed") &&
            original.field("book") == statement.field("book") && original.getString("decision") == statement.getString("decision"))
        val brief = duty.getJSONObject("brief")
        return JSONObject().put("requestId", request.toString()).put("decision", original.getString("decision"))
            .put("state", item.optString("state", "pending")).put("site", brief.getString("site"))
            .put("book", brief.field("book")).put("zone", brief.getString("zone"))
            .put("earliest", capture.getLong("captureEarliest")).put("latest", capture.getLong("captureLatest"))
            .put("photos", capture.optJSONArray("originals")?.length() ?: 0).put("shared", duty.optBoolean("shared"))
            .put("reports", dutyReportSummary(original, brief))
    } finally {
        payload.fill(0)
    }
}

// This projection is for the same prepared grant only. The visibility key
// disappears before the first transfer attempt. Never expose a decision,
// photograph, author, personal draft or transport state to the next user.
internal fun dutyObservation(item: JSONObject, grant: JSONObject, viewer: String, visible: Boolean): JSONObject? {
    if (!visible || item.optString("state", "pending") != "pending" ||
        item.field("sharedGrant") != grant.getString("id") ||
        listOf("installation", "tenant", "policy", "endpoint", "site").any { item.field(it) != grant.field(it) }) return null
    val statement = item.getJSONObject("duty")
    val action = statement.getString("decision")
    val notice = action in setOf("notice", "withdrawn")
    if (!notice && item.field("membership") == viewer) return null
    val text = if (action == "withdrawn") "" else
        statement.field("note")?.takeIf { it.isNotBlank() && it.length <= 500 } ?: return null
    val row = JSONObject().put("request", statement.getString("requestId")).put("text", text)
    if (!notice) return row
    if (grant.rows("duty").none { !it.isNull("revision") && it.field("book") == statement.field("book") &&
            it.getString("revision") == statement.field("revision") }) return null
    row.put("action", action).put("target", statement.field("target"))
    statement.field("minutes")?.let {
        val until = item.getLong("noticeEarliest") + it.toLong() * 60_000L
        row.put("until", Instant.ofEpochMilli(until).toString())
    }
    return row
}

// Preserve every competing proposal. Request order is only for a stable
// review comparison. An expired correction can still supersede its target.
internal fun dutyObservations(rows: List<JSONObject>, active: List<String>, latest: Long, canDeclare: Boolean): JSONArray {
    val selected = rows.mapNotNull { row ->
        val action = row.field("action")
        val applies = row.field("target")?.let { it in active } == true
        val end = row.field("until")?.let { Instant.parse(it).toEpochMilli() }
        when {
            action == null && !canDeclare -> null
            action == "withdrawn" && !applies -> null
            end == null || end > latest -> row
            applies -> JSONObject(row.toString()).put("action", "lapsed").put("text", "")
            else -> null
        }
    }
    val result = JSONArray(selected.sortedBy { it.getString("request") })
    // Reserve room in the signed envelope for the briefing, assertion and attachments.
    check(selected.size <= 32 && result.toString().toByteArray().size <= 12000)
    return result
}

internal fun JSONArray.observationKeys(): List<String> = List(length()) { index ->
    val row = getJSONObject(index)
    row.getString("request") + (row.field("action")?.let { "/$it" } ?: "")
}

internal fun showDutyObservations(projection: JSONObject, area: JSONObject, rows: List<JSONObject>, latest: Long, canDeclare: Boolean) {
    val active = area.getJSONObject("brief").rows("notices").map { it.getString("id") }
    val selected = runCatching { dutyObservations(rows, active, latest, canDeclare) }.getOrNull()
    if (selected == null) {
        area.remove("revision")
        return
    }
    area.put("provisional", selected)
    for (row in area.rows("provisional")) row.field("until")?.let {
        val remaining = Instant.parse(it).toEpochMilli() - latest
        if (remaining > 0) projection.put("validForMillis", minOf(projection.getLong("validForMillis"), remaining * 1000 / 1001))
    }
}
