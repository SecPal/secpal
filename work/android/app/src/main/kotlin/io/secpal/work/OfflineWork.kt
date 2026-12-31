// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.net.ConnectivityManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.HexFormat
import java.util.UUID

internal fun Context.hasNoDefaultNetwork(): Boolean =
    getSystemService(ConnectivityManager::class.java)?.let { it.activeNetwork == null } == true

internal fun offlineActions(changes: JSONObject, entry: JSONObject): List<String> {
    val owner = changes.optString("ownerToken")
    val creator = entry.optString("ownerToken")
    if (owner.isBlank() || creator.isBlank()) return emptyList()
    return offlineActions(changes.getLong("permissions"), creator == owner, !entry.isNull("recipient"))
}

internal fun offlineActions(permissions: Long, own: Boolean, confidential: Boolean = false): List<String> = buildList {
    fun has(bit: Int) = permissions and (1L shl bit) != 0L
    if (!has(18) || !has(if (confidential) 32 else 24)) return@buildList
    if (has(if (own) 26 else 27)) {
        add("corrected")
        add("supplemented")
    }
    if (has(28)) add("cancelled")
    if (!own && has(29)) add("flagged")
}

// Derived during the existing outbox scan. Never persist an additional index
// or make another employee's pending work observable through action availability.
internal data class PendingBase(val entry: String, val version: String, val personal: Boolean) {
    fun requireAvailable(bases: Set<PendingBase>) = check(this !in bases)

    companion object {
        // Links refer to a root but append a new stream. Only operations
        // advancing the selected version compete with a pending edit.
        fun forChange(change: JSONObject, personal: Boolean): PendingBase? =
            when (change.getString("kind")) {
                "opened", "linked" -> null
                else -> PendingBase(change.getString("entryId"), change.getString("expectedVersion"), personal)
            }

        fun from(item: JSONObject, grant: JSONObject, member: String): PendingBase? {
            val change = item.optJSONObject("amendment") ?: return null
            val personal = item.optBoolean("confidential")
            val state = item.optString("state", "pending")
            if (state != "pending" && state != "uncertain" || item.optBoolean("held") ||
                item.getString("membership") != member || personal && item.optString("recipient") != member ||
                listOf("installation", "endpoint", "tenant", "site").any { item.optString(it) != grant.getString(it) }
            ) return null
            return forChange(change, personal)
        }
    }
}

internal fun JSONArray.markOwnChanges(bases: Set<PendingBase>, personal: Boolean): JSONArray {
    if (bases.isEmpty()) return this
    for (index in 0 until length()) {
        val row = getJSONObject(index)
        if (!row.optBoolean("pending") && PendingBase(row.optString("id"), row.optString("version"), personal) in bases) {
            row.remove("actions")
            row.put("ownChangePending", true)
        }
        row.optJSONArray("events")?.markOwnChanges(bases, personal)
    }
    return this
}

// Only the state and the required current authority survive projection.
// A confidential opening is a submission, not an addressed follow-up.
@ConsistentCopyVisibility
internal data class PdfNotice private constructor(val scope: String?, val state: String) {
    companion object {
        fun from(item: JSONObject, source: UUID, grant: JSONObject, member: String): PdfNotice? {
            val state = item.field("state")
            if (state != "pdf-check" && state != "pdf-aborted") return null
            if (member.isBlank() || item.field("membership") != member || item.field("endpoint") != source.toString() ||
                listOf("installation", "tenant", "site").any {
                    grant.field(it).isNullOrBlank() || item.field(it) != grant.field(it)
                }) return null
            val scope = when {
                !item.optBoolean("confidential") -> null
                !item.has("amendment") || item.getJSONObject("amendment").getString("kind") == "opened" -> "confidential"
                item.has("matterGrant") -> "privateMatters"
                else -> "privateChanges"
            }
            return PdfNotice(scope, state)
        }
    }
}

internal class OfflineWork(
    private val context: Context,
    private val endpoint: UUID,
    private val key: KeyStore.PrivateKeyEntry,
    private val noDefaultNetwork: () -> Boolean = context::hasNoDefaultNetwork,
    private val sendRequest: (String, String, JSONObject?) -> JSONObject = WorkTransport(key).let { transport ->
        { path, method, body -> transport.request(path, method, body) }
    },
) {
    private val store = OfflineWorkStore(context, endpoint)
    private var session: PersonalSession? = null
    private var lastSubmission: UUID? = null
    private var snapshotTooLarge = false

    internal class Grant(
        val response: JSONObject,
        private val request: WorkBootTime,
        private val receipt: WorkBootTime,
    ) {
        val id: UUID = UUID.fromString(response.getString("id"))
        val window = deadline(response.getLong("expiresAt"))
        val credentials: JSONArray = response.getJSONArray("credentials")
        val photos get() = OfflineGuardFiles.photosGranted(response)
        val pngAttachments get() = OfflineGuardFiles.pngGranted(response)

        fun privateTargets(credential: JSONObject, now: WorkBootTime): List<JSONObject> {
            val authority = credential.optJSONObject("privateChanges") ?: return emptyList()
            if (deadline(authority.getLong("expiresAt")).at(now) == null) return emptyList()
            val recipient = credential.getString("membership")
            val addressed = credential.optJSONObject("privateMatters")?.takeIf {
                deadline(it.getLong("expiresAt")).at(now) != null
            }
            val matters = if (addressed == null) emptyList() else matterTargets(response, recipient)
            return (objects(response, "privateEntries") + matters).filter {
                it.getString("recipient") == recipient && offlineActions(authority, it).isNotEmpty()
            }
        }

        fun transportAvailable(item: JSONObject, now: WorkBootTime): Boolean =
            window.at(now) != null && (!item.optBoolean("requiresPng") || pngAttachments) &&
                (!item.getJSONObject("submission").has("attachments") || photos)

        // A fresh device/site approval permits transport of this sealed
        // original. No credential, inbox or session is recreated for its author.
        fun permitsLateTransfer(item: JSONObject, now: WorkBootTime): Boolean {
            if (!item.optBoolean("confidential") || item.optString("state") == "held" ||
                !item.has("installation")) return false
            val time = window.at(now) ?: return false
            if (!transportAvailable(item, now)) return false
            return item.optLong("expiresAt") in 1L..time.latestEpochMillis &&
                listOf("installation", "endpoint", "tenant", "site", "policy").all {
                    item.getString(it) == response.getString(it)
                }
        }

        fun permitsPrivateTransfer(item: JSONObject, now: WorkBootTime): Boolean {
            val authority = item.optString("authority")
            if (authority.isEmpty() || !transportAvailable(item, now)) return false
            for (credential in objects(response, "credentials")) {
                if (credential.getString("membership") != item.getString("membership")) continue
                val amendment = item.optJSONObject("amendment")
                val scope = when {
                    amendment == null || amendment.getString("kind") == "opened" -> "confidential"
                    item.has("matterGrant") -> "privateMatters"
                    else -> "privateChanges"
                }
                val options = credential.optJSONObject(scope) ?: continue
                if (options.optString("authority") != authority) continue
                val expires = minOf(item.optLong("expiresAt"), options.getLong("expiresAt"))
                if (expires <= response.getLong("issuedAt") || deadline(expires).at(now) == null) return false
                if (scope == "privateMatters") {
                    return item.getString("recipient") == credential.getString("membership") &&
                        privateMatterPermission(options, checkNotNull(amendment).getString("kind") == "linked")
                }
                if (scope == "privateChanges" && amendment != null) {
                    return item.getString("recipient") == credential.getString("membership") &&
                        privateTargets(credential, now).any {
                            it.getString("id") == amendment.getString("entryId") &&
                                it.getString("version") == amendment.getString("expectedVersion") &&
                                it.optString("root") == amendment.optString("matterId") &&
                                amendment.getString("kind") in offlineActions(options, it)
                        }
                }
                if (amendment?.optString("kind") == "opened") {
                    val manager = credential.optJSONObject("matters") ?: return false
                    if (manager.getLong("permissions") and (1L shl 30) == 0L ||
                        deadline(manager.getLong("expiresAt")).at(now) == null) return false
                }
                return objects(options, "routes").any {
                    it.getString("route") == item.getString("route") &&
                        it.getString("membershipId") == item.getString("recipient")
                }
            }
            return false
        }

        fun deadline(expires: Long) = OfflineGrantWindow(request, receipt, response.getLong("issuedAt"), expires)
    }

    internal class Attempt(val grant: Grant, val fido: OfflineFidoProof)
    private class PersonalSession(
        val id: String,
        val attempt: Attempt,
        val credential: JSONObject,
        val assertion: OfflineFidoAssertion,
        val window: OfflineGrantWindow,
        val proofTime: OfflineCaptureWindow,
        var dutyDraft: JSONObject? = null,
    )

    fun prepare(onStatus: (JSONObject) -> Unit): JSONObject {
        var withdrawn = false
        val refreshed = if (noDefaultNetwork()) null else try {
            refresh()
        } catch (failure: IOException) {
            // An oversized snapshot (409) says nothing about withdrawal.
            withdrawn = failure is WorkRequestException && failure.status in setOf(401, 403, 404)
            null
        }
        val result = status()
        onStatus(result)
        // The sender is the endpoint. Each record carries the original proof,
        // independent of the person currently using the phone.
        val acknowledged = mutableMapOf<UUID, List<String>>()
        val changed = reconcile(refreshed, withdrawn, acknowledged)
        if (refreshed != null && !noDefaultNetwork()) clearDutyReceipts(refreshed.response)
        // The pre-transfer snapshot predates this batch. Only a live, approved
        // endpoint can replace it. A receipt never supplies a new grant.
        if (changed && refreshed != null && !noDefaultNetwork()) {
            try {
                refresh()
                // If this refresh or the process fails, a retry obtains the same receipt.
                // Never drop the last local indication of an obsolete stock snapshot.
                for ((id, unresolved) in acknowledged) {
                    if (unresolved.isEmpty()) store.removeAccepted(id)
                    else saveDisposition(id, readPending(id), "withheld", unresolved)
                }
            } catch (_: IOException) {
                // Keep the last confirmed snapshot unless refresh invalidated it.
            }
            return status()
        }
        return result
    }

    // A successful response replaces older authority even if there are no
    // eligible users left in the new snapshot.
    private fun refresh(): Grant {
        val started = now()
        try {
            val challenge = UUID.randomUUID().toString()
            val response = sendRequest("${WorkTransport.API}/offline/grant?timeChallenge=$challenge&photoAttachments=true&pngAttachments=true&confidential=true&privateChanges=true&matters=true&privateMatters=true&matterChanges=true&equipment=true&keySets=true&seals=true&stock=true&duty=true&dutyPlans=true&dutyStock=true&dutyFunctions=true&dutyJournal=true&dutyReports=true&dutyBookings=true&dutyHistory=true", "GET", null)
            val received = now()
            checkResponse(response)
            if (response.optString("timeChallenge") != challenge || started.bootCount != received.bootCount ||
                received.elapsedMillis - started.elapsedMillis !in 0L..30_000L) throw WorkRequestException(412)
            val grant = Grant(response, started, received)
            clear()
            val persisted = JSONObject().put("boot", started.bootCount)
                .put("started", started.elapsedMillis).put("received", received.elapsedMillis)
                .put("grant", grant.response).toString().toByteArray(Charsets.UTF_8)
            try {
                store.replaceAuthority(persisted)
                snapshotTooLarge = false
                return grant
            } finally {
                persisted.fill(0)
            }
        } catch (failure: IOException) {
            if (failure is OfflineSnapshotTooLarge ||
                failure is WorkRequestException && failure.status in setOf(401, 403, 404, 409, 412)) {
                snapshotTooLarge = failure is OfflineSnapshotTooLarge ||
                    failure is WorkRequestException && failure.status == 409 && failure.reason == WorkTransport.SNAPSHOT_LIMIT
                clear()
                store.invalidateAuthority()
            }
            throw failure
        }
    }

    fun status(): JSONObject {
        // Keep the reason through polling and network loss, including a failed
        // refresh after a receipt. Never expose pending work in this status.
        if (snapshotTooLarge) return JSONObject().put("ready", false).put("reason", WorkTransport.SNAPSHOT_LIMIT)
        val current = session
        if (current != null) {
            val remaining = current.window.remainingMillis(now())
            if (remaining > 0) return JSONObject().put("sessionId", current.id).put("validForMillis", remaining)
            clear()
        }
        val grant = loadGrant()
        return JSONObject().put("ready", grant?.let { it.window.at(now()) != null && it.credentials.length() > 0 } == true)
    }

    fun begin(): Attempt {
        clear()
        val grant = checkNotNull(loadGrant())
        val started = now()
        check(grant.window.at(started) != null)
        val eligibleHandles = objects(grant.response, "credentials")
            .filter { grant.deadline(it.getLong("expiresAt")).at(started) != null }
            .map { bytes(it, "userHandle") }
        check(eligibleHandles.isNotEmpty())
        val proof = OfflineFidoProof(WorkTransport.ORIGIN, grant.response.getString("rpId"), grant.id, eligibleHandles)
        return Attempt(grant, proof)
    }

    fun finish(attempt: Attempt, assertion: OfflineFidoAssertion): JSONObject {
        check(session == null && loadGrant()?.id == attempt.grant.id)
        val credential = (0 until attempt.grant.credentials.length()).map(attempt.grant.credentials::getJSONObject).single {
            bytes(it, "credential").contentEquals(assertion.credentialId)
        }
        check(credential.getString("id") == attempt.grant.id.toString())
        val key = OfflineFidoCredential(bytes(credential, "credential"), bytes(credential, "publicKey"), bytes(credential, "userHandle"))
        check(attempt.fido.verifies(key, assertion))
        val window = attempt.grant.deadline(credential.getLong("expiresAt"))
        val time = checkNotNull(window.at(now()))
        check(time.earliestEpochMillis > attempt.grant.response.getLong("issuedAt"))
        session = PersonalSession(UUID.randomUUID().toString(), attempt, credential, assertion, window, time)
        return status()
    }

    fun clear() {
        session = null
    }

    private fun actions(current: PersonalSession, entry: JSONObject): List<String> {
        val personal = !entry.isNull("recipient")
        if (personal && entry.getString("recipient") != current.credential.getString("membership")) return emptyList()
        if (personal && entry.has("root")) {
            val addressed = current.credential.optJSONObject("privateMatters") ?: return emptyList()
            if (current.attempt.grant.deadline(addressed.getLong("expiresAt")).at(now()) == null) return emptyList()
        }
        val changes = current.credential.optJSONObject(if (personal) "privateChanges" else "changes") ?: return emptyList()
        if ((!personal && !current.credential.getBoolean("canRead")) || !entry.has("target") ||
            current.attempt.grant.deadline(changes.getLong("expiresAt")).at(now()) == null) return emptyList()
        return offlineActions(changes, entry)
    }

    private fun canManage(current: PersonalSession, addressed: Boolean = false, link: Boolean = false): Boolean {
        if (addressed) {
            val authority = current.credential.optJSONObject("privateMatters") ?: return false
            return privateMatterPermission(authority, link) &&
                current.attempt.grant.deadline(authority.getLong("expiresAt")).at(now()) != null
        }
        val authority = current.credential.optJSONObject("matters") ?: return false
        return authority.getLong("permissions") and (1L shl 30) != 0L &&
            current.attempt.grant.deadline(authority.getLong("expiresAt")).at(now()) != null
    }

    fun snapshot(id: String, history: List<EndpointBinding> = emptyList()): JSONObject {
        val current = active(id)
        val grant = current.attempt.grant.response
        val member = current.credential.getString("membership")
        val notices = mutableSetOf<PdfNotice>()
        for (binding in history) {
            if (binding.id == endpoint) continue
            try {
                notices.addAll(OfflineWorkStore.historicalPdfNotices(context, binding, grant, member))
            } catch (_: Exception) {
                // Inaccessible history is not a verdict. Leave it for recovery.
            }
        }
        return snapshot(active(id), notices = notices).also { active(id) }
    }

    private fun snapshot(current: PersonalSession, requiredBase: PendingBase? = null,
        notices: MutableSet<PdfNotice> = mutableSetOf()): JSONObject {
        val snapshot = current.attempt.grant.response.getJSONObject("logbook")
        val read = current.credential.getBoolean("canRead")
        val write = current.credential.getBoolean("canWrite")
        val confidential = confidentialOptions(current)
        val entries = if (read) JSONArray(snapshot.getJSONArray("entries").toString()) else JSONArray()
        var supplement = false
        for (index in 0 until entries.length()) {
            val entry = entries.getJSONObject(index)
            val allowed = actions(current, entry)
            supplement = supplement || "supplemented" in allowed
            entry.remove("target")
            entry.remove("ownerToken")
            entry.remove("creator")
            entry.put("actions", JSONArray(allowed))
        }
        val privateEntries = JSONArray()
        val privatePending = JSONArray()
        for (target in current.attempt.grant.privateTargets(current.credential, now())) {
            if (target.has("root")) continue
            val allowed = actions(current, target)
            if (allowed.isEmpty()) continue
            // Explicit projection. No recipient, historical member, capability or grant crosses the bridge.
            val view = JSONObject()
            for (field in listOf("id", "bookId", "occurredAt", "content", "version", "form", "templateVersion")) {
                view.put(field, target.get(field))
            }
            privateEntries.put(view.put("actions", JSONArray(allowed)))
        }
        val pending = JSONArray()
        val dutyPending = mutableListOf<JSONObject>()
        val observations = mutableMapOf<String?, MutableList<JSONObject>>()
        var confidentialPending = false
        var confidentialHeld = false
        var uncertain = false
        val site = current.attempt.grant.response.getString("site")
        val policy = current.attempt.grant.response.getString("policy")
        val members = (0 until current.attempt.grant.credentials.length())
            .map { current.attempt.grant.credentials.getJSONObject(it).getString("membership") }.toSet()
        val memberId = current.credential.getString("membership")
        val grant = current.attempt.grant
        val privateScope = current.credential.optJSONObject("privateMatters")?.takeIf {
            grant.deadline(it.getLong("expiresAt")).at(now()) != null
        }
        val addressed = privateScope?.let { OfflineMatters(grant.response, memberId) { actions(current, it) } }
        val matterPending = JSONArray()
        val matters = if (read) OfflineMatters(grant.response) { entry ->
            actions(current, entry).also { supplement = supplement || "supplemented" in it }
        } else null
        val personalPending = mutableListOf<Pair<UUID, JSONObject>>()
        val bases = mutableSetOf<PendingBase>()
        for (request in store.pendingRequests()) {
            val item = runCatching { readPending(request) }.getOrNull() ?: continue
            if (item.getString("site") != site) continue
            if (item.has("movement")) continue
            val pdf = item.field("state")
            if (pdf == "pdf-check" || pdf == "pdf-aborted") {
                val notice = PdfNotice.from(item, endpoint, grant.response, memberId) ?: continue
                val status = JSONObject().put("state", notice.state)
                when (notice.scope) {
                    null -> if (read || write) pending.put(status.put("requestId", request.toString()))
                    "privateMatters" -> matterPending.put(status.put("kind", item.getJSONObject("amendment").getString("kind")))
                    "privateChanges" -> privatePending.put(status.put("kind", item.getJSONObject("amendment").getString("kind")))
                    else -> notices.add(notice)
                }
                continue
            }
            if (item.has("duty")) {
                if (item.getJSONObject("duty").field("decision") in dutyChanges) {
                    if (item.field("membership") == memberId) personalPending.add(request to item)
                    continue
                }
                if (item.has("sharedGrant") && (dutyWindow(current) != null || dutyWindow(current, true) != null)) {
                    dutyObservation(item, grant.response, memberId, store.canShowPending(request))?.let {
                        observations.getOrPut(item.getJSONObject("duty").field("book")) { mutableListOf() }.add(it)
                    }
                }
                val writing = item.getJSONObject("duty").getString("decision") in setOf("notice", "withdrawn")
                if (dutyWindow(current, writing)?.at(now()) != null) {
                    dutyPendingReceipt(request, item, grant.response, memberId)?.let { dutyPending.add(it) }
                }
                continue
            }
            PendingBase.from(item, grant.response, memberId)?.let(bases::add)
            val member = item.getString("membership")
            val storedState = item.optString("state", if (item.optBoolean("held")) "held" else "pending")
            if (item.optBoolean("confidential")) {
                val matter = item.has("matterGrant")
                if (matter && addressed != null && item.getString("recipient") == memberId)
                    addressed.include(request, item, store.canShowPending(request))
                if (member != memberId) continue
                val amendment = item.optJSONObject("amendment")
                if (matter && item.getString("recipient") == memberId) {
                    matterPending.put(JSONObject().put("state", storedState).put("kind", checkNotNull(amendment).getString("kind")))
                } else if (!matter && amendment != null) {
                    privatePending.put(JSONObject().put("state", storedState).put("kind", amendment.getString("kind")))
                } else if (confidential != null) {
                    when (storedState) {
                        "pending" -> confidentialPending = true
                        "uncertain" -> uncertain = true
                        else -> confidentialHeld = true
                    }
                }
                continue
            }
            if (item.has("amendment")) {
                val matter = item.has("matterGrant")
                val visible = matter && member in members && store.canShowPending(request)
                if (visible) matters?.include(request, item, true)
                if ((read || matter && write) && member == current.credential.getString("membership")) {
                    val change = item.getJSONObject("amendment")
                    pending.put(JSONObject().put("requestId", request.toString()).put("state", if (matter && !visible && storedState == "pending") "held" else storedState)
                        .put("entryId", change.getString("entryId")).put("kind", change.getString("kind")))
                }
                continue
            }
            val state = if (storedState == "pending" && !store.canShowPending(request)) "held" else storedState
            if (member == current.credential.getString("membership")) {
                pending.put(JSONObject().put("requestId", request.toString()).put("state", state))
            }
            if (read && state == "pending" && item.getString("policy") == policy && member in members) {
                val record = item.getJSONObject("visibleRecord")
                entries.put(JSONObject().put("id", request.toString()).put("bookId", record.getString("bookId"))
                    .put("occurredAt", record.getString("occurredAt")).put("content", record.getJSONObject("content"))
                    .put("pending", true))
            }
        }
        // The serialized transport executor rebuilds this view before signing.
        // Never trust a stale editor or a bridge-supplied pending flag.
        requiredBase?.requireAvailable(bases)
        // Management can end before writing or the confidential route.
        val managementMillis = if (canManage(current)) {
            grant.deadline(current.credential.getJSONObject("matters").getLong("expiresAt")).remainingMillis(now())
        } else 0L
        val stockUntil = current.credential.optLong("dutyStockUntil")
        val sources = mutableListOf<JSONObject>()
        val inventory = stock(current, references = if (stockUntil > 0) sources else null)
        // Evaluate both grants at the same instant, including the transition
        // where one expires but the other still permits a protected view.
        val sample = now()
        val declaring = dutyWindow(current)?.takeIf { it.at(sample) != null }
        val writingNotices = dutyWindow(current, true)?.takeIf { it.at(sample) != null }
        return JSONObject().put("siteName", current.attempt.grant.response.getString("siteName"))
            .put("equipment", inventory)
            .put("personalDuty", OfflineDutyHistory(grant, current.credential, sample, store.outdatedNotices()).projection(personalPending))
            .put("duty", listOfNotNull(declaring, writingNotices).minByOrNull { it.remainingMillis(sample) }?.let { window ->
                window.at(sample)?.let { capture ->
                    val canDeclare = declaring != null
                    val canWrite = writingNotices != null
                    val shareUntil = current.credential.optLong("shareUntil")
                    val share = canDeclare && shareUntil > capture.latestEpochMillis
                    val inspecting = canDeclare && stockUntil > capture.latestEpochMillis
                    val remaining = if (inspecting) minOf(window.remainingMillis(sample),
                        grant.deadline(stockUntil).remainingMillis(sample)) else window.remainingMillis(sample)
                    dutyProjection(grant.response, capture.latestEpochMillis,
                        if (share) minOf(remaining, grant.deadline(shareUntil).remainingMillis(sample)) else remaining,
                        JSONArray(dutyPending.filter {
                            if (it.getString("decision") in setOf("notice", "withdrawn")) canWrite else canDeclare
                        }), current.dutyDraft?.takeIf {
                            if (it.field("decision") in setOf("notice", "withdrawn")) canWrite else canDeclare
                        })
                        .put("canDeclare", canDeclare).put("canWriteNotice", canWrite)
                        .put("share", share).put("photos", canDeclare && grant.photos)
                        .also { projection ->
                            if (current.credential.optBoolean("dutyUnavailable")) projection.put("areas", JSONArray())
                            if (inspecting) {
                                DutyStockSnapshot(grant.response.getJSONObject("dutyStock"), checkNotNull(inventory), sources).show(projection, grant.response)
                            } else projection.optJSONObject("draft")?.remove("survey")
                            val outdated = store.outdatedNotices()
                            for (area in projection.rows("areas")) {
                                if (area.isNull("revision")) continue
                                if (area.field("book").orEmpty() in outdated) area.put("outdatedNotices", true)
                                val rows = observations[area.field("book")] ?: continue
                                showDutyObservations(projection, area, rows, capture.latestEpochMillis, canDeclare)
                            }
                        }
                        .also { current.dutyDraft = null }
                }
            })
            .put("timeZone", current.attempt.grant.response.getString("timeZone"))
            .put("attachments", (write || supplement) && grant.photos)
            .put("pngAttachments", (write || supplement) && grant.pngAttachments)
            .put("books", if (write) snapshot.getJSONArray("books") else JSONArray())
            .put("templates", if (write) snapshot.getJSONArray("templates") else JSONArray())
            .put("entries", entries.markOwnChanges(bases, false))
            .put("matters", matters?.view()?.markOwnChanges(bases, false))
            .put("changesForMillis", current.credential.optJSONObject("changes")?.let {
                grant.deadline(it.getLong("expiresAt")).remainingMillis(now())
            } ?: 0L)
            .put("manageMattersForMillis", managementMillis)
            .put("mattersTruncated", read && current.attempt.grant.response.optBoolean("mattersTruncated"))
            .put("pending", pending).also { result ->
                current.credential.optJSONObject("privateChanges")?.let { authority ->
                    val remaining = current.attempt.grant.deadline(authority.getLong("expiresAt")).remainingMillis(now())
                    if (remaining > 0) result.put("privateChanges", JSONObject()
                        .put("entries", privateEntries.markOwnChanges(bases, true)).put("pending", privatePending).put("validForMillis", remaining)
                        .put("attachments", grant.photos)
                        .put("pngAttachments", grant.pngAttachments))
                }
                if (privateScope != null && addressed != null) {
                    val remaining = grant.deadline(privateScope.getLong("expiresAt")).remainingMillis(now())
                    val canLink = write && canManage(current, true, true)
                    if (remaining > 0) result.put("privateMatters", JSONObject()
                        .put("validForMillis", remaining).put("matters", addressed.view().markOwnChanges(bases, true))
                        .put("mattersTruncated", grant.response.getJSONObject("privateMatters").getJSONObject(memberId).getBoolean("truncated"))
                        .put("pending", matterPending).put("canManageMatters", canManage(current, true))
                        .put("templates", if (canLink) snapshot.getJSONArray("confidentialTemplates") else JSONArray()))
                }
                if (confidential != null) {
                    val remaining = current.attempt.grant.deadline(confidential.getLong("expiresAt")).remainingMillis(now())
                    if (remaining > 0) result.put("confidential", JSONObject()
                        .put("validForMillis", remaining)
                        .put("routes", confidential.getJSONArray("routes"))
                        .put("canOpenMatter", canManage(current) && current.credential.has("openingTargets"))
                        .put("templates", snapshot.getJSONArray("confidentialTemplates"))
                        .put("pending", confidentialPending)
                        .put("uncertain", uncertain)
                        .put("held", confidentialHeld))
                }
                // Never create a scope, expose a historical identifier or
                // count, or borrow the current operator's recipient rights.
                for (notice in notices) {
                    val target = if (notice.scope == null) result.takeIf { read || write }
                        else result.optJSONObject(notice.scope)
                    target?.put(if (notice.state == "pdf-check") "pdfCheck" else "pdfAborted", true)
                }
            }
    }

    fun checkAttachmentSession(id: String): Boolean {
        val current = active(id)
        val response = current.attempt.grant.response
        check(current.attempt.grant.photos)
        check(current.credential.getBoolean("canWrite") ||
            current.attempt.grant.privateTargets(current.credential, now()).any { "supplemented" in actions(current, it) } ||
            (objects(response.getJSONObject("logbook"), "entries") + matterTargets(response)).any { "supplemented" in actions(current, it) })
        return current.attempt.grant.pngAttachments
    }

    private fun envelope(current: PersonalSession, capture: OfflineCaptureWindow, record: JSONObject): JSONObject {
        val grant = current.attempt.grant
        val credential = current.credential
        val proof = current.assertion
        return JSONObject().put("grant", grant.id.toString())
            .put("installation", grant.response.getString("installation")).put("endpoint", endpoint.toString())
            .put("tenant", grant.response.getString("tenant")).put("site", grant.response.getString("site"))
            .put("policy", grant.response.getString("policy"))
            .put("membership", credential.getString("membership"))
            .put("credentialFingerprint", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(proof.credentialId)))
            .put("timing", JSONObject().put("roundTripMillis", current.window.roundTripMillis)
                .put("proofAgeMillis", current.proofTime.ageMillis).put("captureAgeMillis", capture.ageMillis))
            .put("proofEarliest", current.proofTime.earliestEpochMillis).put("proofLatest", current.proofTime.latestEpochMillis)
            .put("captureEarliest", capture.earliestEpochMillis).put("captureLatest", capture.latestEpochMillis)
            .put("nonce", b64(current.attempt.fido.nonce)).put("clientDataJson", b64(proof.clientDataJson))
            .put("authenticatorData", b64(proof.authenticatorData)).put("assertionSignature", b64(proof.signature))
            .put("userHandle", b64(checkNotNull(proof.userHandle))).put("record", record)
    }

    private fun seal(payloadData: JSONObject, credential: JSONObject): JSONObject {
        val payload = payloadData.toString().toByteArray(Charsets.UTF_8)
        try {
            require(payload.size <= MAX_PAYLOAD_BYTES)
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(key.privateKey)
                update(payload)
                sign()
            }
            return JSONObject().put("ticket", credential.getString("ticket")).put("payload", b64(payload))
                .put("signature", b64(signature))
        } finally {
            payload.fill(0)
        }
    }

    fun checkEquipmentScope(id: String, site: String) {
        val current = active(id)
        check(current.attempt.grant.response.getString("site") == site)
        val rights = current.credential.getJSONObject("equipment")
        check(rights.getLong("permissions") and (1L shl 41) != 0L)
        check(current.attempt.grant.deadline(rights.getLong("expiresAt")).at(now()) != null)
    }

    private fun movementEnvelope(current: PersonalSession, capture: OfflineCaptureWindow, id: UUID, move: JSONObject): JSONObject {
        val instant = java.time.Instant.ofEpochMilli(capture.earliestEpochMillis).toString()
        val record = JSONObject().put("requestId", id.toString()).put("capturedAt", instant)
            .put("occurredAt", instant).put("confidential", false)
        return envelope(current, capture, record).put("movement", move)
    }

    // Budget the exact session proof and allow the capture time and age to
    // grow through expiry. seal() checks the final serialized bytes again.
    private fun movementBytes(current: PersonalSession, expires: Long): Int {
        val maxTime = expires / 1000 * 1000 + 999
        val window = OfflineCaptureWindow(maxTime, maxTime, expires - current.attempt.grant.response.getLong("issuedAt"))
        val empty = movementEnvelope(current, window, current.attempt.grant.id, JSONObject())
        return MAX_PAYLOAD_BYTES - empty.toString().toByteArray(Charsets.UTF_8).size + "{}".length
    }

    private fun stock(current: PersonalSession, newIds: Set<String> = emptySet(),
        references: MutableList<JSONObject>? = null, replay: UUID? = null): JSONObject? {
        val grant = current.attempt.grant
        val rights = current.credential.optJSONObject("equipment") ?: return null
        val catalog = grant.response.optJSONObject("equipment") ?: return null
        val window = grant.deadline(rights.getLong("expiresAt"))
        val time = now()
        val capture = window.at(time) ?: return null
        val view = JSONObject(catalog.toString()).put("permissions", rights.getLong("permissions"))
            .put("validForMillis", window.remainingMillis(time)).put("now", capture.earliestEpochMillis)
            .put("prepared", grant.response.getLong("issuedAt"))
            .put("latest", capture.latestEpochMillis)
            .put("movementBytes", movementBytes(current, rights.getLong("expiresAt")))
        val blocked = current.credential.optJSONArray("blocked")?.let { ids ->
            (0 until ids.length()).mapTo(hashSetOf(), ids::getString)
        }.orEmpty()
        for (item in objects(view, "items")) {
            if (item.getString("id") in blocked)
                item.getJSONObject("rules").remove("emergency")
        }
        val pending = mutableListOf<JSONObject>()
        for (request in store.pendingRequests()) {
            if (request == replay) continue
            val item = readPending(request)
            require(request.toString() !in newIds)
            if (!item.has("movement")) continue
            val lines = item.getJSONObject("movement").movementLines()
            require(lines.none { it.getString("id") in newIds })
            if (listOf("installation", "tenant", "site", "endpoint").any {
                    item.getString(it) != grant.response.getString(it)
                }) continue
            val visible = store.canShowPending(request) && item.getString("policy") == grant.response.getString("policy")
            val projected = pendingMovements(item, lines, visible, current.credential.getString("membership"))
            if (references != null && visible && item.isNull("unresolved")) {
                val payload = bytes(item.getJSONObject("submission"), "payload")
                try {
                    references.addAll(dutySources(lines, payload))
                } finally {
                    payload.fill(0)
                }
            }
            pending.addAll(projected)
        }
        projectEquipment(view, pending)
        return view
    }

    // A bridge reply can be lost after the durable append. Compare the entire
    // signed movement (including all lines, recipient, statement and ink) and
    // the original personal proof. Never take proof from an earlier login.
    private fun repeatMovement(current: PersonalSession, id: UUID, move: JSONObject, dutyRevision: String?): JSONObject {
        val prior = readPending(id)
        val submission = prior.getJSONObject("submission")
        check(prior.has("movement") && prior.field("dutyRevision") == dutyRevision &&
            prior.optString("state", "pending") == "pending" && submission.getString("ticket") == current.credential.getString("ticket"))
        val bytes = bytes(submission, "payload")
        try {
            val original = JSONObject(bytes.toString(Charsets.UTF_8))
            // Only reuse the capture interval. Rebuild every other byte from
            // this session and the request, without signing a second payload.
            val capture = OfflineCaptureWindow(original.getLong("captureEarliest"), original.getLong("captureLatest"),
                original.getJSONObject("timing").getLong("captureAgeMillis"))
            val expected = movementEnvelope(current, capture, id, move).toString().toByteArray(Charsets.UTF_8)
            try {
                check(MessageDigest.isEqual(bytes, expected))
            } finally {
                expected.fill(0)
            }
        } finally {
            bytes.fill(0)
        }
        return JSONObject().put("requestId", id.toString()).put("state", "pending")
    }

    private fun recordMovement(current: PersonalSession, move: JSONObject, dutyRevision: String?,
        persist: (() -> Unit) -> Unit): JSONObject {
        val grant = current.attempt.grant
        val lines = move.movementLines()
        val ids = lines.map { it.getString("id") }.toSet()
        require(ids.size == lines.size && ids.all { UUID.fromString(it).run { version() == 4 && toString() == it } })
        val id = UUID.fromString(move.getString("id"))
        val replay = id.takeIf { it in store.pendingRequests() }
        val view = checkNotNull(stock(current, ids, replay = replay))
        val capture = checkNotNull(current.window.at(now()))
        fun checkAuthority() {
            active(current.id)
            val window = grant.deadline(current.credential.getJSONObject("equipment").getLong("expiresAt"))
            val latest = checkNotNull(window.at(now())).latestEpochMillis
            if (dutyRevision != null) {
                check(!current.credential.optBoolean("dutyUnavailable") && dutyWindow(current)?.at(now()) != null &&
                    latest < current.credential.optLong("dutyStockUntil") &&
                    grant.response.rows("duty").any { it.field("revision") == dutyRevision })
            }
        }
        if (replay != null) {
            val receipt = repeatMovement(current, id, move, dutyRevision)
            persist { checkAuthority() }
            return receipt
        }
        check(capture.ageMillis >= current.proofTime.ageMillis)
        for (line in lines) {
            val seal = line.optJSONObject("seal")
            if (!line.isNull("label") || seal?.has("medium") == true || seal?.has("nfcDigest") == true)
                check(view.getString("labelScope") == grant.response.getString("site"))
        }
        val projection = checkMovement(view, move, capture)
        val submission = seal(movementEnvelope(current, capture, id, move), current.credential)
        val item = JSONObject().put("membership", current.credential.getString("membership"))
            .put("movement", projection).put("submission", submission).put("dutyRevision", dutyRevision)
        for (field in listOf("installation", "tenant", "site", "endpoint", "policy"))
            item.put(field, grant.response.getString(field))
        val seals = objects(view, "items").associate { it.getString("id") to it.optJSONObject("seal")?.field("last") }
        val after = lines.flatMap { listOfNotNull(it.field("previous"), it.optJSONObject("stock")?.field("previous"), seals[it.getString("item")]) }.distinct()
        require(after.none { it in ids })
        if (after.isNotEmpty()) item.put("movementAfter", JSONArray(after))
        val stored = item.toString().toByteArray(Charsets.UTF_8)
        try {
            persist {
                checkAuthority()
                store.append(id, stored)
            }
        } finally {
            stored.fill(0)
        }
        return JSONObject().put("requestId", id.toString()).put("state", "pending")
    }

    private fun dutyWindow(current: PersonalSession, notice: Boolean = false): OfflineGrantWindow? {
        val until = current.credential.optLong(if (notice) "noticeUntil" else "dutyUntil", 0L)
        if (until <= 0L || !current.credential.getBoolean("canRead")) return null
        return current.attempt.grant.deadline(until)
    }

    fun resumeDuty(id: String, membership: UUID, site: UUID, draft: JSONObject) {
        val current = active(id)
        val grant = current.attempt.grant.response
        check(current.credential.getString("membership") == membership.toString() && grant.getString("site") == site.toString())
        check(!current.credential.optBoolean("dutyUnavailable"))
        val notice = draft.field("decision") in setOf("notice", "withdrawn")
        val capture = checkNotNull(dutyWindow(current, notice)?.at(now()))
        val area = grant.rows("duty").single { it.field("book") == draft.field("book") }
        check(!area.isNull("revision"))
        if (notice) {
            current.dutyDraft = dutyNoticeDraft(area, draft, capture.latestEpochMillis)
            return
        }
        require(draft.getString("note").length <= 2000 && draft.getString("decision") in setOf("", "accepted", "refused"))
        val files = OfflineGuardFiles.prepare(draft.optJSONArray("attachments") ?: JSONArray())
        if (files.originals.length() > 0) {
            check(current.attempt.grant.photos)
            for (i in 0 until files.originals.length()) check(files.originals.getJSONObject(i).getString("source") == "captured")
        }
        val survey = draft.optJSONObject("survey")?.takeIf { it.length() > 0 }
        if (survey != null) check(current.credential.optLong("dutyStockUntil") > checkNotNull(current.window.at(now())).latestEpochMillis)
        current.dutyDraft = JSONObject().put("survey", survey).put("note", draft.getString("note")).put("attachments", files.uploads).put("decision", draft.getString("decision"))
            .put("book", draft.field("book")).put("checks", draft.optJSONObject("checks"))
    }

    private fun recordDutyChange(current: PersonalSession, request: JSONObject, persist: (() -> Unit) -> Unit): JSONObject {
        val grant = current.attempt.grant
        val member = current.credential.getString("membership")
        fun target() = OfflineDutyHistory(grant, current.credential, now(), store.outdatedNotices()).target(request)
        val row = target()
        val capture = checkNotNull(grant.deadline(row.getLong("amendUntil")).at(now()))
        check(capture.ageMillis >= current.proofTime.ageMillis)
        val (id, duty) = privateDutyChange(row, request)
        val instant = java.time.Instant.ofEpochMilli(capture.earliestEpochMillis).toString()
        val record = JSONObject().put("requestId", id.toString()).put("capturedAt", instant)
            .put("occurredAt", instant).put("confidential", false)
        val submission = seal(envelope(current, capture, record).put("duty", duty), row)
        val statement = duty.getJSONObject("statement")
        val item = JSONObject().put("membership", member).put("duty", statement).put("submission", submission)
            .put("head", request.getString("head"))
        for (field in dutyScope) item.put(field, grant.response.getString(field))
        val stored = item.toString().toByteArray(Charsets.UTF_8)
        var disposition = "pending"
        try {
            persist {
                active(current.id)
                check(target() === row)
                val existing = store.pendingRequests()
                if (id in existing) {
                    val prior = readPending(id)
                    val bound = if (prior.has("dutyReceipt")) prior.getString("retry") else dutyRetryDigest(prior)
                    check(bound == dutyRetryDigest(item))
                    disposition = prior.optString("state", "pending")
                } else {
                    check(existing.none {
                        val prior = readPending(it)
                        prior.field("membership") == member && dutyScope.all { field -> prior.field(field) == item.field(field) } &&
                            prior.optJSONObject("duty")?.field("target") == statement.getString("target")
                    })
                    store.append(id, stored, shared = false)
                }
            }
        } finally {
            stored.fill(0)
        }
        return JSONObject().put("requestId", id.toString()).put("state", disposition)
    }

    private fun recordDuty(current: PersonalSession, request: JSONObject, persist: (() -> Unit) -> Unit): JSONObject {
        val grant = current.attempt.grant.response
        if (request.getJSONObject("statement").field("decision") in dutyChanges)
            return recordDutyChange(current, request, persist)
        check(!current.credential.optBoolean("dutyUnavailable"))
        val notice = request.getJSONObject("statement").getString("decision") in setOf("notice", "withdrawn")
        val window = checkNotNull(dutyWindow(current, notice))
        val capture = checkNotNull(window.at(now()))
        check(capture.ageMillis >= current.proofTime.ageMillis)
        val (id, duty) = dutyDeclaration(grant, request, capture.latestEpochMillis, notice)
        val statement = duty.getJSONObject("statement")
        val outdated = statement.field("book").orEmpty() in store.outdatedNotices()
        check(request.optBoolean("outdatedNotices") == outdated)
        if (outdated) {
            check(statement.isNull("target"))
            duty.put("outdatedNotices", true)
        }
        val stockUntil = current.credential.optLong("dutyStockUntil")
        val inspecting = !notice && stockUntil > capture.latestEpochMillis
        if (inspecting) {
            val sources = mutableListOf<JSONObject>()
            val view = checkNotNull(stock(current, references = sources))
            val snapshot = DutyStockSnapshot(grant.getJSONObject("dutyStock"), view, sources)
            check(request.field("stockRevision") == snapshot.revision)
            val area = grant.rows("duty").single { it.field("book") == statement.field("book") }
            check(area.toString().toByteArray().size + snapshot.size <= 32000)
            snapshot.validateBookings(statement)
            snapshot.attach(duty)
            snapshot.readings(request.getJSONObject("statement"))?.let { statement.put("readings", it) }
        } else {
            check(request.isNull("stockRevision") && request.getJSONObject("statement").isNull("readings"))
            check(statement.isNull("checks") || statement.rows("checks").all { it.isNull("movement") })
        }
        val shared = request.optBoolean("shared")
        if (shared) {
            check(current.credential.optLong("shareUntil") > capture.latestEpochMillis)
            require(statement.getString("note").let { it.isNotBlank() && it.length <= 500 })
            duty.put("shared", true)
        }
        val visible = if (notice) emptyList() else store.pendingRequests().mapNotNull { source ->
            val item = readPending(source)
            if (!item.has("sharedGrant") || item.getJSONObject("duty").field("book") != statement.field("book")) null
            else dutyObservation(item, grant, current.credential.getString("membership"), store.canShowPending(source))
        }
        val activeIds = checkNotNull(duty.ids("active"))
        val provisional = dutyObservations(visible, activeIds, capture.latestEpochMillis, true)
        val expected = provisional.observationKeys()
        check(request.ids("observations").orEmpty() == expected)
        if (expected.isNotEmpty()) duty.put("provisional", provisional)
        val instant = java.time.Instant.ofEpochMilli(capture.earliestEpochMillis).toString()
        val record = JSONObject().put("requestId", id.toString()).put("capturedAt", instant)
            .put("occurredAt", instant).put("confidential", false)
        val files = OfflineGuardFiles.prepare(request.optJSONArray("attachments") ?: JSONArray())
        val photos = files.originals.length() > 0
        val payload = envelope(current, capture, record).put("duty", duty)
        if (photos) {
            check(current.attempt.grant.photos)
            for (i in 0 until files.originals.length()) check(files.originals.getJSONObject(i).getString("source") == "captured")
            payload.put("originals", files.originals)
        }
        val submission = seal(payload, current.credential)
        if (photos) submission.put("attachments", files.uploads)
        val item = JSONObject().put("membership", current.credential.getString("membership"))
            .put("duty", duty.getJSONObject("statement")).put("submission", submission)
            .put("stockRevision", request.field("stockRevision"))
            .put("photos", files.originals).put("sharedGrant", if (shared || notice) grant.getString("id") else null)
            .put("outdatedNotices", outdated)
            .put("noticeEarliest", if (notice) capture.earliestEpochMillis else null)
            .put("observations", JSONArray(expected)).put("active", duty.getJSONArray("active"))
        for (field in listOf("installation", "tenant", "site", "endpoint", "policy"))
            item.put(field, grant.getString(field))
        val stored = item.toString().toByteArray(Charsets.UTF_8)
        var disposition = "pending"
        try {
            persist {
                active(current.id)
                val latest = checkNotNull(window.at(now())).latestEpochMillis
                check(!inspecting || latest < stockUntil)
                check(!shared || latest < current.credential.optLong("shareUntil"))
                val reviewed = grant.rows("duty").single { it.field("book") == statement.field("book") }
                check(dutyNotices(reviewed, latest).map { it.getString("id") } == activeIds)
                check(dutyObservations(visible, activeIds, latest, true).observationKeys() == expected)
                if (id in store.pendingRequests()) {
                    val prior = readPending(id)
                    check(prior.has("duty"))
                    val bound = if (prior.has("dutyReceipt")) prior.getString("retry") else dutyRetryDigest(prior)
                    check(bound == dutyRetryDigest(item))
                    disposition = prior.optString("state", "pending")
                } else store.append(id, stored, shared = shared || notice)
                current.dutyDraft = null
            }
        } finally {
            stored.fill(0)
        }
        return JSONObject().put("requestId", id.toString()).put("state", disposition)
    }

    fun record(id: String, request: JSONObject, persist: (() -> Unit) -> Unit): JSONObject {
        val current = active(id)
        request.optJSONObject("duty")?.let { return recordDuty(current, it, persist) }
        request.optJSONObject("movement")?.let { return recordMovement(current, it, request.field("dutyRevision"), persist) }
        val credential = current.credential
        val grant = current.attempt.grant
        val snapshot = grant.response.getJSONObject("logbook")
        val change = request.optJSONObject("amendment")
        val kind = change?.getString("kind")
        val personal = request.optBoolean("privateChange")
        check(!personal || change != null)
        val matter = request.optJSONObject("matter")
        val operation = matter?.getString("kind")
        val privateMatter = request.optBoolean("privateMatter")
        check(!privateMatter || matter != null)
        val addressed = privateMatter && operation != "opened"
        val transition = operation == "closed" || operation == "reopened"
        val root = matter?.let { intent ->
            check(change == null && !personal && canManage(current, addressed, operation == "linked"))
            val opening = privateMatter && operation == "opened"
            check(request.has("route") == opening && request.has("recipient") == opening)
            if (operation == "opened") return@let null
            check((addressed || credential.getBoolean("canRead")) && (transition || operation == "linked"))
            val view = this.snapshot(current, PendingBase.forChange(intent, addressed))
            objects(if (addressed) view.getJSONObject("privateMatters") else view, "matters").single {
                it.getString("id") == intent.getString("entryId") && !it.optBoolean("cancelled") &&
                    it.getString("version") == intent.getString("expectedVersion") &&
                    it.optString("after") == intent.optString("after")
            }.also {
                if (transition) check(it.getString("state") == if (operation == "closed") "open" else "closed")
            }
        }
        val target = if (transition) checkNotNull(root) else change?.let {
            check(!request.has("route") && !request.has("recipient"))
            val targets = if (personal) grant.privateTargets(credential, now()) else objects(snapshot, "entries") + matterTargets(grant.response)
            targets.single { entry ->
                entry.getString("id") == it.getString("entryId") &&
                    entry.getString("version") == it.getString("expectedVersion")
            }.also { entry ->
                check(kind in actions(current, entry))
                val view = this.snapshot(current, PendingBase.forChange(it, personal))
                if (entry.optString("root") == entry.getString("id")) {
                    // A local transition may already have advanced the root.
                    check(objects(if (personal) view.getJSONObject("privateMatters") else view, "matters").any { row ->
                        row.getString("id") == entry.getString("id") && row.getString("version") == entry.getString("version")
                    })
                }
            }
        }
        val book = target?.getString("bookId") ?: request.getString("bookId")
        if (target == null) {
            check(credential.getBoolean("canWrite"))
            check(objects(snapshot, "books").any { it.getString("id") == book })
        }
        val options = if (request.has("route")) checkNotNull(confidentialOptions(current)) else null
        val route = options?.let {
            objects(it, "routes").single { choice ->
                choice.getString("route") == request.getString("route")
                    && choice.getString("membershipId") == request.getString("recipient")
            }
        }
        val template = target ?: objects(snapshot, if (route == null && !addressed) "templates" else "confidentialTemplates")
            .single { it.getString("version") == request.getString("templateVersion") }
        val form = if (transition) JSONObject() else template.getJSONObject("form")
        val prior = target?.getJSONObject("content")
        val answers = when {
            target == null || kind == "corrected" -> guardAnswers(form, request.optJSONObject("answers") ?: JSONObject())
            kind == "supplemented" -> {
                val combined = JSONObject(checkNotNull(prior).getJSONObject("answers").toString())
                val delta = request.optJSONObject("answers") ?: JSONObject()
                for (field in delta.keys()) {
                    check(!combined.has(field))
                    combined.put(field, delta.get(field))
                }
                guardAnswers(form, combined)
                delta
            }
            else -> JSONObject()
        }
        val files = OfflineGuardFiles.prepare(request.optJSONArray("attachments") ?: JSONArray(), grant.pngAttachments)
        val hasFiles = files.uploads.length() != 0
        check(!hasFiles || grant.photos)
        check(target != null || hasFiles || !form.optBoolean("attachmentsRequired"))
        check(!hasFiles || target == null || kind == "supplemented")
        val title = if (prior != null && kind != "corrected") prior.getString("title") else request.getString("title").trim()
        val notes = if (transition || kind == "flagged" || kind == "cancelled") "" else request.optString("notes").trim()
        if (kind == "supplemented") {
            require(hasFiles || answers.length() > 0 || notes.isNotBlank())
            val before = checkNotNull(prior).optString("notes")
            if (before.isNotEmpty() && notes.isNotEmpty()) require(before.length + 1 + notes.length <= 8000)
        }
        require(title.isNotEmpty() && title.length <= 160 && '\u0000' !in title && notes.length <= 8000 && '\u0000' !in notes)
        val captured = OffsetDateTime.now()
        val occurs = request.optString("occurredAt").takeIf { it.isNotBlank() && !transition && (kind == null || kind == "corrected") }
            ?.let(OffsetDateTime::parse) ?: target?.getString("occurredAt")?.let(OffsetDateTime::parse) ?: captured
        require(occurs.year in 1900..9998 && captured.year in 1900..9998)

        // Check the deadline again after validating the form and before sealing
        // the record. The submitted request ID is never replaced on retry.
        val capture = checkNotNull(current.window.at(now()))
        check(capture.ageMillis >= current.proofTime.ageMillis)
        val requestId = UUID.randomUUID()
        val content = JSONObject().put("title", title).put("notes", notes).put("answers", answers)
        require(content.toString().toByteArray(Charsets.UTF_8).size <= 40960)
        val record = JSONObject().put("requestId", requestId.toString()).put("bookId", book)
            .put("categoryId", template.getString("categoryId")).put("templateVersion", target?.getString("templateVersion") ?: template.getString("version"))
            .put("occurredAt", OCCURRED_FORMAT.format(occurs)).put("capturedAt", OCCURRED_FORMAT.format(captured))
            .put("content", content).put("confidential", route != null).put("openMatter", false)
        if (personal || addressed) record.put("confidential", true).put("route", if (addressed) "matter" else "entry")
            .put("expectedRecipient", credential.getString("membership"))
        if (route != null) record.put("route", route.getString("route")).put("expectedRecipient", route.getString("membershipId"))
        val payloadData = envelope(current, capture, record)
        if (matter != null) {
            val op = JSONObject().put("kind", operation).put("entryId", root?.getString("id") ?: requestId.toString())
                .put("expectedVersion", root?.getString("version") ?: requestId.toString())
            if (transition) {
                val reason = matter.optString("reason").trim()
                require(reason.length <= 2000 && '\u0000' !in reason)
                if (reason.isNotEmpty()) op.put("reason", reason)
            }
            payloadData.put("amendment", op)
            if (root != null) {
                if (root.has("after")) payloadData.put("matterAfter", root.getString("after"))
                if (addressed) {
                    val roots = grant.response.getJSONObject("privateMatters").getJSONObject(credential.getString("membership"))
                    val confirmed = objects(roots, "entries").singleOrNull { it.getString("id") == root.getString("id") }
                    payloadData.put("routeRevision", op.getString("expectedVersion"))
                    if (confirmed != null) {
                        payloadData.put("target", confirmed.getString("target"))
                            .put("originalMember", confirmed.getString("originalMember"))
                    } else {
                        val original = readPending(UUID.fromString(root.getString("id")))
                        payloadData.put("target", original.getString("openingTarget"))
                            .put("originalMember", original.getString("membership"))
                    }
                } else if (!root.has("after")) payloadData.put("target", objects(grant.response, "matters").single {
                    it.getString("id") == root.getString("id")
                }.getString("target"))
            }
        } else if (target != null) {
            val reason = checkNotNull(change).optString("reason").trim()
            require(reason.length <= 2000 && '\u0000' !in reason && (kind == "supplemented" || reason.isNotBlank()))
            val amendment = JSONObject().put("entryId", target.getString("id"))
                .put("expectedVersion", target.getString("version")).put("kind", kind)
            if (target.has("root")) amendment.put("matterId", target.getString("root"))
            if (reason.isNotEmpty()) amendment.put("reason", reason)
            payloadData.put("amendment", amendment).put("target", target.getString("target"))
            if (personal) payloadData.put("originalMember", target.getString("originalMember"))
                .put("routeRevision", target.getString("version"))
        }
        if (hasFiles) payloadData.put("originals", files.originals)
        if (options != null) payloadData.put("routeRevision", options.getString("revision"))
        val submission = seal(payloadData, credential)
        if (hasFiles) submission.put("attachments", files.uploads)
        val stored = JSONObject().put("site", grant.response.getString("site"))
            .put("installation", grant.response.getString("installation")).put("endpoint", endpoint.toString())
            .put("tenant", grant.response.getString("tenant"))
            .put("policy", grant.response.getString("policy"))
            .put("membership", credential.getString("membership")).put("submission", submission)
            .apply {
                if ((0 until files.originals.length()).any { files.originals.getJSONObject(it).getString("type") == "image/png" })
                    put("requiresPng", true)
                if (matter != null) {
                    put("matterGrant", grant.id.toString())
                    if (privateMatter) {
                        val recipient = record.getString("expectedRecipient")
                        val approval = options ?: credential.getJSONObject("privateMatters")
                        put("confidential", true)
                        put("recipient", recipient)
                        put("authority", approval.getString("authority"))
                        put("expiresAt", if (route != null) minOf(approval.getLong("expiresAt"),
                            credential.getJSONObject("matters").getLong("expiresAt")) else approval.getLong("expiresAt"))
                        if (route != null) {
                            put("openingTarget", credential.getJSONObject("openingTargets").getString(recipient))
                            put("route", route.getString("route"))
                        }
                    }
                    put("visibleRecord", record)
                    put("amendment", payloadData.getJSONObject("amendment"))
                    if (payloadData.has("matterAfter")) put("matterAfter", payloadData.getString("matterAfter"))
                } else if (target != null) {
                    put("amendment", payloadData.getJSONObject("amendment"))
                    if (personal) {
                        val approval = credential.getJSONObject("privateChanges")
                        put("confidential", true)
                        put("authority", approval.getString("authority"))
                        put("expiresAt", approval.getLong("expiresAt"))
                        put("recipient", credential.getString("membership"))
                    }
                } else if (route == null) {
                    put("visibleRecord", record)
                } else {
                    put("confidential", true)
                    val approval = checkNotNull(options)
                    put("authority", approval.getString("authority"))
                    put("expiresAt", approval.getLong("expiresAt"))
                    put("route", route.getString("route"))
                    put("recipient", route.getString("membershipId"))
                }
            }.toString().toByteArray(Charsets.UTF_8)
        try {
            persist {
                active(id)
                if (route != null) check(confidentialOptions(current) != null)
                if (matter != null) check(canManage(current, addressed, operation == "linked")) else if (target != null) check(kind in actions(current, target))
                store.append(requestId, stored, shared = matter != null || route == null && target == null)
            }
        } finally {
            stored.fill(0)
        }
        return JSONObject().put("requestId", requestId.toString()).put("state", "pending")
    }

    // Do not renew a grant in the background. Include only duty originals,
    // bookings from that workflow and the movements needed by those records.
    internal fun sendDuty(historical: Boolean = false, stopped: () -> Boolean): Boolean {
        val transfers = DutyTransfers(endpoint)
        var incomplete = false
        for (request in store.pendingRequests()) {
            if (stopped()) return true
            val item = runCatching { readPending(request) }.getOrNull()
            if (item == null) incomplete = true else transfers.include(request, item)
        }
        val candidates = transfers.selected(incomplete)
        if (candidates.isEmpty()) return incomplete
        reconcile(null, false, selected = candidates, stopped = stopped, historical = historical)
        // Retry through JobScheduler backoff, never spin on a damaged file.
        return incomplete || store.pendingRequests().any {
            it in candidates && readPending(it).optString("state", "pending") == "pending"
        }
    }

    private fun reconcile(refreshed: Grant?, withdrawn: Boolean, acknowledged: MutableMap<UUID, List<String>>? = null,
        selected: Map<UUID, List<UUID>>? = null, stopped: () -> Boolean = { false }, historical: Boolean = false): Boolean {
        var changed = false
        val requests = (selected?.keys ?: store.pendingRequests()).sorted()
        val after = lastSubmission?.let { last -> requests.indexOfFirst { it > last } } ?: 0
        val start = after.coerceAtLeast(0)
        // Retain only the dependency edges, never an entire batch of originals in memory.
        val received = mutableSetOf<UUID>()
        val owners = mutableMapOf<UUID, UUID>()
        val dependencies = mutableMapOf<UUID, List<UUID>>()
        if (selected == null) for (id in requests) {
            // Local cancellation does not require connectivity or a new grant.
            val item = runCatching { store.pendingItem(id, key.certificate.publicKey, settleUnsent = true) }.getOrNull() ?: continue
            if (item.has("dutyReceipt") || item.optString("state") == "pdf-aborted") {
                received.add(id)
                continue
            }
            val movement = item.optJSONObject("movement")
            if (movement != null && !movement.isNull("additional")) {
                for (line in movement.rows("additional")) owners[UUID.fromString(line.getString("id"))] = id
            }
            // Older outbox files use the single custody and seal fields.
            val links = item.ids("movementAfter") ?: listOfNotNull(item.field("matterAfter"), item.field("sealAfter"))
            if (links.isNotEmpty()) dependencies[id] = links.map(UUID::fromString)
        }
        if (noDefaultNetwork()) return false
        // A later return or inspection references its own line ID, but the
        // earlier group can only be transferred under its first request ID.
        val predecessors = selected ?: dependencies.mapValues { (_, ids) -> ids.map { owners[it] ?: it }.distinct() }
        val batch = causalOrder((requests.drop(start) + requests.take(start)).filterNot { it in received }, predecessors).take(20)
        val blocked = mutableSetOf<UUID>()
        for (request in batch) {
            if (stopped() || noDefaultNetwork()) break
            lastSubmission = request
            val item = runCatching { readPending(request) }.getOrNull()
            if (item?.field("state") == "pdf-check") {
                // Even a rejected, hidden or previously authorized envelope may
                // have committed before a lost reply. Never post it again.
                try {
                    retirePdf(request, item)
                } catch (_: IOException) {
                    // A legacy peer, interruption or mismatched reply is not a
                    // verdict. Retry only the probe; independent photos proceed.
                }
                if (request in store.pendingRequests()) blocked.add(request) else changed = true
                continue
            }
            if (item == null || item.optString("state") in setOf("rejected", "pdf-aborted") ||
                predecessors[request].orEmpty().any { it in blocked }) {
                blocked.add(request)
                continue
            }
            try {
                if (item.has("amendment") || item.optBoolean("confidential")) {
                    if (item.has("matterGrant")) store.hidePending(request)
                    reconcilePrivate(request, item, refreshed, withdrawn)
                    if (item.has("amendment")) {
                        if (request !in store.pendingRequests()) changed = true
                        else if (item.has("matterGrant") && item.optString("state") !in setOf("withheld", "clarification"))
                            blocked.add(request)
                    }
                    continue
                }
                if (!ordinaryTransferAvailable(item, refreshed)) {
                    blocked.add(request)
                    continue
                }
                // A lost response or process death can follow a committed
                // withdrawal. Mark this area before the first network write.
                if (!historical) store.markNoticeTransfer(item)
                // A withheld response can be lost. Once the transfer starts
                // the server is the authority for ordinary journal visibility.
                store.hidePending(request)
                val receipt = sendRequest("${WorkTransport.API}/offline/submit", "POST",
                    item.getJSONObject("submission").put("reviewReceipt", true))
                UUID.fromString(receipt.getString("entryId"))
                UUID.fromString(receipt.getString("version"))
                val state = receipt.optString("state", "accepted")
                if (item.has("duty") && (receipt.field("entryId") != request.toString() ||
                        receipt.field("version") != request.toString() || receipt.field("state") !in setOf("accepted", "withheld"))) break
                val movement = item.optJSONObject("movement")
                if (movement != null) {
                    if (receipt.field("entryId") != request.toString() || receipt.field("version") != request.toString() ||
                        selected != null && receipt.isNull("state")) break
                    if (!movement.isNull("additional")) {
                        val unresolved = runCatching { withheldLines(movement, receipt) }.getOrNull() ?: break
                        if (unresolved.isNotEmpty() && acknowledged != null) {
                            if (item.ids("unresolved") != unresolved) {
                                acknowledged[request] = unresolved
                                changed = true
                            }
                            continue
                        }
                    }
                }
                when (state) {
                    "accepted", "declined", "purged" -> {
                        // The prepared history and notices predate this submission.
                        if (item.has("duty")) changed = true
                        if (movement != null && selected != null && !historical) {
                            // The local catalog still predates this receipt. Keep the
                            // hidden original until foreground reconciliation can
                            // refresh stock. A restart must not offer a second issue.
                            saveDisposition(request, item, "transferred")
                        } else if (movement != null && acknowledged != null) {
                            acknowledged[request] = emptyList()
                            changed = true
                        } else store.removeAccepted(request)
                    }
                    "withheld", "clarification" -> {
                        if (item.has("movement")) changed = item.optString("state") != state || changed
                        if (item.has("duty")) {
                            val retained = withheldDutyReceipt(request, item).toString().toByteArray(Charsets.UTF_8)
                            try {
                                store.markHeld(request, retained)
                            } finally {
                                retained.fill(0)
                            }
                        } else saveDisposition(request, item, state)
                    }
                    else -> break
                }
            } catch (failure: WorkRequestException) {
                blocked.add(request)
                if (failure.status !in setOf(400, 401, 403, 404, 409, 422)) break
                // Without a positive PNG negotiation, an older peer's 422
                // cannot establish that the sealed original is invalid.
                if (failure.status == 422 && item.optBoolean("requiresPng") && refreshed?.pngAttachments != true) continue
                if (item.optBoolean("confidential") && failure.status in setOf(403, 409)) {
                    saveDisposition(request, item, "held")
                } else if (failure.status == 422) saveDisposition(request, item, "rejected")
                else if (!item.has("state") || item.has("amendment") && failure.status == 403) saveDisposition(request, item, "held")
            } catch (_: IOException) {
                break
            }
        }
        return changed
    }

    private fun retirePdf(request: UUID, item: JSONObject) {
        val probe = runCatching { privateProbe(request, item, register = false, retirePdf = true) }.getOrNull() ?: return
        val bound = item.field("endpoint") == endpoint.toString()
        if (bound) store.hidePending(request)
        val reply = sendRequest("${WorkTransport.API}/offline/receipt", "POST", probe)
        if (!bound) return // Neither a receipt nor the current login repairs a contradictory local binding.
        when (privateReceiptState(probe, reply)) {
            "pdf-closed" -> store.removeAccepted(request)
            "pdf-aborted" -> saveDisposition(request, pdfCancellation(item), "pdf-aborted")
        }
    }

    // A current negative capability defers only the upload, never a receipt.
    // Grantless reconnects (including custody-only recovery) send evidence
    // under the sealed ticket. The server checks admission and original proof;
    // no grant is loaded, renewed or inferred from a transfer.
    private fun ordinaryTransferAvailable(item: JSONObject, refreshed: Grant?): Boolean =
        !item.optBoolean("requiresPng") || refreshed == null || refreshed.transportAvailable(item, now())

    private fun reconcilePrivate(request: UUID, item: JSONObject, refreshed: Grant?, withdrawn: Boolean) {
        val submission = item.getJSONObject("submission")
        fun maySend(): Boolean = refreshed != null && item.optString("state") != "held" &&
            (refreshed.permitsLateTransfer(item, now()) || refreshed.permitsPrivateTransfer(item, now()))
        val permitted = maySend()
        // A stale transfer window or temporarily unavailable attachment
        // service still permits a receipt probe. Retry with a fresh grant.
        val registration = item.optBoolean("confidential") &&
            (withdrawn || !permitted && refreshed?.transportAvailable(item, now()) == true)
        val probe = try {
            privateProbe(request, item, registration)
        } catch (_: IllegalArgumentException) {
            return
        } catch (_: IllegalStateException) {
            return
        } catch (_: org.json.JSONException) {
            return
        }
        val receipt = sendRequest("${WorkTransport.API}/offline/receipt", "POST", probe)
        if (item.has("amendment") && !item.optBoolean("confidential")) {
            var status = privateReceiptState(probe, receipt)
            if (status == "unconfirmed" && ordinaryTransferAvailable(item, refreshed)) {
                saveDisposition(request, item, "uncertain")
                sendRequest("${WorkTransport.API}/offline/submit", "POST", submission.put("reviewReceipt", true))
                status = privateReceiptState(probe, sendRequest("${WorkTransport.API}/offline/receipt", "POST", probe))
            }
            when (status) {
                "accepted", "declined", "purged" -> store.removeAccepted(request)
                "withheld", "clarification" -> saveDisposition(request, item, status)
            }
            return
        }
        val state = privateReceiptState(probe, receipt)
        if (state in setOf("accepted", "archived", "purged")) {
            store.removeAccepted(request)
            return
        }
        // A digest-only exchange is possible even after withdrawal. The
        // original still needs a fresh grant or a case-specific archive lease.
        if (refreshed == null && !withdrawn) return
        val transfer = JSONObject(submission.toString())
        if (state == "authorized") {
            transfer.put("archive", UUID.fromString(receipt.getString("approval")).toString())
        } else if (!permitted || !maySend()) {
            if (registration) saveDisposition(request, item, "held")
            return
        }
        saveDisposition(request, item, "uncertain")
        sendRequest("${WorkTransport.API}/offline/submit", "POST", transfer)
        // Only a matching committed receipt permits removal. A lost response
        // leaves exactly the same encrypted original available on next start.
        val confirmed = sendRequest("${WorkTransport.API}/offline/receipt", "POST", probe)
        if (privateReceiptState(probe, confirmed) in setOf("accepted", "archived", "purged")) store.removeAccepted(request)
    }

    private fun saveDisposition(request: UUID, item: JSONObject, state: String, unresolved: List<String>? = null) {
        if (item.optString("state") == state && unresolved == null) return
        if (unresolved != null) item.put("unresolved", JSONArray(unresolved))
        val retained = item.put("state", state).toString().toByteArray(Charsets.UTF_8)
        try {
            store.markHeld(request, retained)
        } finally {
            retained.fill(0)
        }
    }

    // A held status contains no upload. Only the same active installation,
    // device, tenant and site can release it after actual server erasure.
    private fun clearDutyReceipts(grant: JSONObject) {
        val scope = listOf("installation", "endpoint", "tenant", "site")
        val references = mutableMapOf<String, UUID>()
        for (request in store.pendingRequests()) {
            val item = runCatching { readPending(request) }.getOrNull() ?: continue
            val receipt = item.optJSONObject("dutyReceipt") ?: continue
            if (item.has("submission") || item.field("state") != "withheld" || receipt.field("state") != "withheld" ||
                receipt.field("requestId") != request.toString() || scope.any { item.field(it) != grant.field(it) }) continue
            val member = runCatching { UUID.fromString(item.getString("membership")) }.getOrNull() ?: continue
            val bytes = ByteBuffer.allocate(48)
            for (id in listOf(member, endpoint, request)) bytes.putLong(id.mostSignificantBits).putLong(id.leastSignificantBits)
            val reference = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes.array()))
            references[reference] = request
        }
        for (batch in references.keys.chunked(128)) {
            if (noDefaultNetwork()) return
            val challenge = UUID.randomUUID().toString()
            val probe = JSONObject().put("challenge", challenge).put("references", JSONArray(batch))
            val response = try {
                sendRequest("${WorkTransport.API}/offline/duty-closures", "POST", probe)
            } catch (_: IOException) {
                return
            }
            if (response.field("challenge") != challenge || scope.any { response.field(it) != grant.field(it) }) return
            val cleared = runCatching { response.ids("cleared") }.getOrNull() ?: return
            if (!batch.containsAll(cleared) || cleared.distinct().size != cleared.size) return
            for (reference in cleared) store.removeAccepted(references.getValue(reference))
        }
    }

    private fun readPending(id: UUID): JSONObject = store.pendingItem(id, key.certificate.publicKey)

    private fun active(id: String): PersonalSession {
        val current = checkNotNull(session)
        if (current.window.at(now()) == null) {
            clear()
            error("Offline grant expired")
        }
        check(current.id == id)
        return current
    }

    private fun confidentialOptions(current: PersonalSession): JSONObject? =
        current.credential.optJSONObject("confidential")?.takeIf {
            current.attempt.grant.deadline(it.getLong("expiresAt")).at(now()) != null
        }

    private fun checkResponse(response: JSONObject) {
        check(response.getString("endpoint") == endpoint.toString())
        check(response.getString("rpId") == WorkTransport.HOST)
    }

    private fun loadGrant(): Grant? {
        val encoded = store.readAuthority() ?: return null
        try {
            val persisted = JSONObject(encoded.toString(Charsets.UTF_8))
            val boot = persisted.getInt("boot")
            val response = persisted.getJSONObject("grant")
            // Upgrade retires only the prior clock contract, never its outbox.
            if (!response.has("timeChallenge")) return null
            checkResponse(response)
            return Grant(response, WorkBootTime(boot, persisted.getLong("started")), WorkBootTime(boot, persisted.getLong("received")))
        } finally {
            encoded.fill(0)
        }
    }

    private fun now() = checkNotNull(WorkBootTime.read(context))

    companion object {
        // Both scheduled paths use the same job network. Each binding still
        // supplies its own certificate and outbox. No foreground grant request.
        internal fun sendBoundDuty(context: Context, binding: EndpointBinding, route: DutyJobNetwork<*>, historical: Boolean,
            send: (KeyStore.PrivateKeyEntry, String, JSONObject?) -> JSONObject = { entry, path, body ->
                WorkTransport(entry, route).request(path, "POST", body)
            }): Boolean {
            val entry = binding.entry()
            return OfflineWork(context, binding.id, entry, route::unavailable) { path, method, body ->
                check(method == "POST" && path == "${WorkTransport.API}/offline/submit")
                send(entry, if (historical) recoveryPath(path) else path, body)
            }.sendDuty(historical) { route.stopped }
        }

        internal fun recover(context: Context, binding: EndpointBinding,
            noNetwork: () -> Boolean = { context.hasNoDefaultNetwork() },
            send: (KeyStore.PrivateKeyEntry, String, JSONObject?) -> JSONObject = { entry, path, body ->
                WorkTransport(entry).request(path, "POST", body)
            }) {
            val entry = binding.entry()
            val work = OfflineWork(context, binding.id, entry, noNetwork) { path, method, body ->
                check(method == "POST")
                send(entry, recoveryPath(path), body)
            }
            work.lastSubmission = recoveryCursor[binding.id]
            work.reconcile(null, withdrawn = true, historical = true)
            work.lastSubmission?.let { recoveryCursor[binding.id] = it }
        }

        private const val MAX_PAYLOAD_BYTES = 65_536
        private val recoveryCursor = mutableMapOf<UUID, UUID>()
        private val OCCURRED_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSSSSxxx")
        private fun b64(value: ByteArray) = Base64.getEncoder().encodeToString(value)
        private fun bytes(json: JSONObject, field: String) = Base64.getDecoder().decode(json.getString(field))
        private fun objects(json: JSONObject, field: String): List<JSONObject> =
            json.getJSONArray(field).let { array -> (0 until array.length()).map(array::getJSONObject) }
    }
}

internal fun recoveryPath(path: String): String = when (path) {
    "${WorkTransport.API}/offline/receipt" -> path
    "${WorkTransport.API}/offline/submit" -> "$path?custody=true"
    else -> error("Unsupported historical operation")
}

internal fun privateMatterPermission(authority: JSONObject, link: Boolean): Boolean {
    val required = (1L shl 18) or (1L shl 32) or (1L shl 30) or (if (link) (1L shl 31) or (1L shl 25) else 0L)
    return authority.getLong("permissions") and required == required
}

private const val NO_RECIPIENT = "00000000-0000-0000-0000-000000000000"

internal fun pdfCancellation(item: JSONObject): JSONObject = JSONObject().apply {
    for (field in listOf("installation", "endpoint", "tenant", "site", "membership", "confidential"))
        put(field, item.opt(field))
    if (item.optBoolean("confidential") && item.has("amendment")) {
        put("amendment", JSONObject().put("kind", item.getJSONObject("amendment").getString("kind")))
        if (item.has("matterGrant")) put("matterGrant", true)
    }
}

// The file is authenticated for this endpoint and request. Older writers
// duplicated only site, policy and membership outside the signed capture.
// Complete the in-memory projection only; never borrow a current grant or
// alter the original submission. A discrepancy cannot prove non-delivery.
internal fun bindGuardPdf(request: UUID, endpoint: UUID, signer: PublicKey, item: JSONObject): Boolean = runCatching {
    val submission = item.getJSONObject("submission")
    val payload = Base64.getDecoder().decode(submission.getString("payload"))
    try {
        check(Signature.getInstance("SHA256withECDSA").run {
            initVerify(signer)
            update(payload)
            verify(Base64.getDecoder().decode(submission.getString("signature")))
        })
        val capture = JSONObject(payload.toString(Charsets.UTF_8))
        val record = capture.getJSONObject("record")
        check(record.getString("requestId") == request.toString() && capture.getString("endpoint") == endpoint.toString())
        for (field in listOf("site", "policy", "membership")) {
            check(!capture.field(field).isNullOrBlank() && capture.field(field) == item.field(field))
        }
        val scope = listOf("installation", "endpoint", "tenant")
        for (field in scope) {
            check(!capture.field(field).isNullOrBlank() && (!item.has(field) || item.field(field) == capture.field(field)))
        }
        check(record.getBoolean("confidential") == item.optBoolean("confidential"))
        check(record.field("expectedRecipient") == item.field("recipient"))
        check(!item.has("route") || item.field("route") == record.field("route"))
        check(!item.has("visibleRecord") || item.getJSONObject("visibleRecord").toString() == record.toString())
        check(item.opt("amendment")?.toString() == capture.opt("amendment")?.toString())
        check(item.field("matterAfter") == capture.field("matterAfter"))
        if (item.has("matterGrant")) check(item.getString("matterGrant") == capture.getString("grant"))
        for (field in scope) item.put(field, capture.getString(field))
        true
    } finally { payload.fill(0) }
}.getOrDefault(false)

internal fun hasGuardPdf(item: JSONObject): Boolean {
    if (item.has("duty") || item.has("movement")) return false
    val submission = item.optJSONObject("submission") ?: return false
    if (!submission.has("attachments") && !submission.has("payload")) return false
    val payload = Base64.getDecoder().decode(submission.getString("payload"))
    try {
        val claims = JSONObject(payload.toString(Charsets.UTF_8)).optJSONArray("originals")
        if (claims != null && (0 until claims.length()).any { claims.getJSONObject(it).field("type") == "application/pdf" })
            return true
        // Also stop on disagreeing local bytes. A mismatch cannot authorize deletion.
        val files = submission.optJSONArray("attachments") ?: return false
        return (0 until files.length()).any { index ->
            val start = Base64.getDecoder().decode(files.getJSONObject(index).getString("bytes").take(8))
            try { start.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray()) } finally { start.fill(0) }
        }
    } finally {
        payload.fill(0)
    }
}

internal fun privateProbe(request: UUID, item: JSONObject, register: Boolean, retirePdf: Boolean = false): JSONObject {
    val submission = item.getJSONObject("submission")
    val payload = Base64.getDecoder().decode(submission.getString("payload"))
    try {
        val capture = JSONObject(payload.toString(Charsets.UTF_8))
        val record = capture.getJSONObject("record")
        check(record.getString("requestId") == request.toString())
        if (item.has("amendment")) {
            val change = capture.getJSONObject("amendment")
            check(change.optString("matterId") == item.getJSONObject("amendment").optString("matterId"))
            check(listOf("entryId", "expectedVersion", "kind").all {
                change.getString(it) == item.getJSONObject("amendment").getString(it)
            })
        }
        val opening = item.optJSONObject("amendment")?.optString("kind") == "opened"
        val recipient = if ((retirePdf || item.has("amendment")) && !item.optBoolean("confidential")) {
            check(!register && !record.getBoolean("confidential") && !record.has("expectedRecipient"))
            NO_RECIPIENT
        } else {
            if (opening) {
                check(item.has("matterGrant") && !capture.has("target") &&
                    record.getString("route") in setOf("primary", "alternate"))
            } else if (item.has("amendment")) {
                val route = if (item.has("matterGrant")) "matter" else "entry"
                check(record.getString("route") == route && item.getString("recipient") == capture.getString("membership"))
                check(capture.getString("routeRevision") == capture.getJSONObject("amendment").getString("expectedVersion"))
            }
            check(record.getBoolean("confidential") && record.getString("expectedRecipient") == item.getString("recipient"))
            item.getString("recipient")
        }
        val claims = capture.optJSONArray("originals") ?: JSONArray()
        val actual = OfflineGuardFiles.sealedOriginals(submission.optJSONArray("attachments") ?: JSONArray(),
            item.optBoolean("requiresPng"))
        check(actual.length() == claims.length())
        for (index in 0 until actual.length()) {
            val file = actual.getJSONObject(index)
            val claim = claims.getJSONObject(index)
            check(listOf("sha256", "type", "length", "source", "capturedAt").all { file.opt(it) == claim.opt(it) })
        }
        check(retirePdf == (0 until claims.length()).any { claims.getJSONObject(it).field("type") == "application/pdf" })
        check(!retirePdf || !register)
        return JSONObject().put("request", request.toString()).put("recipient", recipient)
            .apply {
                if (!opening && item.has("amendment") && recipient != NO_RECIPIENT) put("target", capture.getString("target"))
                if (retirePdf) put("retirePdf", true)
            }
            .put("ticket", submission.getString("ticket")).put("signature", submission.getString("signature"))
            .put("digest", Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(payload)))
            .put("register", register)
    } finally {
        payload.fill(0)
    }
}

internal fun privateReceiptState(probe: JSONObject, response: JSONObject): String {
    if (response.optString("request") != probe.getString("request") ||
        response.optString("digest") != probe.getString("digest")) throw IOException("Unconfirmed receipt")
    val state = response.optString("state")
    val valid = if (probe.optBoolean("retirePdf")) setOf("pdf-closed", "pdf-aborted")
    else if (probe.optString("recipient") == NO_RECIPIENT)
        setOf("accepted", "withheld", "clarification", "declined", "unconfirmed", "purged")
    else setOf("accepted", "archived", "authorized", "unconfirmed", "purged")
    if (state !in valid) throw IOException("Unknown receipt")
    return state
}
