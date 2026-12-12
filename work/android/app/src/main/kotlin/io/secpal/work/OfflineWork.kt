// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.net.ConnectivityManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.HexFormat
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal fun Context.hasNoDefaultNetwork(): Boolean =
    getSystemService(ConnectivityManager::class.java)?.let { it.activeNetwork == null } == true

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

    internal class Grant(
        val response: JSONObject,
        private val request: WorkBootTime,
        private val receipt: WorkBootTime,
    ) {
        val id: UUID = UUID.fromString(response.getString("id"))
        val window = deadline(response.getLong("expiresAt"))
        val credentials: JSONArray = response.getJSONArray("credentials")

        fun permitsPrivateTransfer(item: JSONObject, now: WorkBootTime): Boolean {
            val authority = item.optString("authority")
            if (authority.isEmpty() || window.at(now) == null) return false
            if (item.getJSONObject("submission").has("attachments") && !response.optBoolean("attachments")) return false
            for (credential in objects(response, "credentials")) {
                if (credential.getString("membership") != item.getString("membership")) continue
                if (credential.optJSONObject("staticNfc") != null) continue
                val options = credential.optJSONObject("confidential") ?: continue
                if (options.optString("authority") != authority) continue
                val expires = minOf(item.optLong("expiresAt"), options.getLong("expiresAt"))
                if (expires <= response.getLong("issuedAt") || deadline(expires).at(now) == null) return false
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
        val grant: Grant,
        val credential: JSONObject,
        val assertion: OfflineFidoAssertion?,
        val nonce: ByteArray?,
        val window: OfflineGrantWindow,
        val proofTime: OfflineCaptureWindow,
    )

    fun prepare(onStatus: (JSONObject) -> Unit): JSONObject {
        var withdrawn = false
        val refreshed = if (noDefaultNetwork()) null else try {
            refresh()
        } catch (failure: IOException) {
            withdrawn = failure is WorkRequestException && failure.status in setOf(401, 403, 404, 409)
            null
        }
        val result = status()
        onStatus(result)
        // The sender is the endpoint. Each record carries the original proof,
        // independent of the person currently using the phone.
        reconcile(refreshed, withdrawn)
        return result
    }

    // A successful response replaces older authority even if there are no
    // eligible users left in the new snapshot.
    private fun refresh(): Grant {
        val started = now()
        try {
            val response = sendRequest("${WorkTransport.API}/offline/grant?attachments=true&confidential=true", "GET", null)
            val received = now()
            checkResponse(response)
            val grant = Grant(response, started, received)
            clear()
            val persisted = JSONObject().put("boot", started.bootCount)
                .put("started", started.elapsedMillis).put("received", received.elapsedMillis)
                .put("grant", grant.response).toString().toByteArray(Charsets.UTF_8)
            try {
                store.replaceAuthority(persisted)
                return grant
            } finally {
                persisted.fill(0)
            }
        } catch (failure: WorkRequestException) {
            if (failure.status in setOf(401, 403, 404, 409)) {
                clear()
                store.invalidateAuthority()
            }
            throw failure
        }
    }

    fun status(): JSONObject {
        val current = session
        if (current != null) {
            val remaining = current.window.remainingMillis(now())
            if (remaining > 0) return JSONObject().put("sessionId", current.id).put("validForMillis", remaining)
            clear()
        }
        val grant = loadGrant()
        val eligible = grant?.let { eligible(it, now()) }.orEmpty()
        return JSONObject().put("ready", eligible.any { it.optJSONObject("staticNfc") == null })
            .put("nfcReady", eligible.any { it.optJSONObject("staticNfc") != null })
    }

    fun begin(): Attempt {
        clear()
        val grant = checkNotNull(loadGrant())
        val started = now()
        check(grant.window.at(started) != null)
        val eligibleHandles = eligible(grant, started)
            .filter { it.optJSONObject("staticNfc") == null }
            .map { bytes(it, "userHandle") }
        check(eligibleHandles.isNotEmpty())
        val proof = OfflineFidoProof(WorkTransport.ORIGIN, grant.response.getString("rpId"), grant.id, eligibleHandles)
        return Attempt(grant, proof)
    }

    fun finish(attempt: Attempt, assertion: OfflineFidoAssertion): JSONObject {
        check(session == null && loadGrant()?.id == attempt.grant.id)
        val credential = (0 until attempt.grant.credentials.length()).map(attempt.grant.credentials::getJSONObject).single {
            it.optJSONObject("staticNfc") == null && bytes(it, "credential").contentEquals(assertion.credentialId)
        }
        check(credential.getString("id") == attempt.grant.id.toString())
        val key = OfflineFidoCredential(bytes(credential, "credential"), bytes(credential, "publicKey"), bytes(credential, "userHandle"))
        check(attempt.fido.verifies(key, assertion))
        return startSession(attempt.grant, credential, assertion, attempt.fido.nonce)
    }

    fun beginNfc(): Grant {
        clear()
        val grant = checkNotNull(loadGrant())
        check(eligible(grant, now()).any { it.optJSONObject("staticNfc") != null })
        return grant
    }

    fun finishNfc(grant: Grant, identifier: ByteArray): JSONObject {
        check(session == null && loadGrant()?.id == grant.id)
        val credential = matchStaticNfc(eligible(grant, now()), identifier)
        check(credential.getString("id") == grant.id.toString())
        return startSession(grant, credential, null, null)
    }

    private fun eligible(grant: Grant, time: WorkBootTime): List<JSONObject> =
        if (grant.window.at(time) == null) emptyList() else objects(grant.response, "credentials")
            .filter { grant.deadline(it.getLong("expiresAt")).at(time) != null }

    private fun startSession(grant: Grant, credential: JSONObject, proof: OfflineFidoAssertion?, nonce: ByteArray?): JSONObject {
        val window = grant.deadline(credential.getLong("expiresAt"))
        val time = checkNotNull(window.at(now()))
        session = PersonalSession(UUID.randomUUID().toString(), grant, credential, proof, nonce, window, time)
        return status()
    }

    fun clear() {
        session = null
    }

    fun snapshot(id: String): JSONObject {
        val current = active(id)
        val snapshot = current.grant.response.getJSONObject("logbook")
        val read = current.credential.getBoolean("canRead")
        val write = current.credential.getBoolean("canWrite")
        val confidential = confidentialOptions(current)
        val entries = if (read) JSONArray(snapshot.getJSONArray("entries").toString()) else JSONArray()
        val pending = JSONArray()
        var confidentialPending = false
        var confidentialHeld = false
        var uncertain = false
        val site = current.grant.response.getString("site")
        val policy = current.grant.response.getString("policy")
        val roster = objects(current.grant.response, "credentials")
        val members = roster.map { it.getString("membership") }.toSet()
        val nfcRevisions = eligible(current.grant, now()).mapNotNull { it.optJSONObject("staticNfc")?.getString("revision") }.toSet()
        for (request in store.pendingRequests()) {
            val item = runCatching { readPending(request) }.getOrNull() ?: continue
            if (item.getString("site") != site) continue
            val member = item.getString("membership")
            val storedState = item.optString("state", if (item.optBoolean("held")) "held" else "pending")
            if (item.optBoolean("confidential")) {
                if (confidential != null && member == current.credential.getString("membership")) {
                    when (storedState) {
                        "pending" -> confidentialPending = true
                        "uncertain" -> uncertain = true
                        else -> confidentialHeld = true
                    }
                }
                continue
            }
            val nfcRevision = item.optString("nfcRevision").takeUnless { it.isEmpty() }
            if (storedState == "pending" && nfcRevision != null && nfcRevision !in nfcRevisions) {
                store.hidePending(request)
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
        return JSONObject().put("siteName", current.grant.response.getString("siteName"))
            .put("timeZone", current.grant.response.getString("timeZone"))
            .put("attachments", write && current.grant.response.optBoolean("attachments"))
            .put("books", if (write) snapshot.getJSONArray("books") else JSONArray())
            .put("templates", if (write) snapshot.getJSONArray("templates") else JSONArray())
            .put("entries", entries)
            .put("pending", pending).also { result ->
                if (confidential != null) {
                    val remaining = current.grant.deadline(confidential.getLong("expiresAt")).remainingMillis(now())
                    if (remaining == 0L) return@also
                    result.put("confidential", JSONObject()
                        .put("validForMillis", remaining)
                        .put("routes", confidential.getJSONArray("routes"))
                        .put("templates", snapshot.getJSONArray("confidentialTemplates"))
                        .put("pending", confidentialPending)
                        .put("uncertain", uncertain)
                        .put("held", confidentialHeld))
                }
            }
    }

    fun checkAttachmentSession(id: String) {
        val current = active(id)
        check(current.credential.getBoolean("canWrite") && current.grant.response.optBoolean("attachments"))
    }

    fun record(id: String, request: JSONObject, persist: (() -> Unit) -> Unit): JSONObject {
        val current = active(id)
        val credential = current.credential
        val grant = current.grant
        check(credential.getBoolean("canWrite"))
        val snapshot = grant.response.getJSONObject("logbook")
        val book = request.getString("bookId")
        check(objects(snapshot, "books").any { it.getString("id") == book })
        val options = if (request.has("route")) checkNotNull(confidentialOptions(current)) else null
        val route = options?.let {
            objects(it, "routes").single { choice ->
                choice.getString("route") == request.getString("route")
                    && choice.getString("membershipId") == request.getString("recipient")
            }
        }
        val template = objects(snapshot, if (route == null) "templates" else "confidentialTemplates")
            .single { it.getString("version") == request.getString("templateVersion") }
        val form = template.getJSONObject("form")
        val answers = if (route == null) JSONObject() else guardAnswers(form, request.getJSONObject("answers"))
        val files = OfflineGuardFiles.prepare(request.optJSONArray("attachments") ?: JSONArray())
        val hasFiles = files.uploads.length() != 0
        check(!hasFiles || grant.response.optBoolean("attachments"))
        check(hasFiles || !form.optBoolean("attachmentsRequired"))
        val title = request.getString("title").trim()
        val notes = request.optString("notes").trim()
        require(title.isNotEmpty() && title.length <= 160 && '\u0000' !in title && notes.length <= 8000 && '\u0000' !in notes)
        val captured = OffsetDateTime.now()
        val occurs = request.optString("occurredAt").takeIf { it.isNotBlank() }?.let(OffsetDateTime::parse) ?: captured
        require(occurs.year in 1900..9998 && captured.year in 1900..9998)

        // Check the deadline again after validating the form and before sealing
        // the record. The submitted request ID is never replaced on retry.
        val capture = checkNotNull(current.window.at(now()))
        val requestId = UUID.randomUUID()
        val content = JSONObject().put("title", title).put("notes", notes).put("answers", answers)
        require(content.toString().toByteArray(Charsets.UTF_8).size <= 40960)
        val record = JSONObject().put("requestId", requestId.toString()).put("bookId", book)
            .put("categoryId", template.getString("categoryId")).put("templateVersion", template.getString("version"))
            .put("occurredAt", OCCURRED_FORMAT.format(occurs)).put("capturedAt", OCCURRED_FORMAT.format(captured))
            .put("content", content).put("confidential", route != null).put("openMatter", false)
        if (route != null) record.put("route", route.getString("route")).put("expectedRecipient", route.getString("membershipId"))
        val payloadDocument = JSONObject().put("grant", grant.id.toString())
            .put("installation", grant.response.getString("installation")).put("endpoint", endpoint.toString())
            .put("tenant", grant.response.getString("tenant")).put("site", grant.response.getString("site"))
            .put("policy", grant.response.getString("policy"))
            .put("membership", credential.getString("membership"))
            .put("credentialFingerprint", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes(credential, "credential"))))
            .put("proofEarliest", current.proofTime.earliestEpochMillis).put("proofLatest", current.proofTime.latestEpochMillis)
            .put("captureEarliest", capture.earliestEpochMillis).put("captureLatest", capture.latestEpochMillis)
            .put("record", record)
        val proof = current.assertion
        if (proof == null) {
            payloadDocument.put("method", "static-nfc")
        } else {
            payloadDocument.put("nonce", b64(checkNotNull(current.nonce))).put("clientDataJson", b64(proof.clientDataJson))
                .put("authenticatorData", b64(proof.authenticatorData)).put("assertionSignature", b64(proof.signature))
                .put("userHandle", b64(checkNotNull(proof.userHandle)))
        }
        if (hasFiles) payloadDocument.put("originals", files.originals)
        if (options != null) payloadDocument.put("routeRevision", options.getString("revision"))
        val payload = payloadDocument.toString().toByteArray(Charsets.UTF_8)
        try {
            require(payload.size <= 65_536)
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(key.privateKey)
                update(payload)
                sign()
            }
            val submission = JSONObject().put("ticket", credential.getString("ticket")).put("payload", b64(payload))
                .put("signature", b64(signature))
            if (hasFiles) submission.put("attachments", files.uploads)
            val stored = JSONObject().put("site", grant.response.getString("site"))
                .put("policy", grant.response.getString("policy"))
                .put("membership", credential.getString("membership")).put("submission", submission)
                .apply {
                    if (route == null) {
                        put("visibleRecord", record)
                        put("nfcRevision", credential.optJSONObject("staticNfc")?.getString("revision"))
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
                    store.append(requestId, stored, shared = route == null)
                }
            } finally {
                stored.fill(0)
            }
        } finally {
            payload.fill(0)
        }
        return JSONObject().put("requestId", requestId.toString()).put("state", "pending")
    }

    private fun reconcile(refreshed: Grant?, withdrawn: Boolean) {
        if (noDefaultNetwork()) return
        val requests = store.pendingRequests().sorted()
        val after = lastSubmission?.let { last -> requests.indexOfFirst { it > last } } ?: 0
        val start = after.coerceAtLeast(0)
        val batch = (requests.drop(start) + requests.take(start)).take(20)
        for (request in batch) {
            if (noDefaultNetwork()) break
            lastSubmission = request
            val item = runCatching { readPending(request) }.getOrNull() ?: continue
            if (item.optString("state") == "rejected") continue
            try {
                if (item.optBoolean("confidential")) {
                    reconcilePrivate(request, item, refreshed, withdrawn)
                    continue
                }
                // A withheld response can be lost. Once the transfer starts
                // the server is the authority for ordinary journal visibility.
                store.hidePending(request)
                val receipt = sendRequest("${WorkTransport.API}/offline/submit", "POST",
                    item.getJSONObject("submission").put("reviewReceipt", true))
                UUID.fromString(receipt.getString("entryId"))
                UUID.fromString(receipt.getString("version"))
                val state = receipt.optString("state", "accepted")
                when (state) {
                    "accepted", "declined" -> store.removeAccepted(request)
                    "withheld", "clarification" -> saveDisposition(request, item, state)
                    else -> break
                }
            } catch (failure: WorkRequestException) {
                if (failure.status !in setOf(400, 401, 403, 404, 409, 422)) break
                if (failure.status == 422) saveDisposition(request, item, "rejected")
                else if (!item.has("state")) saveDisposition(request, item, "held")
            } catch (_: IOException) {
                break
            }
        }
    }

    private fun reconcilePrivate(request: UUID, item: JSONObject, refreshed: Grant?, withdrawn: Boolean) {
        val submission = item.getJSONObject("submission")
        val permitted = refreshed?.permitsPrivateTransfer(item, now()) == true
        // A transport failure alone is not a custody decision.
        val registration = withdrawn || refreshed != null && !permitted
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
        } else if (!permitted || refreshed?.permitsPrivateTransfer(item, now()) != true) {
            saveDisposition(request, item, "held")
            return
        }
        saveDisposition(request, item, "uncertain")
        sendRequest("${WorkTransport.API}/offline/submit", "POST", transfer)
        // Only a matching committed receipt permits removal. A lost response
        // leaves exactly the same encrypted original available on next start.
        val confirmed = sendRequest("${WorkTransport.API}/offline/receipt", "POST", probe)
        if (privateReceiptState(probe, confirmed) in setOf("accepted", "archived", "purged")) store.removeAccepted(request)
    }

    private fun saveDisposition(request: UUID, item: JSONObject, state: String) {
        if (item.optString("state") == state) return
        val retained = item.put("state", state).toString().toByteArray(Charsets.UTF_8)
        try {
            store.markHeld(request, retained)
        } finally {
            retained.fill(0)
        }
    }

    private fun readPending(id: UUID): JSONObject {
        val encoded = store.readPending(id)
        return try {
            JSONObject(encoded.toString(Charsets.UTF_8))
        } finally {
            encoded.fill(0)
        }
    }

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
            current.assertion != null && current.grant.deadline(it.getLong("expiresAt")).at(now()) != null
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
            checkResponse(response)
            return Grant(response, WorkBootTime(boot, persisted.getLong("started")), WorkBootTime(boot, persisted.getLong("received")))
        } finally {
            encoded.fill(0)
        }
    }

    private fun now() = checkNotNull(WorkBootTime.read(context))

    companion object {
        internal fun matchStaticNfc(eligible: List<JSONObject>, identifier: ByteArray): JSONObject {
            require(identifier.size == 7)
            return eligible.single { entry ->
                val selector = entry.optJSONObject("staticNfc") ?: return@single false
                val salt = bytes(selector, "salt")
                val expected = bytes(selector, "match")
                check(salt.size == 32 && expected.size == 32)
                val selected = Mac.getInstance("HmacSHA256").run {
                    init(SecretKeySpec(salt, "HmacSHA256"))
                    doFinal(identifier)
                }
                MessageDigest.isEqual(selected, expected)
            }
        }

        private val OCCURRED_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSSSSxxx")
        private fun b64(value: ByteArray) = Base64.getEncoder().encodeToString(value)
        private fun bytes(json: JSONObject, field: String) = Base64.getDecoder().decode(json.getString(field))
        private fun objects(json: JSONObject, field: String): List<JSONObject> =
            json.getJSONArray(field).let { array -> (0 until array.length()).map(array::getJSONObject) }
    }
}

internal fun privateProbe(request: UUID, item: JSONObject, register: Boolean): JSONObject {
    val submission = item.getJSONObject("submission")
    val payload = Base64.getDecoder().decode(submission.getString("payload"))
    try {
        val capture = JSONObject(payload.toString(Charsets.UTF_8))
        val record = capture.getJSONObject("record")
        check(record.getBoolean("confidential") && record.getString("requestId") == request.toString())
        check(record.getString("expectedRecipient") == item.getString("recipient"))
        val claims = capture.optJSONArray("originals") ?: JSONArray()
        val actual = OfflineGuardFiles.prepare(submission.optJSONArray("attachments") ?: JSONArray()).originals
        check(actual.length() == claims.length())
        for (index in 0 until actual.length()) {
            val file = actual.getJSONObject(index)
            val claim = claims.getJSONObject(index)
            check(listOf("sha256", "type", "length", "source", "capturedAt").all { file.opt(it) == claim.opt(it) })
        }
        return JSONObject().put("request", request.toString()).put("recipient", item.getString("recipient"))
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
    if (state !in setOf("accepted", "archived", "authorized", "unconfirmed", "purged")) throw IOException("Unknown receipt")
    return state
}
