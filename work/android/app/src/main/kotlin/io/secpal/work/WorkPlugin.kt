// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.view.View
import androidx.activity.result.ActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.ActivityCallback
import com.getcapacitor.annotation.CapacitorPlugin
import net.openid.appauth.AppAuthConfiguration
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationService
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.ResponseTypeValues
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal data class WorkAccess(val token: String, val id: UUID = UUID.randomUUID(), val membership: UUID? = null)

internal fun guardDocumentContract(): ActivityResultContract<String, Uri?> =
    ActivityResultContracts.CreateDocument("application/json")

internal fun guardEvidenceBytes(response: JSONObject): ByteArray {
    val format = response.getString("format")
    check(format in setOf("secpal-guard-evidence-v1", "secpal-guard-evidence-v2", "secpal-guard-evidence-v3", "secpal-guard-evidence-v4"))
    check(response.getJSONArray("document").getString(0) == format)
    return response.toString().toByteArray(Charsets.UTF_8)
}

internal fun bindBadgeEnrollment(status: JSONObject): ((ByteArray) -> JSONObject)? {
    val enrollment = runCatching { UUID.fromString(status.getString("enrollment")) }.getOrNull() ?: return null
    return { identifier ->
        JSONObject().put("enrollment", enrollment.toString()).put("identifier", Base64.encodeToString(identifier, Base64.NO_WRAP))
    }
}

internal data class GuardExportAuthorization(val access: WorkAccess, val generation: Long) {
    fun isCurrent(current: WorkAccess?, generation: Long) =
        current === access && this.generation == generation
}

internal data class GuardView(val authorization: GuardExportAuthorization, val site: UUID, val id: UUID)

// Transitions and their picker authorizations are shared by the UI and the
// transport executor. No session or pending authorization survives the plugin.
internal class WorkSession {
    @Volatile var access: WorkAccess? = null
        private set
    private var generation = 0L
    private var transitioning = false
    private var guardView: GuardView? = null

    @Synchronized fun beginSignIn(): Long {
        check(access == null)
        return ++generation
    }

    @Synchronized fun signIn(expectedGeneration: Long, token: String) {
        check(generation == expectedGeneration && access == null)
        access = WorkAccess(token)
    }

    @Synchronized fun clear() {
        generation++
        access = null
        guardView = null
        transitioning = false
    }

    @Synchronized fun beginSelection(expectedGeneration: Long = generation): GuardExportAuthorization {
        check(generation == expectedGeneration)
        val pending = checkNotNull(access).copy(membership = null)
        generation++
        access = pending
        guardView = null
        return GuardExportAuthorization(pending, generation)
    }

    @Synchronized fun invalidateExports(sessionId: String?): Long? {
        if (access?.id?.toString()?.equals(sessionId) != true) return null
        transitioning = true
        guardView = null
        return ++generation
    }

    @Synchronized fun confirmSelection(pending: GuardExportAuthorization, membership: UUID) {
        check(pending.isCurrent(access, generation))
        access = pending.access.copy(membership = membership)
        transitioning = false
    }

    @Synchronized fun exportAuthorization(sessionId: String?, membership: UUID): GuardExportAuthorization {
        val original = checkNotNull(access)
        check(!transitioning && original.id.toString() == sessionId && original.membership == membership)
        return GuardExportAuthorization(original, generation)
    }

    @Synchronized fun allows(authorization: GuardExportAuthorization) = !transitioning && authorization.isCurrent(access, generation)

    @Synchronized fun openGuardView(sessionId: String?, membership: UUID, site: UUID, id: UUID): GuardView =
        GuardView(exportAuthorization(sessionId, membership), site, id).also { guardView = it }

    @Synchronized fun closeGuardView(sessionId: String?, id: UUID) {
        if (access?.id?.toString() == sessionId && guardView?.id == id) guardView = null
    }

    @Synchronized fun requireGuardView(sessionId: String?, membership: UUID, site: UUID, id: UUID): GuardView {
        val view = checkNotNull(guardView)
        check(allows(view) && view.authorization.access.id.toString() == sessionId &&
            view.authorization.access.membership == membership && view.site == site && view.id == id)
        return view
    }

    @Synchronized fun allows(view: GuardView) = guardView === view && allows(view.authorization)

    // Opening the provider supplies no bytes. Serialize the bounded write and
    // close with view, membership and session invalidation.
    @Synchronized fun handoff(view: GuardView, write: () -> Unit) {
        check(allows(view))
        write()
    }

}

@CapacitorPlugin(name = "WorkEndpoint")
class WorkPlugin : Plugin() {
    private val state by lazy { context.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE) }
    private val executor = Executors.newSingleThreadExecutor()
    private var service: AuthorizationService? = null
    private var flow: AuthorizationRequest? = null
    private val session = WorkSession()
    private var flowGeneration: Long = 0
    private val offlineGeneration = AtomicLong()
    private val offlineTransition = Any()
    private val offlineTimer = Handler(Looper.getMainLooper())
    // Ending a session must leave the watchdog for any blocked provider read active.
    private val offlineImportTimer = Handler(Looper.getMainLooper())
    // A slow document provider must not block authentication or queue further reads.
    private val offlineImports = ThreadPoolExecutor(0, 1, 15, TimeUnit.SECONDS, SynchronousQueue<Runnable>())
    @Volatile private var offlineSigningIn = false
    @Volatile private var offlineSession: String? = null
    private var offlineReader: OfflineFidoTransport? = null
    private var badgeReader: StaticNfcReader? = null
    @Volatile private var badgeStatus = JSONObject()
    private var offlineWork: OfflineWork? = null
    private data class OfflineDocument(val call: PluginCall, val session: String, val generation: Long)
    private var offlineDocument: OfflineDocument? = null
    private var offlineDocumentOpen = false
    private val offlineDocumentPicker = lazy {
        activity.activityResultRegistry.register(
            "secpal-offline-original-${UUID.randomUUID()}", ActivityResultContracts.OpenDocument(), ::finishOfflineDocument,
        )
    }

    @PluginMethod
    fun localStatus(call: PluginCall) = execute(call) {
        val endpoint = savedEndpoint()
        val access = session.access
        if (endpoint == null) JSONObject() else JSONObject()
            .put("id", endpoint.toString()).put("fingerprint", state.getString("fingerprint", null))
            .put("signedIn", access != null).put("sessionId", access?.id?.toString())
            .put("noDefaultNetwork", context.hasNoDefaultNetwork())
            .put("offline", offlineStatus())
            .put("nfc", badgeStatus)
    }

    @PluginMethod
    fun enroll(call: PluginCall) = execute(call) {
        check(savedEndpoint() == null)
        val enrollment = WorkTransport().request("${WorkTransport.API}/enrollment/challenge", "POST")
        val challenge = enrollment.getString("challenge")
        val profile = EnrollmentProfile.read(enrollment.getString("profile"))
        val key = EndpointKey.new()
        try {
            val entry = key.generate(Base64.decode(challenge, Base64.NO_WRAP), profile)
            val chain = JSONArray(entry.x509Chain().map { Base64.encodeToString(it.encoded, Base64.NO_WRAP) })
            val endpoint = WorkTransport(entry).request("${WorkTransport.API}/enrollment", "POST",
                JSONObject().put("challenge", challenge).put("chain", chain))
            val id = UUID.fromString(endpoint.getString("id"))
            val fingerprint = endpoint.getString("fingerprint")
            check(fingerprint.matches(Regex("[0-9a-f]{64}")))
            check(state.edit().putString("id", id.toString()).putString("fingerprint", fingerprint)
                .putString("key", key.reference().toString()).commit())
            endpoint
        } catch (failure: Exception) {
            key.delete()
            throw failure
        }
    }

    @PluginMethod
    fun signIn(call: PluginCall) {
        activity.runOnUiThread {
            try {
                check(flow == null && !offlineSigningIn && offlineSession == null)
                flowGeneration = session.beginSignIn()
                val endpoint = checkNotNull(savedEndpoint())
                openAuthorization(call, authorizationRequest(endpoint).build())
            } catch (_: Exception) {
                finishAuthorization()
                call.reject("Sign-in could not start", "authorization")
            }
        }
    }

    private fun authorizationRequest(endpoint: UUID) = AuthorizationRequest.Builder(
        AuthorizationServiceConfiguration(Uri.parse("${WorkTransport.ORIGIN}/work/oauth/authorize"),
            Uri.parse("${WorkTransport.ORIGIN}/work/oauth/token")),
        "secpal-android", ResponseTypeValues.CODE, Uri.parse("${WorkTransport.ORIGIN}/work/android/callback"),
    ).setScope("work.android").setAdditionalParameters(mapOf("endpoint" to endpoint.toString()))

    private fun openAuthorization(call: PluginCall, request: AuthorizationRequest) {
        check(request.codeVerifierChallengeMethod == "S256")
        val transport = transport()
        val configuration = AppAuthConfiguration.Builder().setConnectionBuilder { uri ->
            check(uri.toString() == "${WorkTransport.ORIGIN}/work/oauth/token")
            transport.connection(uri)
        }.build()
        val authorization = AuthorizationService(context, configuration)
        service = authorization
        flow = request
        startActivityForResult(call, authorization.getAuthorizationRequestIntent(request), "authorizationResult")
    }

    @PluginMethod
    fun signInNfc(call: PluginCall) = scanOnlineBadge(call) { identifier, generation ->
        val endpoint = checkNotNull(savedEndpoint())
        val builder = authorizationRequest(endpoint)
        val pending = builder.build()
        val response = transport().request("${WorkTransport.API}/nfc/present", "POST", JSONObject()
            .put("identifier", Base64.encodeToString(identifier, Base64.NO_WRAP))
            .put("codeChallenge", pending.codeVerifierChallenge).put("state", pending.state))
        val request = builder.setAdditionalParameters(mapOf("endpoint" to endpoint.toString(), "nfc" to response.getString("proof"))).build()
        check(request.codeVerifierChallenge == pending.codeVerifierChallenge && request.state == pending.state)
        activity.runOnUiThread {
            try {
                check(generation == offlineGeneration.get() && session.access == null && flow == null)
                flowGeneration = session.beginSignIn()
                openAuthorization(call, request)
            } catch (_: Exception) {
                finishAuthorization()
                call.reject("NFC sign-in cancelled or rejected", "authorization")
            } finally {
                offlineSigningIn = false
            }
        }
    }

    @PluginMethod
    fun enrollNfc(call: PluginCall) = activity.runOnUiThread {
        val request = bindBadgeEnrollment(badgeStatus)
        if (request == null) {
            call.reject("No badge assignment is ready", "authorization")
            return@runOnUiThread
        }
        scanOnlineBadge(call) { identifier, generation ->
            check(generation == offlineGeneration.get())
            transport().request("${WorkTransport.API}/nfc/enrollment", "POST", request(identifier))
            refreshBadgeStatus()
            offlineSigningIn = false
            call.resolve()
        }
    }

    private fun scanOnlineBadge(call: PluginCall, present: (ByteArray, Long) -> Unit) {
        activity.runOnUiThread {
            if (flow != null || session.access != null || offlineSigningIn || offlineSession != null || context.hasNoDefaultNetwork()) {
                call.reject("NFC unavailable in this WORK session", "authorization")
                return@runOnUiThread
            }
            offlineSigningIn = true
            val generation = offlineGeneration.incrementAndGet()
            val reader = StaticNfcReader(activity) { identifier ->
                badgeReader = null
                executor.execute {
                    try {
                        check(generation == offlineGeneration.get())
                        present(checkNotNull(identifier), generation)
                    } catch (_: Exception) {
                        offlineSigningIn = false
                        call.reject("NFC presentation cancelled or rejected", "authorization")
                    } finally {
                        identifier?.fill(0)
                    }
                }
            }
            badgeReader = reader
            reader.start()
        }
    }

    private fun refreshBadgeStatus() {
        badgeStatus = if (context.hasNoDefaultNetwork()) JSONObject() else runCatching {
            transport().request("${WorkTransport.API}/nfc/state")
        }.getOrElse { JSONObject() }
    }

    @PluginMethod
    fun prepareOffline(call: PluginCall) = execute(call) {
        check(!offlineSigningIn)
        refreshBadgeStatus()
        offline().prepare { status ->
            if (status.optString("sessionId").isEmpty()) offlineSession?.let { closeOfflineSession(it) }
        }
    }

    @PluginMethod
    fun signInOffline(call: PluginCall) {
        activity.runOnUiThread {
            if (flow != null || session.access != null || offlineSigningIn || offlineSession != null) {
                call.reject("End the current WORK session first", "offline_session")
                return@runOnUiThread
            }
            offlineSigningIn = true
            val generation = offlineGeneration.incrementAndGet()
            val method = call.getString("method")
            executor.execute {
                val attempt = runCatching {
                    when (method) {
                        null -> offline().begin()
                        "static-nfc" -> offline().beginNfc()
                        else -> null
                    }
                }.getOrNull()
                activity.runOnUiThread {
                    if (attempt == null || generation != offlineGeneration.get() || activity.isFinishing) {
                        offlineSigningIn = false
                        call.reject("Offline sign-in unavailable", "offline_authority")
                        return@runOnUiThread
                    }
                    when (attempt) {
                        is OfflineWork.Grant -> {
                            val reader = StaticNfcReader(activity) { identifier ->
                                badgeReader = null
                                executor.execute {
                                    try {
                                        finishOfflineSignIn(call, generation) { offline().finishNfc(attempt, checkNotNull(identifier)) }
                                    } finally {
                                        identifier?.fill(0)
                                    }
                                }
                            }
                            badgeReader = reader
                            reader.start()
                        }
                        is OfflineWork.Attempt -> {
                            offlineReader = OfflineFidoTransport(activity, attempt.fido) { assertion ->
                                offlineReader = null
                                executor.execute {
                                    finishOfflineSignIn(call, generation) { offline().finish(attempt, checkNotNull(assertion)) }
                                }
                            }.also { it.start() }
                        }
                    }
                }
            }
        }
    }

    private fun finishOfflineSignIn(call: PluginCall, generation: Long, authenticate: () -> JSONObject) {
        try {
            check(generation == offlineGeneration.get() && session.access == null)
            val status = authenticate()
            val id = status.getString("sessionId")
            synchronized(offlineTransition) {
                check(generation == offlineGeneration.get())
                offlineSession = id
                offlineTimer.postDelayed({ closeOfflineSession(id) }, status.getLong("validForMillis"))
            }
            call.resolve(JSObject.fromJSONObject(status))
        } catch (_: Exception) {
            offlineWork?.clear()
            offlineSession = null
            call.reject("Offline sign-in cancelled or rejected", "offline_authorization")
        } finally {
            offlineSigningIn = false
        }
    }

    @PluginMethod
    fun offlineLogbook(call: PluginCall) = execute(call) {
        val id = checkNotNull(call.getString("sessionId"))
        check(id == offlineSession)
        val result = offline().snapshot(id)
        check(id == offlineSession)
        result
    }

    @PluginMethod
    fun recordOfflineGuardEntry(call: PluginCall) = execute(call) {
        val id = checkNotNull(call.getString("sessionId"))
        check(id == offlineSession)
        offline().record(id, checkNotNull(call.getObject("record"))) { persist ->
            synchronized(offlineTransition) {
                check(id == offlineSession && !offlineDocumentOpen)
                persist()
            }
        }
    }

    @PluginMethod
    fun importOfflineGuardOriginal(call: PluginCall) {
        executor.execute {
            val id = call.getString("sessionId")
            val generation = offlineGeneration.get()
            val allowed = runCatching { offline().checkAttachmentSession(checkNotNull(id)) }.isSuccess
            activity.runOnUiThread {
                synchronized(offlineTransition) {
                    try {
                        check(allowed && id == offlineSession && generation == offlineGeneration.get() && !offlineDocumentOpen)
                        offlineDocument = OfflineDocument(call, checkNotNull(id), generation)
                        offlineDocumentOpen = true
                        bridge.webView.visibility = View.INVISIBLE
                        offlineDocumentPicker.value.launch(arrayOf("image/jpeg", "application/pdf"))
                    } catch (_: Exception) {
                        if (offlineDocument?.call === call) {
                            offlineDocument = null
                            offlineDocumentOpen = false
                            bridge.webView.visibility = View.VISIBLE
                        }
                        call.reject("Original could not be selected", "work_unavailable")
                    }
                }
            }
        }
    }

    private fun finishOfflineDocument(uri: Uri?) {
        val selected = synchronized(offlineTransition) {
            offlineDocumentOpen = false
            bridge.webView.visibility = View.VISIBLE
            offlineDocument.also { offlineDocument = null }
        } ?: return
        if (uri == null) {
            selected.call.resolve()
            return
        }
        executor.execute {
            try {
                checkOfflineDocument(selected)
                require(uri.scheme == "content")
                val complete = AtomicBoolean()
                val read = offlineImports.submit { readOfflineDocument(selected, uri, complete) }
                offlineImportTimer.postDelayed({
                    if (complete.compareAndSet(false, true)) {
                        read.cancel(true)
                        selected.call.reject("Original could not be read", "work_unavailable")
                    }
                }, 15_000)
            } catch (_: Exception) {
                selected.call.reject("Original could not be read", "work_unavailable")
            }
        }
    }

    private fun readOfflineDocument(selected: OfflineDocument, uri: Uri, complete: AtomicBoolean) {
        try {
            check(selected.generation == offlineGeneration.get())
            val bytes = checkNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                input.readNBytes(OfflineGuardFiles.FILE_BYTES + 1)
            }
            val result = try {
                check(selected.generation == offlineGeneration.get())
                JSObject().put("type", OfflineGuardFiles.media(bytes))
                    .put("bytes", java.util.Base64.getEncoder().encodeToString(bytes))
            } finally {
                bytes.fill(0)
            }
            executor.execute {
                if (!complete.compareAndSet(false, true)) return@execute
                try {
                    synchronized(offlineTransition) {
                        checkOfflineDocument(selected)
                        selected.call.resolve(result)
                    }
                } catch (_: Exception) {
                    selected.call.reject("Offline session ended", "offline_session")
                }
            }
        } catch (_: Exception) {
            if (complete.compareAndSet(false, true)) selected.call.reject("Original could not be read", "work_unavailable")
        }
    }

    private fun checkOfflineDocument(selected: OfflineDocument) {
        check(selected.session == offlineSession && selected.generation == offlineGeneration.get())
        offline().checkAttachmentSession(selected.session)
    }

    @PluginMethod
    fun signOutOffline(call: PluginCall) {
        call.getString("sessionId")?.let { closeOfflineSession(it) }
        call.resolve()
    }

    override fun handleOnStop() {
        val picking = synchronized(offlineTransition) {
            offlineDocumentOpen && offlineDocument?.session == offlineSession
        }
        if (!picking) closeOfflineSession()
        super.handleOnStop()
    }

    override fun handleOnResume() {
        super.handleOnResume()
        // A task switch back to WORK without a picker result ends this excursion.
        // The returned URI must then be discarded even if Android delivers it later.
        offlineTimer.post {
            if (synchronized(offlineTransition) { offlineDocumentOpen && offlineDocument != null }) closeOfflineSession()
        }
    }

    private fun closeOfflineSession(expected: String? = null) {
        synchronized(offlineTransition) {
            if (expected != null && offlineSession != expected) return
            offlineGeneration.incrementAndGet()
            offlineSession = null
            offlineDocument?.call?.reject("Offline session ended", "offline_session")
            offlineDocument = null
            offlineTimer.removeCallbacksAndMessages(null)
        }
        activity.runOnUiThread {
            bridge.webView.visibility = View.VISIBLE
            offlineReader?.cancel()
            badgeReader?.cancel()
        }
        notifyListeners("offlineChanged", JSObject())
        executor.execute {
            offlineWork?.clear()
        }
    }

    private fun offline() = offlineWork ?: OfflineWork(context, checkNotNull(savedEndpoint()), checkNotNull(endpointKey()?.entry()))
        .also { offlineWork = it }

    private fun offlineStatus(): JSONObject = runCatching {
        offline().status().also { status ->
            if (!status.has("sessionId")) offlineSession?.let { closeOfflineSession(it) }
            if (status.optString("sessionId") != offlineSession) status.remove("sessionId")
        }
    }.getOrElse { JSONObject() }

    @ActivityCallback
    private fun authorizationResult(call: PluginCall?, result: ActivityResult) {
        val authorization = service
        val request = flow
        val response = result.data?.let(AuthorizationResponse::fromIntent)
        if (call == null || authorization == null || request == null || response == null || response.state != request.state
            || response.request.codeVerifier != request.codeVerifier || response.authorizationCode.isNullOrBlank()
            || response.request.configuration.tokenEndpoint != request.configuration.tokenEndpoint) {
            finishAuthorization()
            call?.reject("Sign-in cancelled or rejected", "authorization")
            return
        }
        val generation = flowGeneration
        authorization.performTokenRequest(response.createTokenExchangeRequest()) { exchange, _ ->
            val token = exchange?.accessToken
            finishAuthorization()
            if (token == null || exchange?.tokenType?.equals("Bearer", ignoreCase = true) != true) {
                call.reject("Sign-in was rejected", "authorization")
            } else {
                execute(call) {
                    session.signIn(generation, token)
                    JSONObject()
                }
            }
        }
    }

    @PluginMethod
    fun status(call: PluginCall) = execute(call, sessionBound = true) { authorized("${WorkTransport.API}/status") }

    @PluginMethod
    fun selectTenant(call: PluginCall) {
        // Invalidate even while the executor is handling a returned document.
        val generation = session.invalidateExports(call.getString("sessionId"))
        discardStaleExport()
        execute(call, sessionBound = true) {
            val membership = UUID.fromString(call.getString("membershipId"))
            val pending = session.beginSelection(checkNotNull(generation))
            discardStaleExport()
            val result = authorized("${WorkTransport.API}/tenants/$membership/select", "POST")
            session.confirmSelection(pending, membership)
            result
        }
    }

    @PluginMethod
    fun sites(call: PluginCall) = execute(call, sessionBound = true) {
        val offset = call.getInt("offset") ?: 0
        require(offset in 0..10_000)
        authorized(tenantPath(call) + "/sites?offset=$offset")
    }

    @PluginMethod
    fun site(call: PluginCall) = execute(call, sessionBound = true) {
        val site = UUID.fromString(call.getString("siteId"))
        authorized(tenantPath(call) + "/sites/$site")
    }

    @PluginMethod
    fun openGuardView(call: PluginCall) {
        try {
            session.openGuardView(call.getString("sessionId"), UUID.fromString(call.getString("membershipId")),
                UUID.fromString(call.getString("siteId")), UUID.fromString(call.getString("viewId")))
            discardStaleExport()
            call.resolve()
        } catch (_: Exception) {
            call.reject("Work view is unavailable", "work_unavailable")
        }
    }

    @PluginMethod
    fun closeGuardView(call: PluginCall) {
        try {
            session.closeGuardView(call.getString("sessionId"), UUID.fromString(call.getString("viewId")))
            discardStaleExport()
            call.resolve()
        } catch (_: Exception) {
            call.reject("Work view is unavailable", "work_unavailable")
        }
    }

    private fun guardView(call: PluginCall) = session.requireGuardView(call.getString("sessionId"),
        UUID.fromString(call.getString("membershipId")), UUID.fromString(call.getString("siteId")),
        UUID.fromString(call.getString("viewId")))

    @PluginMethod
    fun guard(call: PluginCall) {
        val view = try {
            guardView(call)
        } catch (_: Exception) {
            call.reject("Work request is no longer available", "work_unavailable")
            return
        }
        execute(call, sessionBound = true) { guardRequest(call, view) }
    }

    private fun guardRequest(call: PluginCall, view: GuardView): JSONObject {
        check(session.allows(view))
        val authorization = view.authorization
        val operation = checkNotNull(call.getString("operation"))
        val body = call.getObject("body")
        val company = operation.startsWith("company-")
        val name = operation.removePrefix("company-")
        val site = if (company) "" else "/sites/${view.site}"
        val valid = when {
            company -> name in setOf("templates", "retention")
            body == null -> name in setOf("setup", "routes", "retention")
            name.startsWith("books/") -> UUID.fromString(name.substringAfter('/')).toString() == name.substringAfter('/')
            else -> name in setOf("books", "templates", "routes", "retention", "entries", "query", "change", "history", "proof",
                "matter-access", "entries-with-attachments", "supplement-with-attachments", "attachment")
        }
        require(valid)
        val path = "${WorkTransport.API}/tenants/${authorization.access.membership}$site/guard-log/$name"
        val result = transport().request(path, if (body == null) "GET" else "POST", body, authorization.access.token)
        check(session.allows(view))
        return result
    }

    private data class PendingExport(val call: PluginCall, val view: GuardView,
        val entry: UUID, val version: UUID, val attachment: UUID?, val type: String?)

    private var pendingExport: PendingExport? = null
    private var pickerOpen = false
    private val guardDocument = lazy {
        activity.activityResultRegistry.register(
            "secpal-guard-${UUID.randomUUID()}", guardDocumentContract(),
            ::finishGuardExport,
        )
    }
    private val guardJpeg = guardOriginalDestination("image/jpeg")
    private val guardPdf = guardOriginalDestination("application/pdf")

    private fun guardOriginalDestination(type: String) = lazy {
        activity.activityResultRegistry.register(
            "secpal-guard-${UUID.randomUUID()}", ActivityResultContracts.CreateDocument(type), ::finishGuardExport,
        )
    }

    @PluginMethod
    fun exportGuardEvidence(call: PluginCall) = prepareGuardExport(call, false)

    @PluginMethod
    fun exportGuardAttachment(call: PluginCall) = prepareGuardExport(call, true)

    private fun prepareGuardExport(call: PluginCall, attachment: Boolean) {
        activity.runOnUiThread {
            try {
                check(pendingExport == null && !pickerOpen)
                val view = guardView(call)
                val type = if (attachment) checkNotNull(call.getString("type")) else null
                require(type == null || type in setOf("image/jpeg", "application/pdf"))
                val original = if (attachment) UUID.fromString(call.getString("attachmentId")) else null
                val request = PendingExport(call, view,
                    UUID.fromString(call.getString("entryId")), UUID.fromString(call.getString("version")), original, type)
                pendingExport = request
                executor.execute {
                    try {
                        check(exportIsCurrent(request))
                        readGuardExport(request, if (attachment) "attachment-access" else "proof-access")
                        activity.runOnUiThread {
                            if (pendingExport === request) {
                                try {
                                    check(exportIsCurrent(request))
                                    pickerOpen = true
                                    when (request.type) {
                                        "image/jpeg" -> guardJpeg.value.launch("secpal-guard-original.jpg")
                                        "application/pdf" -> guardPdf.value.launch("secpal-guard-original.pdf")
                                        else -> guardDocument.value.launch("secpal-guard-evidence.json")
                                    }
                                } catch (_: Exception) {
                                    pickerOpen = false
                                    pendingExport = null
                                    call.reject("Evidence package unavailable", "work_unavailable")
                                }
                            }
                        }
                    } catch (failure: Exception) {
                        if (failure is WorkRequestException && failure.status == 401) session.clear()
                        activity.runOnUiThread {
                            if (pendingExport === request) {
                                pendingExport = null
                                call.reject("Evidence package unavailable",
                                    if (failure is WorkRequestException) failure.status.toString() else "work_unavailable")
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                if (pendingExport?.call === call) pendingExport = null
                call.reject("Evidence package unavailable", "work_unavailable")
            }
        }
    }

    // Only an in-memory resource reference crosses the picker. Fetch the
    // opening through the original certificate-bound session just before handoff.
    private fun finishGuardExport(destination: Uri?) {
        pickerOpen = false
        val pending = pendingExport ?: return
        pendingExport = null
        if (destination == null) {
            pending.call.resolve()
            return
        }

        execute(pending.call) {
            check(exportIsCurrent(pending) && destination.scheme == "content")
            val response = readGuardExport(pending, if (pending.attachment == null) "proof" else "attachment")
            val bytes = if (pending.attachment == null) {
                guardEvidenceBytes(response)
            } else {
                check(response.optString("type") == pending.type)
                Base64.decode(response.getString("bytes"), Base64.NO_WRAP)
            }
            try {
                check(exportIsCurrent(pending))
                val output = checkNotNull(context.contentResolver.openOutputStream(destination, "w"))
                var writing = false
                try {
                    session.handoff(pending.view) {
                        writing = true
                        output.use { it.write(bytes) }
                    }
                } finally {
                    if (!writing) output.close()
                }
            } finally {
                bytes.fill(0)
            }
            JSONObject()
        }
    }

    private fun exportIsCurrent(pending: PendingExport) =
        session.allows(pending.view)

    private fun readGuardExport(pending: PendingExport, operation: String): JSONObject {
        val original = pending.view.authorization.access
        val path = "${WorkTransport.API}/tenants/${original.membership}/sites/${pending.view.site}/guard-log/$operation"
        val body = JSONObject().put("entryId", pending.entry.toString()).put("version", pending.version.toString())
        pending.attachment?.let { body.put("attachmentId", it.toString()) }
        return transport().request(path, "POST", body, original.token)
    }

    private fun discardStaleExport() {
        activity.runOnUiThread {
            pendingExport?.takeUnless(::exportIsCurrent)?.let { pending ->
                pendingExport = null
                pending.call.reject("Evidence package unavailable", "work_unavailable")
            }
        }
    }

    override fun handleOnDestroy() {
        session.clear()
        pendingExport = null
        offlineGeneration.incrementAndGet()
        offlineImportTimer.removeCallbacksAndMessages(null)
        offlineImports.shutdownNow()
        if (offlineDocumentPicker.isInitialized()) offlineDocumentPicker.value.unregister()
        if (guardDocument.isInitialized()) guardDocument.value.unregister()
        if (guardJpeg.isInitialized()) guardJpeg.value.unregister()
        if (guardPdf.isInitialized()) guardPdf.value.unregister()
        super.handleOnDestroy()
    }

    @PluginMethod
    fun signOut(call: PluginCall) {
        session.invalidateExports(call.getString("sessionId"))
        discardStaleExport()
        execute(call, sessionBound = true) {
            val current = checkNotNull(session.access)
            session.clear()
            discardStaleExport()
            transport().request("${WorkTransport.API}/logout", "POST", token = current.token)
        }
    }

    private fun tenantPath(call: PluginCall): String {
        val membership = UUID.fromString(call.getString("membershipId"))
        check(session.access?.membership == membership)
        return "${WorkTransport.API}/tenants/$membership"
    }

    private fun authorized(path: String, method: String = "GET", body: JSONObject? = null): JSONObject =
        transport().request(path, method, body, token = session.access?.token ?: throw WorkRequestException(401))

    private fun savedEndpoint(): UUID? = try {
        if (endpointKey()?.entry() == null) null else UUID.fromString(state.getString("id", null))
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun endpointKey() = state.getString("key", null)?.let { EndpointKey.forEndpoint(UUID.fromString(it)) }

    private fun transport() = WorkTransport(checkNotNull(endpointKey()?.entry()))

    private fun finishAuthorization() {
        flow = null
        service?.dispose()
        service = null
    }

    private fun execute(call: PluginCall, sessionBound: Boolean = false, operation: () -> JSONObject) {
        executor.execute {
            if (sessionBound && (session.access?.id?.toString()?.equals(call.getString("sessionId")) != true)) {
                call.reject("Work session no longer active", "401")
                return@execute
            }
            try {
                call.resolve(JSObject.fromJSONObject(operation()))
            } catch (failure: WorkRequestException) {
                if (failure.status == 401) {
                    session.clear()
                    discardStaleExport()
                }
                call.reject("Work request was rejected", failure.status.toString(),
                    failure.reason?.let { JSObject().put("reason", it) })
            } catch (_: Exception) {
                call.reject("Could not complete the Work request", "work_unavailable")
            }
        }
    }
}
