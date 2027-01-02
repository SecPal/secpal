// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.nfc.NfcAdapter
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
import net.openid.appauth.browser.AnyBrowserMatcher
import net.openid.appauth.browser.BrowserSelector
import androidx.appcompat.app.AlertDialog
import org.json.JSONObject
import java.util.UUID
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
    private var mandate: Pair<UUID, String>? = null

    // The ticket stays native. Serialize handoff with selection invalidation;
    // even a failed verification consumes the local handle.
    @Synchronized fun startMandate(
        selection: GuardExportAuthorization,
        ticket: String,
        browserPackage: String,
        foreground: () -> Context,
    ): UUID {
        check(allows(selection))
        require(ticket.matches(Regex("[A-Za-z0-9_-]+")) && browserPackage.isNotBlank())
        val uri = Uri.parse("${WorkTransport.ORIGIN}/work/mandate-proof#$ticket")
        val intent = Intent(Intent.ACTION_VIEW, uri)
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(browserPackage)
            .addFlags(Intent.FLAG_ACTIVITY_NO_HISTORY or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
        val handle = UUID.randomUUID()
        mandate = null
        foreground().startActivity(intent)
        mandate = handle to ticket
        return handle
    }

    @Synchronized fun discardMandate(handle: UUID) {
        if (mandate?.first == handle) mandate = null
    }

    @Synchronized fun takeMandate(selection: GuardExportAuthorization, handle: UUID): String {
        check(allows(selection))
        val pending = checkNotNull(mandate)
        check(pending.first == handle)
        mandate = null
        return pending.second
    }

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
        mandate = null
        guardView = null
        transitioning = false
    }

    @Synchronized fun beginSelection(expectedGeneration: Long = generation): GuardExportAuthorization {
        check(generation == expectedGeneration)
        val pending = checkNotNull(access).copy(membership = null)
        generation++
        access = pending
        mandate = null
        guardView = null
        return GuardExportAuthorization(pending, generation)
    }

    @Synchronized fun invalidateExports(sessionId: String?): Long? {
        if (access?.id?.toString()?.equals(sessionId) != true) return null
        transitioning = true
        mandate = null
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
    // Keep endpoint transitions serialized across Activity recreation.
    private companion object {
        val executor = DutyTransferJob.transport
        val recovery = DutyTransferJob.recovery
        val recovering = AtomicBoolean()
    }
    private val enrollment by lazy {
        EndpointEnrollment(context.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE))
    }
    @Volatile private var destroyed = false
    @Volatile private var enrolling = false
    private var confirmation: AlertDialog? = null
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
    private class Receipt(val view: GuardView, val attempt: UUID, val proof: EquipmentFidoRequest) {
        @Volatile var answer: JSONObject? = null
    }
    @Volatile private var receipt: Receipt? = null
    private var receiptReader: OfflineFidoTransport? = null
    private val receiptGeneration = AtomicLong()
    @Volatile private var stopped = false
    private val receiptTimer = Handler(Looper.getMainLooper())

    @Synchronized private fun discardReceipt(pending: Receipt?) {
        if (pending == null || receipt !== pending) return
        receipt = null
        pending.answer = null
        receiptTimer.removeCallbacksAndMessages(pending)
        receiptReader?.cancel()
        receiptReader = null
    }

    private fun assertReceipt(call: PluginCall, view: GuardView) {
        activity.runOnUiThread {
            val pending = receipt
            if (pending == null || pending.view !== view || !session.allows(view) || destroyed || stopped ||
                pending.attempt.toString() != call.getObject("body")?.optString("attempt") ||
                receiptReader != null || pending.answer != null || activity.isFinishing) {
                call.reject("Receipt unavailable", "work_unavailable")
                return@runOnUiThread
            }
            receiptReader = OfflineFidoTransport(activity, pending.proof) { proof ->
                receiptReader = null
                val response = proof?.let { runCatching { pending.proof.answer(it) }.getOrNull() }
                if (response == null || receipt !== pending || !session.allows(view)) {
                    discardReceipt(pending)
                    call.reject("Receipt unavailable", if (pending.proof.unmatched) "receipt_key" else "receipt_interrupted")
                } else {
                    pending.answer = response
                    call.resolve()
                }
            }.also { it.start() }
        }
    }

    private var offlineReader: OfflineFidoTransport? = null
    private var offlineWork: OfflineWork? = null
    private data class OfflineDocument(val call: PluginCall, val session: String, val generation: Long, val png: Boolean)
    private var offlineDocument: OfflineDocument? = null
    private var offlineDocumentOpen = false
    private val offlineDocumentPicker = lazy {
        activity.activityResultRegistry.register(
            "secpal-offline-original-${UUID.randomUUID()}", ActivityResultContracts.OpenDocument(), ::finishOfflineDocument,
        )
    }

    private val dutyJob = DutyJobPlan { newCapture ->
        DutyTransferJob.schedule(context.applicationContext, newCapture)
    }

    private fun resumeDutyJob() {
        dutyJob.resume {
            val app = context.applicationContext
            enrollment.active()?.let { OfflineWorkStore.hasPending(app, it.id) } == true ||
                enrollment.history().any { OfflineWorkStore.hasPending(app, it.id) }
        }
    }

    override fun load() {
        super.load()
        val app = context.applicationContext
        executor.execute {
            // The offline WebView never calls prepareOffline. Settle once at
            // native startup, serialized with enrollment and each writer.
            fun settle(binding: EndpointBinding) {
                try {
                    OfflineWorkStore.settleUnsentPdfs(app, binding)
                } catch (_: Exception) {
                    // Preserve inaccessible evidence for the next start or reconciliation.
                }
            }
            val active = runCatching { enrollment.active() }
            val history = runCatching { enrollment.history().filter { it.id != active.getOrThrow()?.id } }
                .getOrDefault(emptyList())
            if (history.isNotEmpty()) recovery.execute { history.forEach(::settle) }
            active.getOrNull()?.let(::settle)
            resumeDutyJob()
        }
    }

    @PluginMethod
    fun localStatus(call: PluginCall) = execute(call) {
        val binding = enrollment.active()
        val access = session.access
        val status = JSONObject().put("enrollmentPending", enrollment.pending())
            .put("noDefaultNetwork", context.hasNoDefaultNetwork())
        if (binding == null) status else status
            .put("id", binding.id.toString()).put("fingerprint", binding.fingerprint)
            .put("signedIn", access != null).put("sessionId", access?.id?.toString())
            .put("offline", offlineStatus())
    }

    @PluginMethod
    fun enroll(call: PluginCall) = beginEnrollment(call, false)

    @PluginMethod
    fun replaceEndpoint(call: PluginCall) = beginEnrollment(call, true)

    private fun signedOut() = !destroyed && flow == null && session.access == null && !offlineSigningIn &&
        offlineSession == null && !offlineDocumentOpen && !pickerOpen && pendingExport == null

    private fun beginEnrollment(call: PluginCall, replacing: Boolean) {
        activity.runOnUiThread {
            if (context.hasNoDefaultNetwork()) {
                call.reject("Network unavailable", "work_no_network")
                return@runOnUiThread
            }
            if (enrolling || !signedOut()) {
                call.reject("End the current WORK session first", "work_unavailable")
                return@runOnUiThread
            }
            val expected = if (replacing) runCatching { UUID.fromString(call.getString("endpoint")) }.getOrNull() else null
            if (replacing && (expected == null || enrollment.active()?.id != expected)) {
                call.reject("Endpoint changed", "work_unavailable")
                return@runOnUiThread
            }
            enrolling = true
            fun start() {
                confirmation = null
                if (!signedOut()) {
                    enrolling = false
                    call.reject("Enrollment interrupted", "work_unavailable")
                    return
                }
                // Invalidate queued OAuth completions and delayed picker results.
                session.clear()
                val generation = offlineGeneration.incrementAndGet()
                execute(call) {
                    try {
                        check(session.access == null && offlineSession == null)
                        val result = enrollment.enroll(expected) {
                            !destroyed && generation == offlineGeneration.get() && session.access == null && offlineSession == null
                        }
                        offlineWork?.clear()
                        offlineWork = null
                        result
                    } finally {
                        enrolling = false
                    }
                }
            }
            if (!replacing) {
                start()
                return@runOnUiThread
            }
            confirmation = AlertDialog.Builder(activity)
                .setTitle(R.string.replace_endpoint)
                .setMessage(R.string.replace_endpoint_warning)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.replace_endpoint) { dialog, _ ->
                    if (confirmation === dialog) start()
                }.setOnDismissListener { dialog ->
                    if (confirmation === dialog) {
                        confirmation = null
                        enrolling = false
                        call.resolve()
                    }
                }.show()
        }
    }

    @PluginMethod
    fun signIn(call: PluginCall) {
        activity.runOnUiThread {
            try {
                check(!destroyed && !enrolling && flow == null && !offlineSigningIn && offlineSession == null)
                // The network may have disappeared after the last localStatus poll.
                if (context.hasNoDefaultNetwork()) {
                    call.reject("Network unavailable", "work_no_network")
                    return@runOnUiThread
                }
                flowGeneration = session.beginSignIn()
                val endpoint = checkNotNull(savedEndpoint())
                val transport = transport()
                val configuration = AppAuthConfiguration.Builder().setConnectionBuilder { uri ->
                    check(uri.toString() == "${WorkTransport.ORIGIN}/work/oauth/token")
                    transport.connection(uri)
                }.build()
                val authorization = AuthorizationService(context, configuration)
                service = authorization
                val request = AuthorizationRequest.Builder(
                    AuthorizationServiceConfiguration(Uri.parse("${WorkTransport.ORIGIN}/work/oauth/authorize"),
                        Uri.parse("${WorkTransport.ORIGIN}/work/oauth/token")),
                    "secpal-android", ResponseTypeValues.CODE, Uri.parse("${WorkTransport.ORIGIN}/work/android/callback"),
                ).setScope("work.android").setAdditionalParameters(mapOf("endpoint" to endpoint.toString())).build()
                check(request.codeVerifierChallengeMethod == "S256")
                flow = request
                startActivityForResult(call, authorization.getAuthorizationRequestIntent(request), "authorizationResult")
            } catch (_: Exception) {
                finishAuthorization()
                call.reject("Sign-in could not start", "authorization")
            }
        }
    }

    @PluginMethod
    fun prepareOffline(call: PluginCall) = execute(call) {
        check(!destroyed && !enrolling && !offlineSigningIn)
        resumeDutyJob()
        // Historical transfers never run on the interactive queue or signal
        // completion. Only a personal snapshot may project local PDF notices.
        val history = enrollment.history()
        if (history.isNotEmpty() && !context.hasNoDefaultNetwork() && recovering.compareAndSet(false, true)) {
            val app = context.applicationContext
            recovery.execute {
                try {
                    for (binding in history) {
                        try {
                            OfflineWork.recover(app, binding)
                        } catch (_: Exception) {
                            // Preserve unreadable or interrupted evidence for the next recovery attempt.
                        }
                    }
                } finally {
                    recovering.set(false)
                }
            }
        }
        offline().prepare { status ->
            if (status.optString("sessionId").isEmpty()) offlineSession?.let { closeOfflineSession(it) }
        }
    }

    @PluginMethod
    fun signInOffline(call: PluginCall) {
        activity.runOnUiThread {
            val draft = call.getObject("dutyDraft")
            val view = if (draft != null) runCatching { guardView(call) }.getOrNull() else null
            val continuation = draft != null && view != null && context.hasNoDefaultNetwork() && !stopped &&
                !pickerOpen && !offlineDocumentOpen && pendingExport == null && receipt == null
            if (destroyed || enrolling || flow != null || (!continuation && (session.access != null || draft != null)) ||
                offlineSigningIn || offlineSession != null) {
                call.reject("End the current WORK session first", "offline_session")
                return@runOnUiThread
            }
            offlineSigningIn = true
            val generation = offlineGeneration.incrementAndGet()
            executor.execute {
                val attempt = runCatching { offline().begin() }.getOrNull()
                activity.runOnUiThread {
                    if (attempt == null || generation != offlineGeneration.get() || activity.isFinishing) {
                        offlineSigningIn = false
                        call.reject("Offline sign-in unavailable", "offline_authority")
                        return@runOnUiThread
                    }
                    offlineReader = OfflineFidoTransport(activity, attempt.fido) { assertion ->
                        offlineReader = null
                        executor.execute {
                            try {
                                check(generation == offlineGeneration.get() && assertion != null)
                                check(if (view == null) session.access == null else session.allows(view))
                                val status = offline().finish(attempt, assertion)
                                val id = status.getString("sessionId")
                                synchronized(offlineTransition) {
                                    check(generation == offlineGeneration.get())
                                    if (view != null) {
                                        check(!stopped && context.hasNoDefaultNetwork())
                                        session.handoff(view) {
                                            offline().resumeDuty(id, checkNotNull(view.authorization.access.membership), view.site, checkNotNull(draft))
                                            session.clear()
                                        }
                                    }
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
                    }.also { it.start() }
                }
            }
        }
    }

    @PluginMethod
    fun offlineLogbook(call: PluginCall) = execute(call) {
        val id = checkNotNull(call.getString("sessionId"))
        check(id == offlineSession)
        val result = offline().snapshot(id, enrollment.history())
        check(id == offlineSession)
        result
    }

    @PluginMethod
    fun recordOfflineGuardEntry(call: PluginCall) = execute(call) {
        val id = checkNotNull(call.getString("sessionId"))
        check(id == offlineSession)
        val input = checkNotNull(call.getObject("record"))
        // Queue before the durable append. The job runs on this same executor.
        if (input.has("duty") || input.has("movement") && !input.isNull("dutyRevision"))
            dutyJob.beforeCapture()
        offline().record(id, input) { persist ->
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
            val png = runCatching { offline().checkAttachmentSession(checkNotNull(id)) }.getOrNull()
            activity.runOnUiThread {
                synchronized(offlineTransition) {
                    try {
                        check(png != null && id == offlineSession && generation == offlineGeneration.get() && !offlineDocumentOpen)
                        offlineDocument = OfflineDocument(call, checkNotNull(id), generation, png)
                        offlineDocumentOpen = true
                        bridge.webView.visibility = View.INVISIBLE
                        val types = arrayOf("image/jpeg")
                        offlineDocumentPicker.value.launch(if (png) types + "image/png" else types)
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
                JSObject().put("type", OfflineGuardFiles.media(bytes, selected.png))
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
        } catch (_: UnsupportedOfflinePng) {
            if (complete.compareAndSet(false, true)) selected.call.reject("Unsupported PNG profile", "offline_png_profile")
        } catch (_: Exception) {
            if (complete.compareAndSet(false, true)) selected.call.reject("Original could not be read", "work_unavailable")
        }
    }

    private fun checkOfflineDocument(selected: OfflineDocument) {
        check(selected.session == offlineSession && selected.generation == offlineGeneration.get())
        check(offline().checkAttachmentSession(selected.session) == selected.png)
    }

    @PluginMethod
    fun signOutOffline(call: PluginCall) {
        call.getString("sessionId")?.let { closeOfflineSession(it) }
        call.resolve()
    }

    // Reader mode is owned by a single visible stock request. Never dispatch
    // NDEF, launch an intent, or pass a tag or its raw identifier to JavaScript.
    private var reading: PluginCall? = null
    private var tagDisplay: AlertDialog? = null
    private val readerTimer = Handler(Looper.getMainLooper())

    private fun stopReader(call: PluginCall? = reading, digest: String? = null) {
        if (call == null || call !== reading) return
        reading = null
        readerTimer.removeCallbacksAndMessages(null)
        runCatching { NfcAdapter.getDefaultAdapter(context)?.disableReaderMode(activity) }
        if (digest == null) call.reject("Label unavailable", "work_unavailable")
        else call.resolve(JSObject().put("digest", digest))
    }

    @PluginMethod
    fun cancelEquipmentTag(call: PluginCall) {
        readerTimer.post {
            if (reading?.getString("request") == call.getString("request")) stopReader()
            call.resolve()
        }
    }

    @PluginMethod
    fun readEquipmentTag(call: PluginCall) {
        readerTimer.post {
            if (reading != null || destroyed || !activity.hasWindowFocus()) {
                call.reject("Label unavailable", "work_unavailable")
                return@post
            }
            reading = call
            readerTimer.postDelayed({ stopReader(call) }, 20000)
            executor.execute {
                val site = call.getString("siteId").orEmpty()
                val id = call.getString("sessionId")
                val generation = offlineGeneration.get()
                fun authorized(): Boolean = runCatching {
                    if (call.getString("enrollment") != null) {
                        val view = guardView(call)
                        val access = view.authorization.access
                        val path = "${WorkTransport.API}/tenants/${access.membership}/sites/${view.site}/guard-log/equipment"
                        val permissions = transport().request(path, "GET", null, access.token).getLong("permissions")
                        session.allows(view) && permissions and (1L shl 45) != 0L
                    } else if (call.getString("viewId") != null) guardView(call).site.toString() == site
                    else {
                        offline().checkEquipmentScope(checkNotNull(id), site)
                        offlineSession == id && generation == offlineGeneration.get()
                    }
                }.getOrDefault(false)
                val allowed = authorized()
                readerTimer.post start@{
                    if (reading !== call) return@start
                    try {
                        check(allowed && !destroyed && activity.hasWindowFocus())
                        val adapter = checkNotNull(NfcAdapter.getDefaultAdapter(context))
                        check(adapter.isEnabled)
                        val once = AtomicBoolean()
                        adapter.enableReaderMode(activity, { tag ->
                            if (once.compareAndSet(false, true)) {
                                val digest = runCatching { equipmentTagDigest(site, tag.id) }.getOrNull()
                                executor.execute {
                                    val valid = authorized()
                                    readerTimer.post {
                                        val current = valid && reading === call && !destroyed && activity.hasWindowFocus()
                                        val expected = call.getString("enrollment")
                                        if (current && digest != null && digest == expected &&
                                            runCatching { guardView(call) }.isSuccess) {
                                            tagDisplay = AlertDialog.Builder(activity)
                                                .setTitle("NFC · UID")
                                                .setMessage(java.util.HexFormat.of().withUpperCase().formatHex(tag.id))
                                                .setPositiveButton(android.R.string.ok, null).show()
                                        }
                                        stopReader(call, digest.takeIf { current })
                                    }
                                }
                            }
                        }, NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_V or
                            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null)
                    } catch (_: Exception) {
                        stopReader(call)
                    }
                }
            }
        }
    }

    override fun handleOnPause() {
        stopReader()
        tagDisplay?.dismiss()
        tagDisplay = null
        super.handleOnPause()
    }

    override fun handleOnStop() {
        val pending = synchronized(this) {
            stopped = true
            receiptGeneration.incrementAndGet()
            receipt.also { discardReceipt(it) }
        }
        if (pending != null) notifyListeners("receiptStopped", JSObject().apply { put("attempt", pending.attempt.toString()) })
        confirmation?.dismiss()
        val picking = synchronized(offlineTransition) {
            offlineDocumentOpen && offlineDocument?.session == offlineSession
        }
        if (!picking) closeOfflineSession()
        executor.execute { resumeDutyJob() }
        super.handleOnStop()
    }

    override fun handleOnResume() {
        super.handleOnResume()
        if (stopped) executor.execute { resumeDutyJob() }
        stopped = false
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
        }
        notifyListeners("offlineChanged", JSObject())
        executor.execute {
            offlineWork?.clear()
        }
    }

    private fun offline() = offlineWork ?: checkNotNull(enrollment.active()).let {
        OfflineWork(context, it.id, it.entry()).also { worker -> offlineWork = worker }
    }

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

    private fun withSelection(call: PluginCall, operation: (GuardExportAuthorization) -> JSONObject) {
        // Capture the exact selection before queueing, including its generation.
        val selection = runCatching {
            session.exportAuthorization(call.getString("sessionId"), UUID.fromString(call.getString("membershipId")))
        }.getOrNull()
        if (selection == null) {
            call.reject("Selection no longer active", "work_unavailable")
            return
        }
        execute(call, sessionBound = true) {
            check(session.allows(selection))
            val response = operation(selection)
            check(session.allows(selection))
            response
        }
    }

    @PluginMethod
    fun qualificationMandates(call: PluginCall) = withSelection(call) { selection ->
        val access = selection.access
        val base = "${WorkTransport.API}/tenants/${access.membership}/qualification-mandates"
        val operation = call.getString("operation")
        fun post(body: JSONObject): JSONObject {
            check(session.allows(selection))
            return transport().request("$base/$operation", "POST", body, access.token)
        }
        when (operation) {
            "members", "units", "list" -> {
                val path = if (operation == "list") base else "$base/$operation"
                val after = call.getString("after")?.let { "?after=${UUID.fromString(it)}" }.orEmpty()
                transport().request(path + after, token = access.token)
            }
            "preview" -> post(JSONObject()
                .put("memberId", UUID.fromString(call.getString("memberId")).toString())
                .put("establishmentId", UUID.fromString(call.getString("establishmentId")).toString())
                .put("validUntil", checkNotNull(call.getString("validUntil"))))
            "options" -> {
                val action = call.getString("action")
                require(action == "request" || action == "revoke")
                require(call.getBoolean("checked") == true)
                val mandate = checkNotNull(call.getObject("mandate"))
                val response = post(JSONObject().put("action", action).put("mandate", mandate).put("checked", true))
                check(response.getString("action") == action &&
                    response.getString("fingerprint") == mandate.getString("fingerprint"))
                val ticket = response.getString("ticket")
                val browser = checkNotNull(BrowserSelector.select(context, AnyBrowserMatcher.INSTANCE))
                val handle = session.startMandate(selection, ticket, browser.packageName) {
                    check(!destroyed && !stopped)
                    activity
                }
                Handler(Looper.getMainLooper()).postDelayed({ session.discardMandate(handle) }, 120_000L)
                JSONObject().put("handle", handle.toString())
            }
            "verify" -> {
                val ticket = session.takeMandate(selection, UUID.fromString(call.getString("handle")))
                post(JSONObject().put("ticket", ticket))
            }
            "cancel" -> {
                session.discardMandate(UUID.fromString(call.getString("handle")))
                JSONObject()
            }
            else -> error("Unknown mandate operation")
        }
    }

    @PluginMethod
    fun qualificationRequests(call: PluginCall) {
        withSelection(call) { selection ->
            val access = selection.access
            val action = call.getString("action")
            val resource = when (action) {
                "list", "issue", "withdraw" -> "qualification-requests"
                "uses", "inspect", "release", "revoke" -> "qualification-use"
                else -> error("Unknown qualification action")
            }
            val base = "${WorkTransport.API}/tenants/${access.membership}/$resource"
            if (action == "list" || action == "uses") {
                val cursor = call.getString("cursor")
                require(cursor == null || cursor.matches(Regex("[A-Za-z0-9_-]{1,256}")))
                val reference = call.getString("reference")
                val requestId = call.getString("requestId")
                check(session.allows(selection))
                if (reference == null && requestId == null) {
                    transport().request(base + cursor?.let { "?cursor=$it" }.orEmpty(), token = access.token)
                } else {
                    // Personnel references must not enter URLs or access logs.
                    require(!reference.isNullOrBlank() && reference.length <= 40)
                    require(requestId == null || UUID.fromString(requestId).toString().equals(requestId, ignoreCase = true))
                    val filter = JSONObject().put("reference", reference).put("requestId", requestId).put("cursor", cursor)
                    transport().request(base, "POST", filter, access.token)
                }
            } else {
                val employee = UUID.fromString(call.getString("employeeId"))
                val qualification = UUID.fromString(call.getString("qualificationId"))
                val body = JSONObject().put("revision", checkNotNull(call.getString("revision")))
                val path = "$base/$employee/$qualification"
                val target = when (action) {
                    "issue" -> {
                        body.put("deleteAt", checkNotNull(call.getString("deleteAt")))
                        path
                    }
                    "withdraw" -> "$path/${UUID.fromString(call.getString("requestId"))}/withdraw"
                    "inspect" -> "$path/${UUID.fromString(call.getString("requestId"))}"
                    "release", "revoke" -> {
                        body.put("viewId", UUID.fromString(call.getString("viewId")).toString())
                        body.put("withdraw", action == "revoke")
                        for (flag in listOf("sourceChecked", "words", "pdf")) {
                            body.put(flag, checkNotNull(call.getBoolean(flag)))
                        }
                        "$path/${UUID.fromString(call.getString("requestId"))}"
                    }
                    else -> error("Unknown qualification action")
                }
                check(session.allows(selection))
                if (action == "inspect") transport().request(target, token = access.token)
                else transport().request(target, "POST", body, access.token)
            }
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
            readerTimer.post { tagDisplay?.dismiss() }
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
        if (call.getString("operation") == "equipment-receipt" && call.getObject("body")?.optString("action") == "assert") {
            assertReceipt(call, view)
            return
        }
        val generation = receiptGeneration.get()
        execute(call, sessionBound = true) { guardRequest(call, view, generation) }
    }

    private fun guardRequest(call: PluginCall, view: GuardView, generation: Long): JSONObject {
        check(session.allows(view))
        val authorization = view.authorization
        val operation = checkNotNull(call.getString("operation"))
        val body = call.getObject("body")
        val company = operation.startsWith("company-")
        val name = operation.removePrefix("company-")
        val site = if (company) "" else "/sites/${view.site}"
        val valid = when {
            company -> name in setOf("templates", "retention")
            body == null -> name in setOf("equipment", "setup", "routes", "retention")
            name.startsWith("books/") -> UUID.fromString(name.substringAfter('/')).toString() == name.substringAfter('/')
            else -> name in setOf("duty-view", "duty-source", "duty-report", "duty-journal", "duty-plans", "duty", "duty-photo", "duty-with-attachments", "equipment", "equipment-receipt", "books", "templates", "routes", "retention", "entries", "query", "change", "history", "proof",
                "matter-access", "entries-with-attachments", "supplement-with-attachments", "attachment-page", "attachment-access")
        }
        require(valid)
        val preview = name == "attachment-page" || name == "attachment-access"
        if (preview) check(!stopped && receiptGeneration.get() == generation)
        val path = "${WorkTransport.API}/tenants/${authorization.access.membership}$site/guard-log/$name"
        val attempt = if (name == "equipment-receipt") UUID.fromString(checkNotNull(body).getString("attempt")) else null
        var payload: JSONObject? = body
        if (attempt != null) {
            val pending = receipt
            val action = checkNotNull(body).getString("action")
            if (action != "cancel") check(!stopped && receiptGeneration.get() == generation)
            when (action) {
                "begin" -> receiptTimer.post { discardReceipt(pending) }
                "cancel" -> if (attempt == pending?.attempt) receiptTimer.post { discardReceipt(pending) }
                "finish" -> {
                    check(pending != null && pending.view === view && pending.attempt == attempt)
                    check(body.getString("declaration") == pending.proof.declaration)
                    payload = JSONObject(body.toString()).put("assertion", checkNotNull(pending.answer))
                }
                else -> error("Unknown receipt action")
            }
        }
        val result = transport().request(path, if (payload == null) "GET" else "POST", payload, authorization.access.token)
        check(session.allows(view))
        if (preview) check(!destroyed && !stopped && receiptGeneration.get() == generation)
        if (attempt != null && body?.optString("action") == "begin") {
            val pending = Receipt(view, attempt, EquipmentFidoRequest(result))
            synchronized(this) {
                check(!destroyed && !stopped && receiptGeneration.get() == generation && session.allows(view))
                receipt = pending
                receiptTimer.postDelayed({ discardReceipt(pending) }, pending, 90_000)
            }
            return pending.proof.display()
        }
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
    private val guardPng = guardOriginalDestination("image/png")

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
                require(type == null || type in setOf("image/jpeg", "image/png", "application/pdf"))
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
                                        "image/png" -> guardPng.value.launch("secpal-guard-original.png")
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
                if (pending.attachment != null) check(bytes.size in 1..OfflineGuardFiles.FILE_BYTES)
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
            discardReceipt(receipt?.takeUnless { session.allows(it.view) })
            pendingExport?.takeUnless(::exportIsCurrent)?.let { pending ->
                pendingExport = null
                pending.call.reject("Evidence package unavailable", "work_unavailable")
            }
        }
    }

    override fun handleOnDestroy() {
        destroyed = true
        discardReceipt(receipt)
        receiptTimer.removeCallbacksAndMessages(null)
        stopReader()
        confirmation?.dismiss()
        session.clear()
        pendingExport = null
        offlineGeneration.incrementAndGet()
        offlineImportTimer.removeCallbacksAndMessages(null)
        offlineImports.shutdownNow()
        if (offlineDocumentPicker.isInitialized()) offlineDocumentPicker.value.unregister()
        if (guardDocument.isInitialized()) guardDocument.value.unregister()
        if (guardJpeg.isInitialized()) guardJpeg.value.unregister()
        if (guardPdf.isInitialized()) guardPdf.value.unregister()
        if (guardPng.isInitialized()) guardPng.value.unregister()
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

    private fun savedEndpoint() = enrollment.active()?.id

    private fun transport() = WorkTransport(checkNotNull(enrollment.active()).entry())

    private fun finishAuthorization() {
        flow = null
        service?.dispose()
        service = null
    }

    private fun execute(call: PluginCall, sessionBound: Boolean = false, operation: () -> JSONObject) {
        executor.execute {
            if (destroyed || sessionBound && (session.access?.id?.toString()?.equals(call.getString("sessionId")) != true)) {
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
