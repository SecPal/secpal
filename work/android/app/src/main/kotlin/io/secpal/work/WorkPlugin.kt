// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.activity.result.ActivityResult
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
import java.util.concurrent.atomic.AtomicLong

internal data class WorkAccess(val token: String, val id: UUID = UUID.randomUUID(), val membership: UUID? = null)

internal data class GuardExportAuthorization(val access: WorkAccess, val generation: Long) {
    fun isCurrent(current: WorkAccess?, generation: Long) =
        current === access && this.generation == generation
}

@CapacitorPlugin(name = "WorkEndpoint")
class WorkPlugin : Plugin() {
    private val state by lazy { context.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE) }
    private val executor = Executors.newSingleThreadExecutor()
    private var service: AuthorizationService? = null
    private var flow: AuthorizationRequest? = null
    @Volatile private var access: WorkAccess? = null
    private val sessionGeneration = AtomicLong()
    private var flowGeneration: Long = 0

    @PluginMethod
    fun localStatus(call: PluginCall) = execute(call) {
        val endpoint = savedEndpoint()
        if (endpoint == null) JSONObject() else JSONObject()
            .put("id", endpoint.toString()).put("fingerprint", state.getString("fingerprint", null))
            .put("signedIn", access != null).put("sessionId", access?.id?.toString())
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
                check(flow == null && access == null)
                flowGeneration = sessionGeneration.incrementAndGet()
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
                    check(sessionGeneration.get() == generation && access == null)
                    access = WorkAccess(token)
                    JSONObject()
                }
            }
        }
    }

    @PluginMethod
    fun status(call: PluginCall) = execute(call) { authorized("${WorkTransport.API}/status") }

    @PluginMethod
    fun selectTenant(call: PluginCall) {
        invalidateGuardExport()
        execute(call) {
            val current = access ?: throw WorkRequestException(401)
            val membership = UUID.fromString(call.getString("membershipId"))
            access = current.copy(membership = null)
            val result = authorized(tenantPath(call) + "/select", "POST")
            access = current.copy(membership = membership)
            result
        }
    }

    @PluginMethod
    fun sites(call: PluginCall) = execute(call) {
        val offset = call.getInt("offset") ?: 0
        require(offset in 0..10_000)
        authorized(tenantPath(call) + "/sites?offset=$offset")
    }

    @PluginMethod
    fun site(call: PluginCall) = execute(call) {
        val site = UUID.fromString(call.getString("siteId"))
        authorized(tenantPath(call) + "/sites/$site")
    }

    @PluginMethod
    fun guard(call: PluginCall) = execute(call) {
        val operation = checkNotNull(call.getString("operation"))
        val body = call.getObject("body")
        val company = operation.startsWith("company-")
        val name = operation.removePrefix("company-")
        val site = if (company) "" else "/sites/${UUID.fromString(call.getString("siteId"))}"
        val valid = when {
            company -> name in setOf("templates", "retention")
            body == null -> name in setOf("setup", "routes", "retention")
            name.startsWith("books/") -> UUID.fromString(name.substringAfter('/')).toString() == name.substringAfter('/')
            else -> name in setOf("books", "templates", "routes", "retention", "entries", "query", "change", "history", "proof", "matter-access")
        }
        require(valid)
        authorized(tenantPath(call) + site + "/guard-log/" + name, if (body == null) "GET" else "POST", body)
    }

    private data class PendingExport(val call: PluginCall, val authorization: GuardExportAuthorization,
        val site: UUID, val entry: UUID, val version: UUID)

    private var pendingExport: PendingExport? = null
    private var pickerOpen = false
    private val guardDocument = lazy {
        activity.activityResultRegistry.register(
            "secpal-guard-${UUID.randomUUID()}", ActivityResultContracts.CreateDocument("application/json"),
            ::finishGuardExport,
        )
    }

    @PluginMethod
    fun exportGuardEvidence(call: PluginCall) {
        activity.runOnUiThread {
            try {
                check(pendingExport == null && !pickerOpen)
                val original = checkNotNull(access)
                val membership = UUID.fromString(call.getString("membershipId"))
                check(original.membership == membership)
                val request = PendingExport(call, GuardExportAuthorization(original, sessionGeneration.get()), UUID.fromString(call.getString("siteId")),
                    UUID.fromString(call.getString("entryId")), UUID.fromString(call.getString("version")))
                pendingExport = request
                executor.execute {
                    try {
                        check(exportIsCurrent(request))
                        readGuardProof(request, "proof-access")
                        activity.runOnUiThread {
                            if (pendingExport === request) {
                                try {
                                    check(exportIsCurrent(request))
                                    pickerOpen = true
                                    guardDocument.value.launch("secpal-guard-evidence.json")
                                } catch (_: Exception) {
                                    pickerOpen = false
                                    pendingExport = null
                                    call.reject("Evidence package unavailable", "work_unavailable")
                                }
                            }
                        }
                    } catch (failure: Exception) {
                        if (failure is WorkRequestException && failure.status == 401) access = null
                        activity.runOnUiThread {
                            if (pendingExport === request) {
                                pendingExport = null
                                call.reject("Evidence package unavailable", "work_unavailable")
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
            val proof = readGuardProof(pending, "proof")
            check(proof.optString("format") == "secpal-guard-evidence-v1" && exportIsCurrent(pending))
            checkNotNull(context.contentResolver.openOutputStream(destination, "w")).use {
                check(exportIsCurrent(pending))
                it.write(proof.toString().toByteArray(Charsets.UTF_8))
            }
            JSONObject()
        }
    }

    private fun exportIsCurrent(pending: PendingExport) =
        pending.authorization.isCurrent(access, sessionGeneration.get())

    private fun readGuardProof(pending: PendingExport, operation: String): JSONObject {
        val original = pending.authorization.access
        val path = "${WorkTransport.API}/tenants/${original.membership}/sites/${pending.site}/guard-log/$operation"
        val body = JSONObject().put("entryId", pending.entry.toString()).put("version", pending.version.toString())
        return transport().request(path, "POST", body, original.token)
    }

    private fun invalidateGuardExport() {
        sessionGeneration.incrementAndGet()
        activity.runOnUiThread {
            pendingExport?.call?.reject("Evidence package unavailable", "work_unavailable")
            pendingExport = null
        }
    }

    override fun handleOnDestroy() {
        sessionGeneration.incrementAndGet()
        access = null
        pendingExport = null
        if (guardDocument.isInitialized()) guardDocument.value.unregister()
        super.handleOnDestroy()
    }

    @PluginMethod
    fun signOut(call: PluginCall) {
        invalidateGuardExport()
        execute(call) {
            try {
                if (access != null) authorized("${WorkTransport.API}/logout", "POST")
            } finally {
                access = null
            }
            JSONObject()
        }
    }

    private fun tenantPath(call: PluginCall) = "${WorkTransport.API}/tenants/${UUID.fromString(call.getString("membershipId"))}"

    private fun authorized(path: String, method: String = "GET", body: JSONObject? = null): JSONObject =
        transport().request(path, method, body, token = access?.token ?: throw WorkRequestException(401))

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

    private fun execute(call: PluginCall, operation: () -> JSONObject) {
        executor.execute {
            try {
                call.resolve(JSObject.fromJSONObject(operation()))
            } catch (failure: WorkRequestException) {
                if (failure.status == 401) {
                    access = null
                    invalidateGuardExport()
                }
                call.reject("Work request was rejected", failure.status.toString(),
                    failure.reason?.let { JSObject().put("reason", it) })
            } catch (_: Exception) {
                call.reject("Could not complete the Work request", "work_unavailable")
            }
        }
    }
}
