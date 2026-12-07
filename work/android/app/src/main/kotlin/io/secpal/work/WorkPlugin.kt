// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.activity.result.ActivityResult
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

@CapacitorPlugin(name = "WorkEndpoint")
class WorkPlugin : Plugin() {
    private val state by lazy { context.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE) }
    private val executor = Executors.newSingleThreadExecutor()
    private var service: AuthorizationService? = null
    private var flow: AuthorizationRequest? = null
    @Volatile private var accessToken: String? = null

    @PluginMethod
    fun localStatus(call: PluginCall) = execute(call) {
        val endpoint = savedEndpoint()
        if (endpoint == null) JSONObject() else JSONObject()
            .put("id", endpoint.toString()).put("fingerprint", state.getString("fingerprint", null))
            .put("signedIn", accessToken != null)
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
                check(flow == null)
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
        authorization.performTokenRequest(response.createTokenExchangeRequest()) { exchange, _ ->
            val token = exchange?.accessToken
            finishAuthorization()
            if (token == null || exchange?.tokenType?.equals("Bearer", ignoreCase = true) != true) {
                call.reject("Sign-in was rejected", "authorization")
            } else {
                accessToken = token
                call.resolve()
            }
        }
    }

    @PluginMethod
    fun status(call: PluginCall) = execute(call) { authorized("${WorkTransport.API}/status") }

    @PluginMethod
    fun selectTenant(call: PluginCall) = execute(call) {
        authorized(tenantPath(call) + "/select", "POST")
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
    fun signOut(call: PluginCall) = execute(call) {
        try {
            if (accessToken != null) authorized("${WorkTransport.API}/logout", "POST")
        } finally {
            accessToken = null
        }
        JSONObject()
    }

    private fun tenantPath(call: PluginCall) = "${WorkTransport.API}/tenants/${UUID.fromString(call.getString("membershipId"))}"

    private fun authorized(path: String, method: String = "GET"): JSONObject =
        transport().request(path, method, token = accessToken ?: throw WorkRequestException(401))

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
                if (failure.status == 401) accessToken = null
                call.reject("Work request was rejected", failure.status.toString())
            } catch (_: Exception) {
                call.reject("Could not complete the Work request", "work_unavailable")
            }
        }
    }
}
