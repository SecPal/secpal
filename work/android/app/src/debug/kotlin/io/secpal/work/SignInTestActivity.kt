// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.os.Bundle
import android.view.WindowManager
import com.getcapacitor.BridgeActivity
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin

// Debug only. Use the packaged WebView and Capacitor dispatcher without
// loading the registered endpoint, opening a browser or handling any proof.
class SignInTestActivity : BridgeActivity() {
    @Volatile var disconnected = true
    @Volatile var prepared = true
    @Volatile var attempted = ""
    val page get() = bridge.webView

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        registerPlugin(SignInTestEndpoint::class.java)
        super.onCreate(savedInstanceState)
    }
}

@CapacitorPlugin(name = "WorkEndpoint")
class SignInTestEndpoint : Plugin() {
    private val host get() = activity as SignInTestActivity

    @PluginMethod
    fun localStatus(call: PluginCall) {
        call.resolve(JSObject().apply {
            put("id", "synthetic")
            put("noDefaultNetwork", host.disconnected)
            put("offline", JSObject().put("ready", host.prepared))
        })
    }

    @PluginMethod
    fun prepareOffline(call: PluginCall) = call.resolve()

    @PluginMethod
    fun signInOffline(call: PluginCall) {
        host.attempted = "offline"
        call.reject("Cancelled", "offline_authorization")
    }

    @PluginMethod
    fun signIn(call: PluginCall) {
        host.attempted = "online"
        call.reject("Cancelled", "authorization")
    }
}
