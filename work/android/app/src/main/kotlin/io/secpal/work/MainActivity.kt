// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.os.Bundle
import android.view.WindowManager
import android.webkit.PermissionRequest
import com.getcapacitor.Bridge
import com.getcapacitor.BridgeActivity
import com.getcapacitor.BridgeWebChromeClient

class MainActivity : BridgeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        registerPlugin(WorkPlugin::class.java)
        super.onCreate(savedInstanceState)
        bridge.webView.webChromeClient = WorkChromeClient(bridge)
    }
}

private class WorkChromeClient(bridge: Bridge) : BridgeWebChromeClient(bridge) {
    override fun onPermissionRequest(request: PermissionRequest) {
        val origin = request.origin
        if (origin.scheme == "https" && origin.host == "localhost" && origin.port in setOf(-1, 443)
            && request.resources.contentEquals(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))) {
            super.onPermissionRequest(request)
        } else {
            request.deny()
        }
    }
}
