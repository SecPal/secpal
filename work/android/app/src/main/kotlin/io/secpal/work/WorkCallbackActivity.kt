// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import net.openid.appauth.AuthorizationManagementActivity

// Explicit intents need the same boundary as verified links. Check the actual
// return URI before AppAuth reduces it to a response to the pending request.
internal fun acceptsWorkCallback(uri: Uri): Boolean =
    uri.isHierarchical && uri.scheme == "https" && uri.encodedAuthority == WorkTransport.HOST &&
        uri.encodedPath == "/work/android/callback" && uri.fragment == null &&
        uri.getQueryParameters("iss") == listOf(WorkTransport.ORIGIN + "/")

class WorkCallbackActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri = intent.data
        if (intent.action == Intent.ACTION_VIEW && uri != null && acceptsWorkCallback(uri)) {
            startActivity(AuthorizationManagementActivity.createResponseHandlingIntent(this, uri))
        }
        finish()
    }
}
