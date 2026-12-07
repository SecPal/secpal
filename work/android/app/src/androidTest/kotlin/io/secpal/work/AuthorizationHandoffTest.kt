// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.openid.appauth.AuthorizationException
import net.openid.appauth.AuthorizationManagementActivity
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationServiceConfiguration
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

private const val origin = "https://android.product.preview.secpal.dev"
private const val callback = "$origin/work/android/callback"
private const val testCode = "synthetic-code"

@RunWith(AndroidJUnit4::class)
class AuthorizationHandoffTest {
    @Test
    fun packageRestrictedReturnCompletesOriginalAppAuthRequest() {
        val request = request()
        val result = complete(request, request.state)
        assertEquals(Activity.RESULT_OK, result.resultCode)
        val response = checkNotNull(AuthorizationResponse.fromIntent(checkNotNull(result.resultData)))
        assertEquals(testCode, response.authorizationCode)
        assertEquals(request.state, response.state)
        val exchange = response.createTokenExchangeRequest()
        assertEquals(Uri.parse(callback), exchange.redirectUri)
        assertEquals("S256", request.codeVerifierChallengeMethod)
        assertEquals(request.codeVerifier, exchange.codeVerifier)
    }

    @Test
    fun staleResponseFailsStateValidationInASecondTransaction() {
        val stale = request()
        val current = request()
        val data = checkNotNull(complete(current, stale.state).resultData)
        assertNull(AuthorizationResponse.fromIntent(data))
        assertEquals(
            AuthorizationException.AuthorizationRequestErrors.STATE_MISMATCH.code,
            AuthorizationException.fromIntent(data)?.code,
        )
    }

    @Test
    fun closingExternalActivityCancelsTheAuthorization() {
        val result = complete(request(), null)
        assertEquals(Activity.RESULT_CANCELED, result.resultCode)
        val data = checkNotNull(result.resultData)
        assertNull(AuthorizationResponse.fromIntent(data))
        assertEquals(
            AuthorizationException.GeneralErrors.USER_CANCELED_AUTH_FLOW.code,
            AuthorizationException.fromIntent(data)?.code,
        )
    }

    private fun request() = AuthorizationRequest.Builder(
        AuthorizationServiceConfiguration(Uri.parse("$origin/work/oauth/authorize"), Uri.parse("$origin/work/oauth/token")),
        "secpal-android", "code", Uri.parse(callback),
    ).setScope("work.android").build()

    private fun complete(request: AuthorizationRequest, state: String?): InstrumentationResult {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val external = Intent().setClassName(instrumentation.context.packageName, AuthorizationTestBrowser::class.java.name)
            .putExtra("state", state)
        val launch = AuthorizationManagementActivity.createStartForResultIntent(
            instrumentation.targetContext, request, external,
        )
        return ActivityScenario.launchActivityForResult<AuthorizationManagementActivity>(launch).use {
            val result = it.result
            InstrumentationResult(result.resultCode, result.resultData)
        }
    }

    private data class InstrumentationResult(val resultCode: Int, val resultData: Intent?)
}

// The external activity is installed only with androidTest. This tests AppAuth's
// Android lifecycle and intent resolution. Browser external-navigation rules are
// exercised separately on the qualification handset.
class AuthorizationTestBrowser : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val state = intent.getStringExtra("state")
        if (state != null) {
            val uri = "intent://${callback.removePrefix("https://")}?code=$testCode&state=$state" +
                "#Intent;scheme=https;package=io.secpal;action=android.intent.action.VIEW;end"
            startActivity(Intent.parseUri(uri, Intent.URI_INTENT_SCHEME).addCategory(Intent.CATEGORY_BROWSABLE))
        }
        finish()
    }
}
