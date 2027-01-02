// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.result.ActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.openid.appauth.AuthorizationException
import net.openid.appauth.AuthorizationManagementActivity
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationServiceConfiguration
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

private const val origin = WorkTransport.ORIGIN
private const val callback = "$origin/work/android/callback"
private const val testCode = "synthetic-code"

@RunWith(AndroidJUnit4::class)
class AuthorizationHandoffTest {
    @Test
    fun onlyThisInstallationCanReturnOrReceiveRequests() {
        val nfc64 = InstrumentationRegistry.getInstrumentation().targetContext.packageName == "io.secpal.nfc64"
        val standard = "https://android.product.preview.secpal.dev"
        val isolated = "https://nfc64.product.preview.secpal.dev"
        val other = if (nfc64) standard else isolated
        assertEquals(if (nfc64) isolated else standard, origin)
        fun link(site: String, issuer: String) = Uri.parse("$site/work/android/callback?iss=$issuer/")
        assertTrue(acceptsWorkCallback(link(origin, origin)))
        assertFalse(acceptsWorkCallback(link(other, origin)))
        assertFalse(acceptsWorkCallback(link(origin, other)))
        assertFalse(acceptsWorkCallback(link(other, other)))
        assertFalse(acceptsWorkCallback(Uri.parse(callback)))
        assertFalse(acceptsWorkCallback(Uri.parse("$callback?iss=$origin/&iss=$other/")))
        assertThrows(IllegalArgumentException::class.java) {
            WorkTransport().connection(Uri.parse("$other/work/oauth/token"))
        }
    }

    @Test
    fun packageRestrictedReturnCompletesOriginalAppAuthRequest() {
        val request = request()
        val result = complete(request, request.state)
        assertEquals(Activity.RESULT_OK, result.resultCode)
        val response = checkNotNull(AuthorizationResponse.fromIntent(checkNotNull(result.data)))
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
        val data = checkNotNull(complete(current, stale.state).data)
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
        val data = checkNotNull(result.data)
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

    private fun complete(request: AuthorizationRequest, state: String?): ActivityResult {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val external = Intent(instrumentation.targetContext, AuthorizationTestBrowser::class.java)
            .putExtra("state", state)
        val launch = AuthorizationManagementActivity.createStartForResultIntent(
            instrumentation.targetContext, request, external,
        )
        val responses = LinkedBlockingQueue<ActivityResult>()
        // Use the real app task and result registry. Starting the single-task
        // AppAuth manager as the scenario root drops its state on a redirect.
        return ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val launcher = activity.activityResultRegistry.register(
                    "test-work-authorization", ActivityResultContracts.StartActivityForResult(),
                ) { responses.add(it) }
                launcher.launch(launch)
            }
            val automation = instrumentation.uiAutomation
            val deadline = SystemClock.elapsedRealtime() + 10_000
            var clicked = false
            while (!clicked && SystemClock.elapsedRealtime() < deadline) {
                val button = automation.rootInActiveWindow
                    ?.findAccessibilityNodeInfosByText(AuthorizationTestBrowser.ACTION_LABEL)?.singleOrNull()
                clicked = button?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
                if (!clicked) SystemClock.sleep(50)
            }
            assertTrue("The test browser action was available", clicked)
            checkNotNull(responses.poll(15, TimeUnit.SECONDS)) { "The app did not receive an AppAuth result" }
        }
    }
}
