// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Test

class SignInWebViewTest {
    @Test
    fun packagedSignInUsesNativeAvailabilityWithoutMovingFocus() {
        ActivityScenario.launch(SignInTestActivity::class.java).use { scenario ->
            fun awaitPage(condition: String) {
                val deadline = SystemClock.elapsedRealtime() + 15_000
                val script = """
                    (() => {
                      const buttons = Array.from(document.querySelectorAll('button'));
                      const de = document.documentElement.lang === 'de';
                      const offline = buttons.find(b => b.textContent.trim() === (de ? 'Offline anmelden' : 'Sign in offline'));
                      const online = buttons.find(b => b.textContent.trim() === (de ? 'Mit Passkey anmelden' : 'Sign in with a passkey'));
                      return Boolean($condition);
                    })()
                """.trimIndent()
                while (SystemClock.elapsedRealtime() < deadline) {
                    val result = LinkedBlockingQueue<String>()
                    scenario.onActivity { it.page.evaluateJavascript(script) { value -> result.offer(value ?: "false") } }
                    if (result.poll(1, TimeUnit.SECONDS) == "true") return
                    SystemClock.sleep(100)
                }
                error("WORK WebView condition timed out: $condition")
            }
            awaitPage("buttons.length === 1 && offline && !offline.disabled")
            scenario.onActivity { activity ->
                activity.page.evaluateJavascript("document.querySelector('button').focus()", null)
                activity.disconnected = false
            }
            // Let the real status poll reconcile the native network change.
            awaitPage("online && !online.disabled && offline && document.activeElement === offline")
            scenario.onActivity { it.disconnected = true }
            awaitPage("buttons.length === 1 && offline && document.activeElement === offline")
            scenario.onActivity { it.page.evaluateJavascript("document.activeElement.click()", null) }
            awaitPage("document.querySelector('[role=alert]') && offline && !offline.disabled")
            scenario.onActivity {
                assertEquals("offline", it.attempted)
                it.prepared = false
            }
            awaitPage("buttons.length === 0 && document.querySelector('h1')")
        }
    }
}
