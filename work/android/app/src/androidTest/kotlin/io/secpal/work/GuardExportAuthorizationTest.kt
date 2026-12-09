// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.Activity
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.activity.result.contract.ActivityResultContracts
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class GuardExportAuthorizationTest {
    @Test
    fun neitherSelectingBackNorSigningInAgainRestoresAuthorization() {
        val session = WorkSession()
        val member = UUID.randomUUID()
        session.signIn(session.beginSignIn(), "synthetic original")
        val original = checkNotNull(session.access).id.toString()
        session.confirmSelection(session.beginSelection(), member)
        val authorization = session.exportAuthorization(original, member)
        assertTrue(session.allows(authorization))
        session.invalidateExports(original)
        assertFalse(session.allows(authorization))
        assertTrue(runCatching { session.exportAuthorization(original, member) }.isFailure)
        session.confirmSelection(session.beginSelection(), UUID.randomUUID())
        session.confirmSelection(session.beginSelection(), member)
        assertFalse(session.allows(authorization))
        val afterSelection = session.exportAuthorization(original, member)
        assertTrue(session.allows(afterSelection))
        session.clear()
        assertFalse(session.allows(afterSelection))
        session.signIn(session.beginSignIn(), "synthetic replacement")
        session.confirmSelection(session.beginSelection(), member)
        assertFalse(session.allows(afterSelection))
        val replacement = session.exportAuthorization(checkNotNull(session.access).id.toString(), member)
        session.invalidateExports(original)
        assertTrue(session.allows(replacement))
    }

    @Test
    fun launcherReentryCancelsTheOriginalCreateDocumentResult() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val automation = instrumentation.uiAutomation
        val packageName = instrumentation.targetContext.packageName
        val results = LinkedBlockingQueue<Int>()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val create = guardDocumentContract()
                val launcher = activity.activityResultRegistry.register(
                    "test-guard-document", ActivityResultContracts.StartActivityForResult(),
                ) { results.add(it.resultCode) }
                launcher.launch(create.createIntent(activity, "secpal-guard-evidence.json"))
            }
            val deadline = SystemClock.elapsedRealtime() + 10_000
            while (automation.rootInActiveWindow?.packageName?.endsWith(".documentsui") != true &&
                SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
            assertTrue("System document picker opened",
                automation.rootInActiveWindow?.packageName?.endsWith(".documentsui") == true)
            val output = automation.executeShellCommand(
                "am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER " +
                    "-f 0x10200000 -n $packageName/${MainActivity::class.java.name}",
            )
            ParcelFileDescriptor.AutoCloseInputStream(output).use { it.readBytes() }
            assertEquals(Activity.RESULT_CANCELED, results.poll(15, TimeUnit.SECONDS))
        }
    }
}
