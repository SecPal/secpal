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
import org.json.JSONArray
import org.json.JSONObject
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
    fun reconciledOfflineProofKeepsItsOriginalFormatAtTheExportBoundary() {
        val format = "secpal-guard-evidence-v3"
        val proof = JSONObject().put("format", format).put("document", JSONArray().put(format))
        assertEquals(proof.toString(), guardEvidenceBytes(proof).toString(Charsets.UTF_8))
        proof.put("format", "secpal-guard-evidence-v2")
        assertTrue(runCatching { guardEvidenceBytes(proof) }.isFailure)
    }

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
    fun delayedAttachmentNeverStartsProviderWriteAfterScopeChanges() {
        val session = WorkSession()
        val tenant = UUID.randomUUID()
        val site = UUID.randomUUID()
        session.signIn(session.beginSignIn(), "synthetic original")
        val sessionId = checkNotNull(session.access).id.toString()
        session.confirmSelection(session.beginSelection(), tenant)
        fun open() = session.openGuardView(sessionId, tenant, site, UUID.randomUUID())
        val firstVisit = open()
        val destination = mutableListOf<String>()
        session.handoff(firstVisit) { destination.add("first authorized original") }
        session.closeGuardView(sessionId, firstVisit.id)
        assertTrue(runCatching { session.handoff(firstVisit) { destination.add("stale after Back") } }.isFailure)

        val nextVisit = open()
        session.closeGuardView(sessionId, firstVisit.id)
        assertTrue(session.allows(nextVisit))
        assertTrue(runCatching { session.handoff(firstVisit) { destination.add("stale after reentry") } }.isFailure)
        session.invalidateExports(sessionId)
        assertTrue(runCatching { session.handoff(nextVisit) { destination.add("stale after tenant switch") } }.isFailure)

        session.confirmSelection(session.beginSelection(), tenant)
        val beforeSignOut = open()
        session.clear()
        session.signIn(session.beginSignIn(), "synthetic replacement")
        session.confirmSelection(session.beginSelection(), tenant)
        session.openGuardView(checkNotNull(session.access).id.toString(), tenant, site, UUID.randomUUID())
        assertTrue(runCatching { session.handoff(beforeSignOut) { destination.add("stale after sign out") } }.isFailure)
        assertEquals(listOf("first authorized original"), destination)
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
