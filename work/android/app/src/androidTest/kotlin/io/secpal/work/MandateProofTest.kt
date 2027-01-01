// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.ContextWrapper
import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class MandateProofTest {
    private val session = WorkSession()
    private val member = UUID.randomUUID()
    private val dispatched = mutableListOf<Intent>()
    private val browser = "test.selected.browser"
    private val context = object : ContextWrapper(InstrumentationRegistry.getInstrumentation().targetContext) {
        override fun startActivity(intent: Intent) {
            dispatched.add(intent)
        }
    }

    private fun select(): GuardExportAuthorization {
        val id = checkNotNull(session.access).id.toString()
        session.confirmSelection(session.beginSelection(), member)
        return session.exportAuthorization(id, member)
    }

    private fun start(selection: GuardExportAuthorization, ticket: String): UUID =
        session.startMandate(selection, ticket, browser) { context }

    @Test
    fun dispatchesOnlyTheOpaqueFragmentToTheSelectedBrowser() {
        session.signIn(session.beginSignIn(), "synthetic")
        val current = select()
        for (invalid in listOf("", "a/b", "a?b", "a#b", "a%20b", "https://example.test/")) {
            assertThrows(IllegalArgumentException::class.java) { start(current, invalid) }
        }
        assertEquals(0, dispatched.size)
        val handle = start(current, "proof_123-abc")
        val intent = dispatched.single()
        assertEquals(Intent.ACTION_VIEW, intent.action)
        assertEquals(setOf(Intent.CATEGORY_BROWSABLE), intent.categories)
        assertEquals(browser, intent.`package`)
        assertNull(intent.component)
        assertNull(intent.extras)
        assertEquals(Intent.FLAG_ACTIVITY_NO_HISTORY or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS, intent.flags)
        val uri = checkNotNull(intent.data)
        assertEquals("https://android.product.preview.secpal.dev/work/mandate-proof#proof_123-abc", uri.toString())
        assertNull(uri.encodedQuery)
        assertEquals("proof_123-abc", uri.encodedFragment)
        // The browser launch itself has not consumed the ticket.
        assertEquals("proof_123-abc", session.takeMandate(current, handle))
        assertThrows(IllegalStateException::class.java) { session.takeMandate(current, handle) }
    }

    @Test
    fun staleCompletionAndDelayedCancellationCannotConsumeTheNextHandoff() {
        session.signIn(session.beginSignIn(), "synthetic")
        val current = select()
        val first = start(current, "first")
        val second = start(current, "second")
        assertNotEquals(first, second)
        assertEquals(listOf("first", "second"), dispatched.map { it.data?.encodedFragment })
        assertThrows(IllegalStateException::class.java) { session.takeMandate(current, first) }
        session.discardMandate(first)
        assertEquals("second", session.takeMandate(current, second))
        assertThrows(IllegalStateException::class.java) { session.takeMandate(current, second) }
    }

    @Test
    fun cancellationReselectionAndReplacementInvalidateTheHandoff() {
        session.signIn(session.beginSignIn(), "synthetic")
        val current = select()
        val cancelled = start(current, "cancel")
        session.discardMandate(cancelled)
        assertThrows(IllegalStateException::class.java) { session.takeMandate(current, cancelled) }
        val pending = start(current, "pending")
        session.invalidateExports(current.access.id.toString())
        val again = select()
        assertThrows(IllegalStateException::class.java) { session.takeMandate(again, pending) }
        assertThrows(IllegalStateException::class.java) { start(current, "stale") }
        assertEquals(2, dispatched.size)
        val old = start(again, "old")
        session.clear()
        session.signIn(session.beginSignIn(), "replacement")
        val replacement = select()
        assertThrows(IllegalStateException::class.java) { session.takeMandate(replacement, old) }
    }
}
