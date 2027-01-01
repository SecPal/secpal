// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class MandateProofTest {
    @Test
    fun onlyTheExactSelectionCanUseTheBrowserHandoffOnce() {
        val session = WorkSession()
        val member = UUID.randomUUID()
        session.signIn(session.beginSignIn(), "synthetic")
        val id = checkNotNull(session.access).id.toString()
        session.confirmSelection(session.beginSelection(), member)
        val current = session.exportAuthorization(id, member)
        val ticket = "test_123-abc"
        val first = session.startMandate(current, ticket) {}
        assertEquals(ticket, session.takeMandate(current, first))
        assertTrue(runCatching { session.takeMandate(current, first) }.isFailure)
        val cancelled = session.startMandate(current, ticket) {}
        session.discardMandate(cancelled)
        assertTrue(runCatching { session.takeMandate(current, cancelled) }.isFailure)
        val pending = session.startMandate(current, ticket) {}
        session.invalidateExports(id)
        session.confirmSelection(session.beginSelection(), member)
        val again = session.exportAuthorization(id, member)
        assertTrue(runCatching { session.takeMandate(again, pending) }.isFailure)
        var launched = false
        assertTrue(runCatching { session.startMandate(current, ticket) { launched = true } }.isFailure)
        assertTrue(!launched)
        val old = session.startMandate(again, ticket) {}
        session.clear()
        session.signIn(session.beginSignIn(), "replacement")
        session.confirmSelection(session.beginSelection(), member)
        val replacement = session.exportAuthorization(checkNotNull(session.access).id.toString(), member)
        assertTrue(runCatching { session.takeMandate(replacement, old) }.isFailure)
    }

    @Test
    fun onlyAnOpaqueFragmentOnTheFixedOrigin() {
        val ticket = "proof_123-abc"
        assertEquals("${WorkTransport.ORIGIN}/work/mandate-proof#$ticket", mandateUri(ticket).toString())
        for (invalid in listOf("", "a/b", "a?b", "a#b", "a%20b", "https://example.test/")) {
            assertTrue(runCatching { mandateUri(invalid) }.isFailure)
        }
    }
}
