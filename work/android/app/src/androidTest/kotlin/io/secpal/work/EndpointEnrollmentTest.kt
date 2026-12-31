// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import java.io.IOException
import java.util.UUID
import java.util.concurrent.Executors
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class EndpointEnrollmentTest {
    private val previous = EndpointBinding(UUID.randomUUID(), UUID.randomUUID(), "a".repeat(64))
    private val next = EndpointBinding(UUID.randomUUID(), UUID.randomUUID(), "b".repeat(64))

    private fun fixture(test: (() -> EndpointEnrollment) -> Unit) {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val name = "test.registration.${UUID.randomUUID()}"
        val state = app.getSharedPreferences(name, Context.MODE_PRIVATE)
        try {
            // Existing installations have only these three legacy fields.
            check(state.edit().putString("id", previous.id.toString()).putString("key", previous.key.toString())
                .putString("fingerprint", previous.fingerprint).commit())
            test { EndpointEnrollment(app.getSharedPreferences(name, Context.MODE_PRIVATE)) }
        } finally {
            app.deleteSharedPreferences(name)
        }
    }

    private fun result() = JSONObject().put("id", next.id.toString()).put("fingerprint", next.fingerprint)

    @Test
    fun lostResponseAndInterruptedActivationReuseTheSameStagedKey() = fixture { open ->
        var generated = 0
        fun stage(): Pair<UUID, String> {
            generated++
            return next.key to "challenge"
        }
        assertThrows(IOException::class.java) {
            open().complete(previous.id, { true }, ::stage) { key, challenge, resume ->
                assertFalse(resume)
                assertEquals(next.key, key)
                assertEquals("challenge", challenge)
                throw IOException("Lost response")
            }
        }
        assertTrue(open().pending())
        assertEquals(previous, open().active())
        assertTrue(open().history().isEmpty())
        var current = true
        assertThrows(IllegalStateException::class.java) {
            open().complete(previous.id, { current }, ::stage) { _, _, resume ->
                assertTrue(resume)
                current = false
                result()
            }
        }
        assertEquals(previous, open().active())
        assertTrue(open().pending())
        open().complete(previous.id, { true }, ::stage) { key, challenge, resume ->
            assertTrue(resume)
            assertEquals(next.key, key)
            assertEquals("challenge", challenge)
            result()
        }
        assertEquals(next, open().active())
        assertEquals(listOf(previous), open().history())
        assertFalse(open().pending())
        assertEquals(1, generated)
    }

    @Test
    fun queuedConfirmationCannotReplaceAChangedEndpoint() = fixture { open ->
        val queue = Executors.newSingleThreadExecutor()
        try {
            val attempts = List(2) {
                queue.submit<Boolean> {
                    runCatching {
                        open().complete(previous.id, { true }, { next.key to "fresh" }) { _, _, _ -> result() }
                    }.isSuccess
                }
            }
            assertEquals(listOf(true, false), attempts.map { it.get() })
            assertEquals(listOf(previous), open().history())
            assertEquals(next, open().active())
        } finally {
            queue.shutdownNow()
        }
    }

    @Test
    fun onlyAConfirmedNegativeEndsAnUncertainAttempt() = fixture { open ->
        fun reject(status: Int, reason: String? = null) {
            assertThrows(WorkRequestException::class.java) {
                open().complete(previous.id, { true }, { next.key to "challenge" }) { _, _, _ ->
                    throw WorkRequestException(status, reason)
                }
            }
            assertEquals(previous, open().active())
        }
        reject(503)
        reject(403)
        reject(409)
        assertTrue(open().pending())
        reject(409, "enrollment_restart")
        assertFalse(open().pending())
        assertTrue(open().history().isEmpty())
    }

    @Test
    fun signedOutTransitionFencesDelayedSignInAndRecoveryCannotRefreshGrants() {
        val session = WorkSession()
        val attempt = session.beginSignIn()
        session.clear()
        assertThrows(IllegalStateException::class.java) { session.signIn(attempt, "stale") }
        val api = WorkTransport.API
        assertEquals("$api/offline/receipt", recoveryPath("$api/offline/receipt"))
        assertEquals("$api/offline/submit?custody=true", recoveryPath("$api/offline/submit"))
        for (path in listOf("offline/prepare", "offline/prepare?timeChallenge=test", "offline/grant", "status", "enrollment")) {
            assertThrows(IllegalStateException::class.java) { recoveryPath("$api/$path") }
        }
    }
}
