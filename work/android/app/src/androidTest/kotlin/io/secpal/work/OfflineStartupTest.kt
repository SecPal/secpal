// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.UUID
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class OfflineStartupTest {
    @Test
    fun disconnectedStartupUsesLocalStatusWithoutStartingARequest() = fixture { context, endpoint, key, _ ->
        val work = OfflineWork(context, endpoint, key, noDefaultNetwork = { true }) { _, _, _ ->
            error("Startup without a default network attempted a request")
        }

        assertFalse(work.prepare { assertFalse(it.getBoolean("ready")) }.getBoolean("ready"))
    }

    @Test
    fun startupKeepsPendingVisibleUntilTransferStarts() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, id ->
            val store = OfflineWorkStore(context, endpoint)
            val payload = """{"submission":{}}""".toByteArray()
            store.append(id, payload)

            var disconnected = true
            var loseNetworkOnRefresh = true
            val attempts = mutableListOf<String>()
            val work = OfflineWork(context, endpoint, key, noDefaultNetwork = { disconnected }) { _, method, _ ->
                attempts.add(method)
                if (method == "GET" && loseNetworkOnRefresh) disconnected = true
                if (method == "POST") assertFalse(store.canShowPending(id))
                throw IOException("Synthetic transport interruption")
            }

            work.prepare { }
            assertTrue(attempts.isEmpty())
            assertTrue(store.canShowPending(id))

            disconnected = false
            work.prepare { }
            assertEquals(listOf("GET"), attempts)
            assertTrue(store.canShowPending(id))

            disconnected = false
            loseNetworkOnRefresh = false
            work.prepare { }
            assertEquals(listOf("GET", "GET", "POST"), attempts)
            assertFalse(store.canShowPending(id))
            assertArrayEquals(payload, store.readPending(id))

            disconnected = true
            work.prepare { }
            assertFalse(store.canShowPending(id))
            assertArrayEquals(payload, store.readPending(id))
        }
    }

    private fun fixture(test: (Context, UUID, KeyStore.PrivateKeyEntry, UUID) -> Unit) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val endpoint = UUID.randomUUID()
        val request = UUID.randomUUID()
        val alias = "secpal.offline.test.$endpoint"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256).build())
            }.generateKeyPair()
            test(context, endpoint, keys.getEntry(alias, null) as KeyStore.PrivateKeyEntry, request)
        } finally {
            keys.deleteEntry(alias)
            keys.deleteEntry("secpal.offline.$endpoint.pending")
            keys.deleteEntry("secpal.offline.$endpoint.visible.$request")
            File(context.noBackupFilesDir, "work-offline-$endpoint").deleteRecursively()
        }
    }
}
