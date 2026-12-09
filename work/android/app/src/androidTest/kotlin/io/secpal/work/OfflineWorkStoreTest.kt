// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Test

class OfflineWorkStoreTest {
    @Test
    fun enrolledHandsetRejectsRolledBackAuthorityAndKeepsPendingEvidence() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val endpoint = UUID.randomUUID()
        val request = UUID.randomUUID()
        val directory = File(context.noBackupFilesDir, "work-offline-$endpoint")
        val authority = File(directory, "authority")
        val first = byteArrayOf(1, 2, 3)
        val second = byteArrayOf(2, 3, 4)
        val submission = byteArrayOf(5, 6, 7)
        try {
            val store = OfflineWorkStore(context, endpoint)
            store.replaceAuthority(first)
            val prior = authority.readBytes()
            store.append(request, submission)
            val reopened = OfflineWorkStore(context, endpoint)
            assertArrayEquals(first, reopened.readAuthority())
            assertArrayEquals(submission, reopened.readPending(request))
            reopened.replaceAuthority(second)
            assertArrayEquals(second, reopened.readAuthority())
            authority.writeBytes(prior)
            assertThrows(AEADBadTagException::class.java) { reopened.readAuthority() }
            reopened.invalidateAuthority()
            assertNull(reopened.readAuthority())
            assertArrayEquals(submission, reopened.readPending(request))
        } finally {
            val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            keys.deleteEntry("secpal.offline.$endpoint.authority")
            keys.deleteEntry("secpal.offline.$endpoint.pending")
            directory.deleteRecursively()
        }
    }
}
