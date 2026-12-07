// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import android.content.pm.PackageManager
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.security.SecureRandom
import java.security.Signature

@RunWith(AndroidJUnit4::class)
class EndpointKeyTest {
    @Test
    fun freshKeyIsNeverReplacedBySoftware() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val key = EndpointKey.new()
        val challenge = ByteArray(32).also(SecureRandom()::nextBytes)
        try {
            if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
                assertThrows(StrongBoxUnavailableException::class.java) { key.generate(challenge) }
                assertNull(key.entry())
                return
            }
            val entry = key.generate(challenge)
            assertNull(entry.privateKey.encoded)
            val certificates = entry.x509Chain()
            assertTrue(certificates.size >= 3)
            assertNotNull(certificates.first().getExtensionValue("1.3.6.1.4.1.11129.2.1.17"))
            val verifier = Signature.getInstance("NONEwithECDSA")
            val proof = Signature.getInstance("NONEwithECDSA").run {
                initSign(entry.privateKey)
                update(challenge)
                sign()
            }
            verifier.initVerify(certificates.first().publicKey)
            verifier.update(challenge)
            assertTrue(verifier.verify(proof))
            assertThrows(IllegalStateException::class.java) { key.generate(challenge) }
        } finally {
            key.delete()
        }
        assertNull(key.entry())
    }

    @Test
    fun rejectWrongChallengeLengthBeforeCreatingAKey() {
        val key = EndpointKey.new()
        assertThrows(IllegalArgumentException::class.java) { key.generate(ByteArray(31)) }
        assertNull(key.entry())
    }
}
