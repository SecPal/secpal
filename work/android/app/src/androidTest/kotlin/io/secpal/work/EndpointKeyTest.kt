// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.pm.PackageManager
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyFactory
import java.security.ProviderException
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
                assertThrows(StrongBoxUnavailableException::class.java) { key.generate(challenge, EnrollmentProfile.GRAPHENEOS_PIXEL8_STRONGBOX) }
                assertNull(key.entry())
                return
            }
            val entry = key.generate(challenge, EnrollmentProfile.GRAPHENEOS_PIXEL8_STRONGBOX)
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
            assertThrows(IllegalStateException::class.java) { key.generate(challenge, EnrollmentProfile.GRAPHENEOS_PIXEL8_STRONGBOX) }
        } finally {
            key.delete()
        }
        assertNull(key.entry())
    }

    @Test
    fun teeProfileAcceptsOnlyAnExplicitTeeKey() {
        val key = EndpointKey.new()
        val challenge = ByteArray(32).also(SecureRandom()::nextBytes)
        try {
            val entry = try {
                key.generate(challenge, EnrollmentProfile.SAMSUNG_XCOVER7_TEE)
            } catch (_: ProviderException) {
                assertNull(key.entry())
                return
            } catch (_: IllegalStateException) {
                assertNull(key.entry())
                return
            }
            val info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(entry.privateKey, KeyInfo::class.java)
            assertEquals(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, info.securityLevel)
            assertNull(entry.privateKey.encoded)
            val certificate = entry.x509Chain().first()
            assertNotNull(certificate.getExtensionValue("1.3.6.1.4.1.11129.2.1.17"))
            for (algorithm in listOf("NONEwithECDSA", "SHA256withECDSA")) {
                val proof = Signature.getInstance(algorithm).run {
                    initSign(entry.privateKey)
                    update(challenge)
                    sign()
                }
                val accepted = Signature.getInstance(algorithm).run {
                    initVerify(certificate.publicKey)
                    update(challenge)
                    verify(proof)
                }
                assertTrue(accepted)
            }
        } finally {
            key.delete()
        }
        assertNull(key.entry())
    }

    @Test
    fun unknownProfileCannotSelectKeystoreGeneration() {
        assertThrows(NoSuchElementException::class.java) { EnrollmentProfile.read("automatic") }
    }

    @Test
    fun rejectWrongChallengeLengthBeforeCreatingAKey() {
        val key = EndpointKey.new()
        assertThrows(IllegalArgumentException::class.java) { key.generate(ByteArray(31), EnrollmentProfile.SAMSUNG_XCOVER7_TEE) }
        assertNull(key.entry())
    }
}
