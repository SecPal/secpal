// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import com.android.keyattestation.verifier.GoogleTrustAnchors
import com.android.keyattestation.verifier.Origin
import com.android.keyattestation.verifier.SecurityLevel
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Base64
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VerifyAttestationTest {
    @Test
    fun requireMatchingHardwareLevelsAndGeneratedOrigin() {
        val tee = SecurityLevel.TRUSTED_ENVIRONMENT
        val strongBox = SecurityLevel.STRONG_BOX
        val software = SecurityLevel.SOFTWARE
        assertTrue(qualifiedHardware(tee, tee, Origin.GENERATED))
        assertTrue(qualifiedHardware(strongBox, strongBox, Origin.GENERATED))
        assertFalse(qualifiedHardware(software, software, Origin.GENERATED))
        assertFalse(qualifiedHardware(tee, software, Origin.GENERATED))
        assertFalse(qualifiedHardware(tee, strongBox, Origin.GENERATED))
        assertFalse(qualifiedHardware(strongBox, tee, Origin.GENERATED))
        assertFalse(qualifiedHardware(tee, tee, null))
        for (origin in Origin.entries.filterNot { it == Origin.GENERATED }) {
            assertFalse(qualifiedHardware(tee, tee, origin))
        }
    }

    @Test
    fun anchorsMatchBothPublishedGoogleCertificates() {
        val roots = GoogleTrustAnchors().map { it.trustedCert }
        val digests = roots.map {
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(it.encoded))
        }.toSet()
        assertEquals(setOf(
            "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
            "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
        ), digests)
        for (root in roots) {
            assertEquals(root, trustedRoot(root)?.trustedCert)
        }
    }

    @Test
    fun rejectMalformedAndUntrustedChains() {
        val challenge = Base64.getEncoder().encodeToString(ByteArray(32))
        assertNull(verify(VerificationRequest(challenge, List(3) { "invalid" }, emptySet())))
        val key = KeyPairGenerator.getInstance("EC").generateKeyPair()
        val name = GoogleTrustAnchors().first().trustedCert.subjectX500Principal
        val now = System.currentTimeMillis()
        val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(now - 1000), Date(now + 60000), name, key.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private))
        val untrusted = JcaX509CertificateConverter().getCertificate(certificate)
        assertNull(trustedRoot(untrusted))
        val encoded = Base64.getEncoder().encodeToString(untrusted.encoded)
        assertNull(verify(VerificationRequest(challenge, List(3) { encoded }, emptySet())))
    }
}
