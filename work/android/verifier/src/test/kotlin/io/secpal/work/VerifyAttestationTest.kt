// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import com.android.keyattestation.verifier.DeviceIdentity
import com.android.keyattestation.verifier.SecurityLevel
import com.android.keyattestation.verifier.VerificationResult
import com.android.keyattestation.verifier.VerifiedBootState
import com.google.protobuf.ByteString
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VerifyAttestationTest {
    @Test
    fun rejectSoftwareUnqualifiedHardwareAndBootState() {
        val key = KeyPairGenerator.getInstance("EC").generateKeyPair().public
        val result = VerificationResult.Success(
            key, ByteString.copyFrom(ByteArray(32)), SecurityLevel.STRONG_BOX, VerifiedBootState.SELF_SIGNED,
            true, null, DeviceIdentity(),
        )
        assertTrue(qualifiedHardware(result))
        assertFalse(qualifiedHardware(result.copy(securityLevel = SecurityLevel.SOFTWARE)))
        assertFalse(qualifiedHardware(result.copy(securityLevel = SecurityLevel.TRUSTED_ENVIRONMENT)))
        assertFalse(qualifiedHardware(result.copy(verifiedBootState = VerifiedBootState.UNVERIFIED)))
        assertFalse(qualifiedHardware(result.copy(verifiedBootState = VerifiedBootState.FAILED)))
        assertFalse(qualifiedHardware(result.copy(deviceLocked = false)))
    }

    @Test
    fun rejectMalformedAndUntrustedChains() {
        val challenge = Base64.getEncoder().encodeToString(ByteArray(32))
        assertNull(verify(VerificationRequest(challenge, List(3) { "invalid" }, emptySet())))
        val key = KeyPairGenerator.getInstance("EC").generateKeyPair()
        val name = X500Principal("CN=Untrusted qualification test")
        val now = System.currentTimeMillis()
        val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(now - 1000), Date(now + 60000), name, key.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private))
        val encoded = Base64.getEncoder().encodeToString(JcaX509CertificateConverter().getCertificate(certificate).encoded)
        assertNull(verify(VerificationRequest(challenge, List(3) { encoded }, emptySet())))
    }
}
