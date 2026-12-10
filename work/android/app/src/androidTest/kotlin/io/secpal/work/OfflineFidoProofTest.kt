// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineFidoProofTest {
    @Test
    fun discoverableAssertionsRequireExactlyOneEligibleHandle() {
        val employee = byteArrayOf(1)
        val secondEmployee = byteArrayOf(2)
        val installationAdmin = byteArrayOf(3)
        val unrelatedAccount = byteArrayOf(4)
        val proof = OfflineFidoProof(
            "https://work.example.test", "work.example.test", UUID.randomUUID(), listOf(employee, secondEmployee),
        )

        assertEquals(1, proof.eligibleAssertionIndex(listOf(installationAdmin, employee.copyOf(), unrelatedAccount)))
        assertNull(proof.eligibleAssertionIndex(listOf(installationAdmin, unrelatedAccount)))
        assertNull(proof.eligibleAssertionIndex(listOf(employee, installationAdmin, secondEmployee)))
        assertNull(proof.eligibleAssertionIndex(listOf(employee, employee.copyOf())))
    }

    @Test
    fun freshProofRequiresMatchingCredentialRpAndBothAuthenticatorFlags() {
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val assigned = OfflineFidoCredential(byteArrayOf(21), key.public.encoded, byteArrayOf(32))
        val grant = UUID.randomUUID()
        val attempt = OfflineFidoProof("https://work.example.test", "work.example.test", grant, listOf(assigned.userHandle))
        val next = OfflineFidoProof("https://work.example.test", "work.example.test", grant, listOf(assigned.userHandle))

        fun assertion(flags: Byte, rpId: String = "work.example.test"): OfflineFidoAssertion {
            val digest = MessageDigest.getInstance("SHA-256")
            val authenticator = digest.digest(rpId.toByteArray()) + byteArrayOf(flags, 0, 0, 0, 1)
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(key.private)
                update(authenticator)
                update(digest.digest(attempt.clientDataJson))
                sign()
            }
            return OfflineFidoAssertion(assigned.id, attempt.clientDataJson, authenticator, signature, assigned.userHandle)
        }

        val valid = assertion(5)
        assertTrue(attempt.verifies(assigned, valid))
        assertFalse(next.verifies(assigned, valid))
        assertFalse(attempt.verifies(assigned, assertion(1)))
        assertFalse(attempt.verifies(assigned, assertion(4)))
        assertFalse(attempt.verifies(assigned, assertion(13)))
        assertFalse(attempt.verifies(assigned, assertion(5, "other.example.test")))
        assertFalse(attempt.verifies(assigned, valid.copy(credentialId = byteArrayOf(99))))
        assertFalse(attempt.verifies(assigned, valid.copy(userHandle = byteArrayOf(8))))
        assertFalse(attempt.verifies(assigned, valid.copy(signature = ByteArray(64))))
    }
}
