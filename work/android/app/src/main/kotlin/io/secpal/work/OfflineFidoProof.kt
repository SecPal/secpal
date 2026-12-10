// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONObject
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.UUID

internal data class OfflineFidoCredential(
    val id: ByteArray,
    val publicKey: ByteArray,
    val userHandle: ByteArray,
)

internal data class OfflineFidoAssertion(
    val credentialId: ByteArray,
    val clientDataJson: ByteArray,
    val authenticatorData: ByteArray,
    val signature: ByteArray,
    val userHandle: ByteArray?,
)

// Each operation owns the fresh challenge and the exact client data it passed
// to CTAP. Only an assertion for that operation can open a personal session.
internal class OfflineFidoProof(
    origin: String,
    val rpId: String,
    grant: UUID,
    private val eligibleUserHandles: List<ByteArray>,
) {
    val nonce = ByteArray(32).also(SecureRandom()::nextBytes)
    val challenge = sha256("SecPal WORK offline assertion v1\n$grant\n".toByteArray(Charsets.UTF_8) + nonce)
    val clientDataJson = JSONObject()
        .put("type", "webauthn.get")
        .put("origin", origin)
        .put("crossOrigin", false)
        .put("challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(challenge))
        .toString().toByteArray(Charsets.UTF_8)

    fun eligibleAssertionIndex(returnedUserHandles: List<ByteArray>): Int? =
        returnedUserHandles.indices.singleOrNull { index ->
            eligibleUserHandles.any { it.contentEquals(returnedUserHandles[index]) }
        }

    fun verifies(credential: OfflineFidoCredential, assertion: OfflineFidoAssertion): Boolean {
        val data = assertion.authenticatorData
        if (!credential.id.contentEquals(assertion.credentialId) ||
            !clientDataJson.contentEquals(assertion.clientDataJson) ||
            assertion.userHandle?.contentEquals(credential.userHandle) != true ||
            data.size != 37 || (data[32].toInt() and 0xff) != (USER_PRESENT or USER_VERIFIED) ||
            !sha256(rpId.toByteArray(Charsets.UTF_8)).contentEquals(data.copyOfRange(0, 32)) ||
            assertion.signature.size !in 8..72) {
            return false
        }

        return try {
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(credential.publicKey))
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(data)
                update(sha256(clientDataJson))
                verify(assertion.signature)
            }
        } catch (_: java.security.GeneralSecurityException) {
            false
        }
    }

    private companion object {
        const val USER_PRESENT = 1
        const val USER_VERIFIED = 4
        fun sha256(value: ByteArray) = MessageDigest.getInstance("SHA-256").digest(value)
    }
}
