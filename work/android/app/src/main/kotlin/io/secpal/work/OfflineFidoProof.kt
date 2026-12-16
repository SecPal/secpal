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

internal interface WorkFidoRequest {
    val rpId: String
    val challenge: ByteArray
    val clientDataJson: ByteArray
    fun eligibleAssertionIndex(returnedUserHandles: List<ByteArray>): Int?
}

// Construct only from the authenticated equipment-receipt response. Never
// accept client data, RP or challenge supplied by the WebView.
internal class EquipmentFidoRequest(offer: JSONObject) : WorkFidoRequest {
    private val options = offer.getJSONObject("options")
    private val expected = Base64.getDecoder().decode(offer.getString("userHandle"))
    val declaration = offer.getString("declaration")
    @Volatile var unmatched = false
        private set

    // Only the statement may cross the bridge. Neither account selectors
    // nor server options or raw assertions are part of the WebView response.
    fun display() = JSONObject().put("declaration", declaration)

    override val rpId = WorkTransport.HOST
    override val challenge = Base64.getUrlDecoder().decode(options.getString("challenge"))
    init {
        require(expected.size == 16 && declaration.isNotBlank())
        require(options.getString("rpId") == rpId && options.getString("userVerification") == "required")
        require(challenge.size == 32 && (options.optJSONArray("allowCredentials")?.length() ?: 0) == 0)
    }
    override val clientDataJson = JSONObject().put("type", "webauthn.get")
        .put("origin", WorkTransport.ORIGIN).put("crossOrigin", false)
        .put("challenge", options.getString("challenge")).toString().toByteArray(Charsets.UTF_8)

    // A selector is not proof. Only the server can accept the current credential.
    override fun eligibleAssertionIndex(returnedUserHandles: List<ByteArray>): Int? {
        val index = returnedUserHandles.indices.singleOrNull { expected.contentEquals(returnedUserHandles[it]) }
        if (index == null) unmatched = true
        return index
    }

    fun answer(proof: OfflineFidoAssertion): JSONObject {
        require(proof.clientDataJson.contentEquals(clientDataJson))
        require(!unmatched && expected.contentEquals(proof.userHandle)) {
            unmatched = true
            "Receipt key unavailable"
        }
        fun encode(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        val id = encode(proof.credentialId)
        return JSONObject().put("id", id).put("rawId", id).put("type", "public-key")
            .put("clientExtensionResults", JSONObject())
            .put("response", JSONObject().put("clientDataJSON", encode(clientDataJson))
                .put("authenticatorData", encode(proof.authenticatorData))
                .put("signature", encode(proof.signature))
                .put("userHandle", encode(requireNotNull(proof.userHandle))))
    }
}

// Each operation owns the fresh challenge and the exact client data it passed
// to CTAP. Only an assertion for that operation can open a personal session.
internal class OfflineFidoProof(
    origin: String,
    override val rpId: String,
    grant: UUID,
    private val eligibleUserHandles: List<ByteArray>,
) : WorkFidoRequest {
    val nonce = ByteArray(32).also(SecureRandom()::nextBytes)
    override val challenge = sha256("SecPal WORK offline assertion v1\n$grant\n".toByteArray(Charsets.UTF_8) + nonce)
    override val clientDataJson = JSONObject()
        .put("type", "webauthn.get")
        .put("origin", origin)
        .put("crossOrigin", false)
        .put("challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(challenge))
        .toString().toByteArray(Charsets.UTF_8)

    override fun eligibleAssertionIndex(returnedUserHandles: List<ByteArray>): Int? =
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
