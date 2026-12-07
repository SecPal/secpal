// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.security.cert.X509Certificate
import java.util.UUID

internal class EndpointKey(private val alias: String) {
    fun entry(): KeyStore.PrivateKeyEntry? = store().getEntry(alias, null) as? KeyStore.PrivateKeyEntry

    fun generate(challenge: ByteArray): KeyStore.PrivateKeyEntry {
        require(challenge.size == 32)
        check(entry() == null)
        val parameters = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge.copyOf())
            .setIsStrongBoxBacked(true)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).apply {
            initialize(parameters)
        }.generateKeyPair()
        return checkNotNull(entry())
    }

    fun delete() = store().deleteEntry(alias)

    private fun store() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"

        fun forEndpoint(reference: UUID) = EndpointKey("secpal.work.$reference")
        fun new() = EndpointKey("secpal.work.${UUID.randomUUID()}")
    }

    fun reference(): UUID = UUID.fromString(alias.removePrefix("secpal.work."))
}

internal fun KeyStore.PrivateKeyEntry.x509Chain(): Array<X509Certificate> =
    certificateChain.map { it as X509Certificate }.toTypedArray()
