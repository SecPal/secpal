// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.security.cert.X509Certificate
import java.util.UUID

internal enum class EnrollmentProfile(val nameOnWire: String, val securityLevel: Int) {
    SAMSUNG_XCOVER7_TEE("samsung-xcover7-tee", KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT),
    GRAPHENEOS_PIXEL8_STRONGBOX("grapheneos-pixel8-strongbox", KeyProperties.SECURITY_LEVEL_STRONGBOX);

    companion object {
        fun read(name: String) = entries.single { it.nameOnWire == name }
    }
}

internal class EndpointKey(private val alias: String) {
    fun entry(): KeyStore.PrivateKeyEntry? = store().getEntry(alias, null) as? KeyStore.PrivateKeyEntry

    fun generate(challenge: ByteArray, profile: EnrollmentProfile): KeyStore.PrivateKeyEntry {
        require(challenge.size == 32)
        check(entry() == null)
        val parameters = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge.copyOf())
            .setIsStrongBoxBacked(profile == EnrollmentProfile.GRAPHENEOS_PIXEL8_STRONGBOX)
            .build()
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).apply {
                initialize(parameters)
            }.generateKeyPair()
            val entry = checkNotNull(entry())
            val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                .getKeySpec(entry.privateKey, KeyInfo::class.java)
            check(info.securityLevel == profile.securityLevel)
            return entry
        } catch (failure: Exception) {
            delete()
            throw failure
        }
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
