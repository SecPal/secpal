// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import com.android.keyattestation.verifier.challengecheckers.ChallengeMatcher
import com.android.keyattestation.verifier.GoogleTrustAnchors
import com.android.keyattestation.verifier.KeyDescription
import com.android.keyattestation.verifier.LogHook
import com.android.keyattestation.verifier.Origin
import com.android.keyattestation.verifier.PatchLevel
import com.android.keyattestation.verifier.SecurityLevel
import com.android.keyattestation.verifier.VerificationResult
import com.android.keyattestation.verifier.VerifiedBootState
import com.android.keyattestation.verifier.Verifier
import com.android.keyattestation.verifier.VerifyRequestLog
import com.google.gson.Gson
import com.google.protobuf.ByteString
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

internal data class VerificationRequest(
    val challenge: String,
    val chain: List<String>,
    val restrictedSerials: Set<String>,
)

internal data class Evidence(
    val publicKeyHash: String,
    val certificateHash: String,
    val applicationSigner: String,
    val applicationVersion: Long,
    val bootKey: String,
    val osVersion: Int,
    val osPatch: Int,
    val vendorPatch: Int,
    val bootPatch: Int,
    val attestationSerials: List<String>,
    val expiresAt: String,
    val applicationId: String,
    val attestationSecurityLevel: SecurityLevel,
    val keyMintSecurityLevel: SecurityLevel,
    val keyOrigin: Origin,
    val verifiedBootState: VerifiedBootState,
    val deviceLocked: Boolean,
)

private fun ByteArray.hex() = HexFormat.formatHex(this)
private val HexFormat = java.util.HexFormat.of()
private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).hex()

private fun PatchLevel.number(requireDay: Boolean): Int {
    val yearMonthNumber = yearMonth.year * 100 + yearMonth.monthValue
    if (!requireDay) return yearMonthNumber
    val day = requireNotNull(version)
    require(day in 1..yearMonth.lengthOfMonth())
    return yearMonthNumber * 100 + day
}

internal fun verify(request: VerificationRequest): Evidence? = try {
    verifyChain(request)
} catch (_: Exception) {
    null
}

internal fun qualifiedHardware(attestation: SecurityLevel, keyMint: SecurityLevel, origin: Origin?) =
    attestation == keyMint && (attestation == SecurityLevel.TRUSTED_ENVIRONMENT || attestation == SecurityLevel.STRONG_BOX) &&
        origin == Origin.GENERATED

internal fun trustedRoot(presented: X509Certificate) = GoogleTrustAnchors().singleOrNull {
    val root = it.trustedCert
    root.subjectX500Principal == presented.subjectX500Principal && root.publicKey == presented.publicKey
}

private fun verifyChain(request: VerificationRequest): Evidence? {
    require(request.chain.size in 3..8)
    val decoder = Base64.getDecoder()
    val challenge = decoder.decode(request.challenge)
    require(challenge.size == 32)
    val factory = CertificateFactory.getInstance("X.509")
    val chain = request.chain.map { encoded ->
        val der = decoder.decode(encoded)
        require(der.size in 1..8192)
        (factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate).also {
            require(it.encoded.contentEquals(der))
        }
    }
    val presentedRoot = chain.last()
    val anchor = trustedRoot(presentedRoot) ?: return null
    presentedRoot.verify(anchor.trustedCert.publicKey)
    // The upstream path validator excludes the presented root. Check both X.509 serials
    // because a reissued root with the same trusted key can have a different serial.
    val serials = (chain + anchor.trustedCert).map { it.serialNumber.toString(16) }.distinct()
    if (serials.size > 8 || serials.any { it in request.restrictedSerials }) return null

    var description: KeyDescription? = null
    val verifier = Verifier({ setOf(anchor) }, { request.restrictedSerials }, { Instant.now() })
    val result = verifier.verify(chain, ChallengeMatcher(ByteString.copyFrom(challenge)), log = object : LogHook {
        override fun createRequestLog() = object : VerifyRequestLog {
            override fun logKeyDescription(keyDescription: KeyDescription) {
                description = keyDescription
            }
        }
    })
    if (result !is VerificationResult.Success ||
        !result.publicKey.encoded.contentEquals(chain.first().publicKey.encoded)
    ) return null

    val key = requireNotNull(description)
    val authorized = key.hardwareEnforced
    val origin = authorized.origin ?: return null
    if (!qualifiedHardware(key.attestationSecurityLevel, key.keyMintSecurityLevel, origin)) return null
    // KeyMint EC and P-256, with signing as its sole purpose. Android TLS can supply the digest itself.
    if (authorized.algorithms != BigInteger.valueOf(3) || authorized.keySize != BigInteger.valueOf(256) ||
        authorized.ecCurve != BigInteger.ONE || authorized.purposes != setOf(BigInteger.valueOf(2)) ||
        authorized.digests != setOf(BigInteger.ZERO, BigInteger.valueOf(4)) || !key.uniqueId.isEmpty ||
        authorized.attestationIdSerial != null || authorized.attestationIdImei != null ||
        authorized.attestationIdSecondImei != null || authorized.attestationIdMeid != null
    ) return null
    val app = key.softwareEnforced.attestationApplicationId ?: return null
    val pkg = app.packages.singleOrNull() ?: return null
    val signer = app.signatures.singleOrNull()?.takeIf { it.size() == 32 }?.toByteArray()?.hex() ?: return null
    val version = pkg.version.longValueExact()
    if (!qualifiedApplication(pkg.name, version, signer)) return null
    val boot = authorized.rootOfTrust ?: return null
    val bootKey = boot.verifiedBootKey.takeIf { it.size() == 32 } ?: return null
    return Evidence(
        sha256(result.publicKey.encoded), sha256(chain.first().encoded), signer,
        version, bootKey.toByteArray().hex(), requireNotNull(authorized.osVersion).intValueExact(),
        requireNotNull(authorized.osPatchLevel).number(false), requireNotNull(authorized.vendorPatchLevel).number(true),
        requireNotNull(authorized.bootPatchLevel).number(true), serials,
        chain.minOf { it.notAfter.toInstant() }.toString(), pkg.name, key.attestationSecurityLevel, key.keyMintSecurityLevel,
        origin, boot.verifiedBootState, boot.deviceLocked,
    )
}

fun main() {
    val gson = Gson()
    val evidence = try {
        val request = System.`in`.bufferedReader().use { gson.fromJson(it, VerificationRequest::class.java) }
        verify(request)
    } catch (_: Exception) {
        null
    }
    println(gson.toJson(evidence))
}
