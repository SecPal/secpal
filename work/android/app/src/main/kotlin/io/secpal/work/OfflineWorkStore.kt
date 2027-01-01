// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.PublicKey
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

internal const val MAX_AUTHORITY = 524_288
internal class OfflineSnapshotTooLarge : java.io.IOException()

// Owned by the WORK transport executor. Only the authenticated native workflow
// may read a grant or handle queued evidence; this is outside the bridge API.
internal class OfflineWorkStore private constructor(private val directory: File, private val endpoint: UUID) {
    private val authority = File(directory, "authority")
    private val dutyRefresh = File(directory, "duty-refresh")
    private val authorityKey = "secpal.offline.$endpoint.authority"
    private val pendingKey = "secpal.offline.$endpoint.pending"

    constructor(context: Context, endpoint: UUID) : this(File(context.noBackupFilesDir, "work-offline-$endpoint"), endpoint) {
        if (!directory.isDirectory) {
            check(directory.mkdir())
            syncDirectory(context.noBackupFilesDir)
        }
        // Interrupted replacement leaves only ciphertext. Accepted evidence has
        // its own stable filename and is never part of temporary cleanup.
        directory.listFiles { _, name -> name.startsWith("write-") && name.endsWith(".tmp") }
            ?.forEach { it.delete() }
    }

    // The active key lives outside app files. A crash during replacement may
    // require refresh, but a prior copy of the authority file cannot be opened
    // after invalidation. This assumes an intact OS and Keystore.
    fun replaceAuthority(payload: ByteArray) {
        require(payload.isNotEmpty())
        // Budget the final UTF-8 bytes including JSONObject escapes and boot timing.
        if (payload.size > MAX_AUTHORITY) throw OfflineSnapshotTooLarge()
        invalidateAuthority()
        write(authority, payload, createKey(authorityKey))
    }

    fun invalidateAuthority() {
        keyStore().deleteEntry(authorityKey)
        if (dutyRefresh.exists()) {
            check(dutyRefresh.delete())
            syncDirectory(directory)
        }
    }

    // The active preparation bounds both area and private refresh markers.
    // No original, text or transfer result. The next grant rotates this key.
    fun markNoticeTransfer(item: JSONObject) {
        val statement = item.optJSONObject("duty") ?: return
        val notice = statement.field("decision") in setOf("notice", "withdrawn")
        val encoded = readAuthority() ?: return
        try {
            val grant = JSONObject(encoded.toString(Charsets.UTF_8)).getJSONObject("grant")
            if (listOf("installation", "endpoint", "tenant", "site").any { item.field(it) != grant.field(it) }) return
            val book = statement.field("book")
            val affected = outdatedNotices()
            val updated = affected.toMutableSet()
            if (notice && !grant.isNull("duty") && grant.rows("duty").any { !it.isNull("revision") && it.field("book") == book })
                updated.add(book.orEmpty())
            val member = item.field("membership")
            if (member != null && !grant.isNull("credentials") && grant.rows("credentials").any {
                    it.field("membership") == member && !it.isNull("dutyHistory")
                }) {
                updated.add("history/$member")
                if (statement.field("decision") in dutyChanges)
                    updated.add("target/$member/" + statement.getString("target"))
            }
            if (updated == affected) return
            val bytes = JSONArray(updated).toString().toByteArray()
            try {
                write(dutyRefresh, bytes, checkNotNull(key(authorityKey)))
            } finally {
                bytes.fill(0)
            }
        } finally {
            encoded.fill(0)
        }
    }

    fun outdatedNotices(): Set<String> {
        if (!dutyRefresh.isFile) return emptySet()
        val bytes = read(dutyRefresh, checkNotNull(key(authorityKey)), MAX_AUTHORITY)
        try {
            val areas = JSONArray(bytes.toString(Charsets.UTF_8))
            return (0 until areas.length()).map { areas.getString(it) }.toSet()
        } finally {
            bytes.fill(0)
        }
    }

    fun readAuthority(): ByteArray? {
        val key = key(authorityKey) ?: return null
        return if (authority.isFile) read(authority, key, MAX_AUTHORITY) else null
    }

    fun append(request: UUID, payload: ByteArray, shared: Boolean = true) {
        require(payload.size in 1..MAX_PENDING)
        val file = pendingFile(request)
        check(!file.exists())
        check(pendingRequests().sumOf { pendingFile(it).length() } + payload.size + IV_BYTES + TAG_BYTES <= PENDING_BUDGET)
        val key = key(pendingKey) ?: run {
            check(pendingRequests().isEmpty())
            createKey(pendingKey)
        }
        write(file, payload, key)
        // After a crash before this step the evidence remains recoverable for
        // reconciliation, but there is no authority to display it.
        if (shared) createKey(visibilityAlias(request))
    }

    fun pendingRequests(): List<UUID> =
        checkNotNull(directory.list()).mapNotNull { name ->
            if (name.startsWith(PENDING_PREFIX)) UUID.fromString(name.removePrefix(PENDING_PREFIX)) else null
        }

    fun readPending(request: UUID): ByteArray = read(pendingFile(request), checkNotNull(key(pendingKey)), MAX_PENDING)

    fun pendingItem(request: UUID, signer: PublicKey, settleUnsent: Boolean = false): JSONObject {
        val encoded = readPending(request)
        return try {
            // Re-evaluate authenticated old files on every read, including
            // restore. Never infer non-delivery from file state alone.
            val item = JSONObject(encoded.toString(Charsets.UTF_8))
            if (!hasGuardPdf(item)) return item
            if (!bindGuardPdf(request, endpoint, signer, item)) {
                // Receipt only. Suppress attribution and any disposition,
                // including retirement of the original visibility witness.
                item.remove("endpoint")
                return item.put("state", "pdf-check")
            }
            val cancelled = "secpal.offline.$endpoint.cancelled.$request"
            // Only ordinary shared records and matter records had a visibility
            // key that every legacy writer destroyed BEFORE its first transfer.
            // Private reports and ordinary amendments had no such witness.
            val witnessed = !item.has("state") && !item.has("held") && item.has("visibleRecord") &&
                (item.has("matterGrant") || !item.has("amendment") && !item.optBoolean("confidential")) &&
                (canShowPending(request) || key(cancelled) != null)
            if (!witnessed) return item.put("state", "pdf-check")
            try {
                // A witness is insufficient if any sealed original differs.
                privateProbe(request, item, register = false, retirePdf = true)
            } catch (_: Exception) {
                return item.put("state", "pdf-check")
            }
            val notice = pdfCancellation(item).put("state", "pdf-aborted")
            if (settleUnsent) {
                // Writer queue only. Preserve the witness outside file
                // rollback before retiring visibility and replacing the original.
                if (key(cancelled) == null) createKey(cancelled)
                val bytes = notice.toString().toByteArray(Charsets.UTF_8)
                try { markHeld(request, bytes) } finally { bytes.fill(0) }
            }
            notice
        } finally {
            encoded.fill(0)
        }
    }

    fun canShowPending(request: UUID): Boolean = key(visibilityAlias(request)) != null

    fun hidePending(request: UUID) {
        keyStore().deleteEntry(visibilityAlias(request))
    }

    fun markHeld(request: UUID, payload: ByteArray) {
        require(payload.size in 1..MAX_PENDING)
        val file = pendingFile(request)
        check(file.isFile)
        // Invalidate before changing files. A crash or restoring an older
        // authenticated file cannot recreate this Android Keystore alias.
        hidePending(request)
        write(file, payload, checkNotNull(key(pendingKey)))
    }

    fun removeAccepted(request: UUID) {
        hidePending(request)
        val file = pendingFile(request)
        if (file.exists()) {
            check(file.delete())
            syncDirectory(directory)
        }
    }

    private fun pendingFile(request: UUID) = File(directory, "$PENDING_PREFIX$request")
    private fun visibilityAlias(request: UUID) = "secpal.offline.$endpoint.visible.$request"

    private fun write(file: File, payload: ByteArray, key: SecretKey) {
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(associatedData(file))
        val encrypted = cipher.doFinal(payload)
        val temporary = File.createTempFile("write-", ".tmp", directory)
        try {
            FileOutputStream(temporary).use { output ->
                check(cipher.iv.size == IV_BYTES)
                output.write(cipher.iv)
                output.write(encrypted)
                output.fd.sync()
            }
            Os.rename(temporary.absolutePath, file.absolutePath)
            syncDirectory(directory)
        } finally {
            temporary.delete()
        }
    }

    private fun read(file: File, key: SecretKey, maximum: Int): ByteArray {
        val encrypted = file.inputStream().use { it.readNBytes(maximum + IV_BYTES + TAG_BYTES + 1) }
        check(encrypted.size in (1 + IV_BYTES + TAG_BYTES)..(maximum + IV_BYTES + TAG_BYTES))
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, encrypted, 0, IV_BYTES))
        cipher.updateAAD(associatedData(file))
        return cipher.doFinal(encrypted, IV_BYTES, encrypted.size - IV_BYTES)
    }

    private fun associatedData(file: File) = "SecPal WORK offline v1:$endpoint:${file.name}".toByteArray(Charsets.UTF_8)

    private fun createKey(alias: String): SecretKey {
        check(!keyStore().containsAlias(alias))
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUnlockedDeviceRequired(true)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(spec)
        val key = generator.generateKey()
        try {
            return requireHardware(key)
        } catch (failure: Exception) {
            keyStore().deleteEntry(alias)
            throw failure
        }
    }

    private fun key(alias: String): SecretKey? =
        (keyStore().getKey(alias, null) as? SecretKey)?.let(::requireHardware)

    private fun requireHardware(key: SecretKey): SecretKey {
        val info = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
            info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)
        return key
    }

    private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun syncDirectory(directory: File) {
        val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC, 0)
        try {
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    }

    internal companion object {
        // Check names only. Constructing a historical store here could clean up
        // temporary files while the recovery executor is writing a receipt.
        fun hasPending(context: Context, endpoint: UUID): Boolean {
            val directory = File(context.noBackupFilesDir, "work-offline-$endpoint")
            return directory.exists() && checkNotNull(directory.list()).any { it.startsWith(PENDING_PREFIX) }
        }

        // Run only on this binding's writer queue. No transport, login,
        // saved grant or network transition is needed for local cancellation.
        fun settleUnsentPdfs(context: Context, binding: EndpointBinding) {
            if (!hasPending(context, binding.id)) return
            val signer = binding.entry().certificate.publicKey
            val store = OfflineWorkStore(context, binding.id)
            for (request in store.pendingRequests()) {
                try {
                    store.pendingItem(request, signer, settleUnsent = true)
                } catch (_: Exception) {
                    // An unreadable original must not block independent requests.
                }
            }
        }

        // Recovery owns its directory. Read only atomically published files;
        // never initialize the writer, clean temporary files or open old grants.
        fun historicalPdfNotices(context: Context, binding: EndpointBinding, grant: JSONObject, member: String): Set<PdfNotice> {
            if (!hasPending(context, binding.id)) return emptySet()
            val signer = binding.entry().certificate.publicKey
            val source = OfflineWorkStore(File(context.noBackupFilesDir, "work-offline-${binding.id}"), binding.id)
            return source.pendingRequests().mapNotNullTo(mutableSetOf()) { request ->
                runCatching {
                    PdfNotice.from(source.pendingItem(request, signer), binding.id, grant, member)
                }.getOrNull()
            }
        }

        private const val KEYSTORE = "AndroidKeyStore"
        private const val CIPHER = "AES/GCM/NoPadding"
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16
        private const val MAX_PENDING = OfflineGuardFiles.TOTAL_BYTES * 8 / 3 + 524_288
        private const val PENDING_BUDGET = 64L * 1024 * 1024
        private const val PENDING_PREFIX = "pending-"
    }
}
