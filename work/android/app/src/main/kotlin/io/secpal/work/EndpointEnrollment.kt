// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.SharedPreferences
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

internal data class EndpointBinding(val id: UUID, val key: UUID, val fingerprint: String) {
    fun entry(): KeyStore.PrivateKeyEntry {
        val entry = checkNotNull(EndpointKey.forEndpoint(key).entry())
        check(endpointFingerprint(entry) == fingerprint)
        return entry
    }
}

internal fun endpointFingerprint(entry: KeyStore.PrivateKeyEntry): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(entry.certificate.publicKey.encoded))

// Only the process-wide WORK executor writes this private preference file.
// The legacy three fields remain the single active binding after an upgrade.
internal class EndpointEnrollment(private val state: SharedPreferences) {
    fun active(): EndpointBinding? {
        check(durable)
        val id = state.getString("id", null)
        if (id == null) {
            check(!state.contains("key") && !state.contains("fingerprint"))
            return null
        }
        return EndpointBinding(UUID.fromString(id), UUID.fromString(state.getString("key", null)),
            checkNotNull(state.getString("fingerprint", null)))
    }

    fun history(): List<EndpointBinding> {
        check(durable)
        return state.getStringSet("history", emptySet()).orEmpty().map {
            val item = JSONObject(it)
            EndpointBinding(UUID.fromString(item.getString("id")), UUID.fromString(item.getString("key")),
                item.getString("fingerprint"))
        }
    }

    fun pending() = state.contains("enrolling")

    // A failed commit can have updated the in-memory preferences. Fail closed
    // until process restart, when Android reopens the durable copy.
    private fun save(change: SharedPreferences.Editor) {
        durable = false
        check(change.commit())
        durable = true
    }

    fun enroll(expected: UUID?, current: () -> Boolean): JSONObject = complete(expected, current, {
        val challenge = WorkTransport().request("${WorkTransport.API}/enrollment/challenge", "POST")
        val key = EndpointKey.new()
        val nonce = challenge.getString("challenge")
        key.generate(Base64.getDecoder().decode(nonce), EnrollmentProfile.read(challenge.getString("profile")))
        key.reference() to nonce
    }) { reference, challenge, resume ->
        val entry = checkNotNull(EndpointKey.forEndpoint(reference).entry())
        val chain = JSONArray(entry.x509Chain().map { Base64.getEncoder().encodeToString(it.encoded) })
        val result = WorkTransport(entry).request("${WorkTransport.API}/enrollment", "POST",
            JSONObject().put("challenge", challenge).put("chain", chain).put("resume", resume))
        check(result.getString("fingerprint") == endpointFingerprint(entry))
        result
    }

    internal fun complete(expected: UUID?, current: () -> Boolean, stage: () -> Pair<UUID, String>,
        submit: (UUID, String, Boolean) -> JSONObject): JSONObject {
        val previous = active()
        check(current() && previous?.id == expected)
        val saved = state.getString("enrolling", null)
        val attempt = if (saved != null) JSONObject(saved) else {
            val (key, challenge) = stage()
            check(key != previous?.key && history().none { it.key == key })
            JSONObject().put("before", expected?.toString().orEmpty()).put("key", key.toString())
                .put("challenge", challenge).also { save(state.edit().putString("enrolling", it.toString())) }
        }
        check(attempt.getString("before") == expected?.toString().orEmpty() && current())
        val key = UUID.fromString(attempt.getString("key"))
        val result = try {
            submit(key, attempt.getString("challenge"), saved != null)
        } catch (failure: WorkRequestException) {
            // A timeout, proxy denial or unknown outcome never discards the
            // attempted binding. Only an explicit terminal response ends it.
            if (saved != null && failure.status == 409 && failure.reason == "enrollment_restart") {
                save(state.edit().remove("enrolling"))
            }
            throw failure
        }
        val id = UUID.fromString(result.getString("id"))
        val fingerprint = result.getString("fingerprint")
        check(fingerprint.matches(Regex("[0-9a-f]{64}")) && id != previous?.id && key != previous?.key)
        check(history().none { it.id == id || it.key == key })
        check(current() && active() == previous)
        val change = state.edit().putString("id", id.toString()).putString("key", key.toString())
            .putString("fingerprint", fingerprint).remove("enrolling")
        if (previous != null) {
            val record = JSONObject().put("id", previous.id.toString()).put("key", previous.key.toString())
                .put("fingerprint", previous.fingerprint)
            change.putStringSet("history", state.getStringSet("history", emptySet()).orEmpty() + record.toString())
        }
        save(change)
        return result
    }

    private companion object {
        @Volatile var durable = true
    }
}
