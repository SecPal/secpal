// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.Base64
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class OfflineStartupTest {
    @Test
    fun disconnectedStartupUsesLocalStatusWithoutStartingARequest() = fixture { context, endpoint, key, _ ->
        val work = OfflineWork(context, endpoint, key, noDefaultNetwork = { true }) { _, _, _ ->
            error("Startup without a default network attempted a request")
        }

        assertFalse(work.prepare { assertFalse(it.getBoolean("ready")) }.getBoolean("ready"))
    }

    @Test
    fun startupKeepsPendingVisibleUntilTransferStarts() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, id ->
            val store = OfflineWorkStore(context, endpoint)
            val payload = """{"submission":{}}""".toByteArray()
            store.append(id, payload)

            var disconnected = true
            var loseNetworkOnRefresh = true
            val attempts = mutableListOf<String>()
            val work = OfflineWork(context, endpoint, key, noDefaultNetwork = { disconnected }) { _, method, _ ->
                attempts.add(method)
                if (method == "GET" && loseNetworkOnRefresh) disconnected = true
                if (method == "POST") assertFalse(store.canShowPending(id))
                throw IOException("Synthetic transport interruption")
            }

            work.prepare { }
            assertTrue(attempts.isEmpty())
            assertTrue(store.canShowPending(id))

            disconnected = false
            work.prepare { }
            assertEquals(listOf("GET"), attempts)
            assertTrue(store.canShowPending(id))

            disconnected = false
            loseNetworkOnRefresh = false
            work.prepare { }
            assertEquals(listOf("GET", "GET", "POST"), attempts)
            assertFalse(store.canShowPending(id))
            assertArrayEquals(payload, store.readPending(id))

            disconnected = true
            work.prepare { }
            assertFalse(store.canShowPending(id))
            assertArrayEquals(payload, store.readPending(id))
        }
    }

    @Test
    fun latePrivateOriginalSurvivesUnavailableStorageAndLostReceiptWithoutALogin() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            val recipient = UUID.randomUUID().toString()
            val pdf = Base64.getEncoder().encodeToString("%PDF-1.4\nSynthetic\n%%EOF".toByteArray())
            val files = OfflineGuardFiles.prepare(JSONArray().put(JSONObject().put("source", "imported").put("bytes", pdf)))
            val record = JSONObject().put("requestId", request.toString()).put("confidential", true)
                .put("expectedRecipient", recipient)
            val payload = JSONObject().put("record", record).put("originals", files.originals)
            val original = Base64.getEncoder().encodeToString(payload.toString().toByteArray())
            val envelope = JSONObject().put("ticket", "original").put("signature", "proof")
                .put("payload", original).put("attachments", files.uploads)
            val scope = JSONObject().put("installation", "app").put("endpoint", endpoint.toString())
                .put("tenant", "org").put("site", "site").put("policy", "active")
            val item = JSONObject(scope.toString()).put("membership", "prior").put("expiresAt", 9999L)
                .put("confidential", true).put("recipient", recipient).put("submission", envelope)
            val before = item.toString().toByteArray()
            store.append(request, before, shared = false)
            var fresh = false
            var available = false
            var uploads = 0
            fun start() = OfflineWork(context, endpoint, key, noDefaultNetwork = { false }) { path, method, data ->
                if (method == "GET") {
                    val challenge = checkNotNull(android.net.Uri.parse(path).getQueryParameter("timeChallenge"))
                    JSONObject(scope.toString()).put("timeChallenge", if (fresh) challenge else "stale")
                        .put("id", UUID.randomUUID().toString()).put("rpId", WorkTransport.HOST)
                        .put("issuedAt", 10000L).put("expiresAt", 70000L)
                        .put("attachments", available).put("credentials", JSONArray())
                } else {
                    val body = checkNotNull(data)
                    if (path.endsWith("/submit")) {
                        assertTrue(fresh && available)
                        assertFalse(body.has("archive"))
                        assertEquals(original, body.getString("payload"))
                        assertEquals(pdf, body.getJSONArray("attachments").getJSONObject(0).getString("bytes"))
                        uploads++
                        throw IOException("Synthetic commit followed by a lost receipt")
                    }
                    assertTrue(path.endsWith("/receipt"))
                    assertFalse(body.getBoolean("register"))
                    assertFalse(body.has("payload") || body.has("attachments"))
                    JSONObject().put("request", request.toString()).put("digest", body.getString("digest"))
                        .put("state", if (uploads == 0) "unconfirmed" else "accepted")
                }
            }.prepare {
                assertEquals(1, it.length())
                assertFalse(it.getBoolean("ready"))
            }

            start()
            assertTrue(store.readAuthority() == null)
            assertArrayEquals(before, store.readPending(request))
            fresh = true
            start()
            assertArrayEquals(before, store.readPending(request))
            available = true
            start()
            assertEquals(1, uploads)
            assertFalse(store.canShowPending(request))
            assertEquals(listOf(request), store.pendingRequests())
            start()
            assertEquals(1, uploads)
            assertTrue(store.pendingRequests().isEmpty())
        }
    }

    @Test
    fun lostArchiveResponseProbesTheSameOriginalWithoutResubmittingOrRestoringAccess() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, id ->
            val store = OfflineWorkStore(context, endpoint)
            val target = UUID.randomUUID().toString()
            val record = JSONObject().put("requestId", id.toString()).put("confidential", true)
                .put("expectedRecipient", target)
            val payload = JSONObject().put("record", record).toString().toByteArray()
            val submission = JSONObject().put("ticket", "ticket").put("signature", "proof")
                .put("payload", Base64.getEncoder().encodeToString(payload))
            val sealed = JSONObject().put("confidential", true).put("recipient", target)
                .put("submission", submission).put("state", "held")
            store.append(id, sealed.toString().toByteArray(), shared = false)
            val approval = UUID.randomUUID().toString()
            var uploads = 0
            var transient = true
            fun start() = OfflineWork(context, endpoint, key, noDefaultNetwork = { false }) { path, method, data ->
                if (method == "GET") {
                    if (transient) throw IOException("Synthetic timeout")
                    throw WorkRequestException(403)
                }
                val body = checkNotNull(data)
                if (path.endsWith("/submit")) {
                    assertEquals(approval, body.getString("archive"))
                    assertEquals(submission.getString("payload"), body.getString("payload"))
                    uploads++
                    throw IOException("Synthetic commit followed by a lost response")
                }
                assertTrue(path.endsWith("/receipt"))
                assertFalse(body.has("payload"))
                assertEquals(!transient, body.getBoolean("register"))
                JSONObject().put("request", id.toString()).put("digest", body.getString("digest"))
                    .put("state", if (uploads == 0) "authorized" else "archived").put("approval", approval)
            }.prepare { assertFalse(it.getBoolean("ready")) }

            start()
            assertEquals(0, uploads)
            transient = false
            start()
            assertEquals(1, uploads)
            assertFalse(store.canShowPending(id))
            assertEquals("uncertain", JSONObject(store.readPending(id).toString(Charsets.UTF_8)).getString("state"))
            start()
            assertEquals(1, uploads)
            assertTrue(store.pendingRequests().isEmpty())
        }
    }

    @Test
    fun replacementUsesOnlyOriginalKeysAndOutboxesForBothKindsOfCustody() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            fixture { _, replacement, _, _ ->
                val prior = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
                val old = OfflineWorkStore(context, endpoint)
                val fresh = OfflineWorkStore(context, replacement)
                old.append(request, """{"submission":{"ticket":"ordinary"}}""".toByteArray())
                val confidential = UUID.randomUUID()
                val recipient = UUID.randomUUID()
                val record = JSONObject().put("requestId", confidential.toString()).put("confidential", true)
                    .put("expectedRecipient", recipient.toString())
                val capture = JSONObject().put("record", record).toString().toByteArray()
                val submission = JSONObject().put("ticket", "private").put("signature", "proof")
                    .put("payload", Base64.getEncoder().encodeToString(capture))
                val item = JSONObject().put("confidential", true).put("recipient", recipient.toString())
                    .put("submission", submission)
                old.append(confidential, item.toString().toByteArray(), shared = false)
                val approval = UUID.randomUUID().toString()
                var archived = false
                var window = false
                fun retry() = OfflineWork.recover(context, prior, { false }) { presented, path, data ->
                    assertEquals(key.certificate, presented.certificate)
                    val body = checkNotNull(data)
                    if (path.endsWith("/receipt")) {
                        assertEquals(confidential.toString(), body.getString("request"))
                        assertFalse(body.has("payload"))
                        JSONObject().put("request", confidential.toString()).put("digest", body.getString("digest"))
                            .put("state", if (archived) "archived" else if (window) "authorized" else "unconfirmed")
                            .put("approval", approval)
                    } else {
                        assertTrue(path.endsWith("/submit?custody=true"))
                        if (!window) throw WorkRequestException(403)
                        if (body.getString("ticket") == "private") {
                            assertFalse(archived)
                            assertEquals(approval, body.getString("archive"))
                            assertEquals(submission.getString("payload"), body.getString("payload"))
                            archived = true
                            throw IOException("Lost sealed receipt")
                        }
                        assertEquals("ordinary", body.getString("ticket"))
                        JSONObject().put("state", "withheld").put("entryId", UUID.randomUUID().toString())
                            .put("version", UUID.randomUUID().toString())
                    }
                }
                retry()
                assertEquals(setOf(request, confidential), old.pendingRequests().toSet())
                assertTrue(fresh.pendingRequests().isEmpty())
                window = true
                retry()
                retry()
                assertTrue(archived)
                assertEquals(listOf(request), old.pendingRequests())
                assertFalse(old.canShowPending(request))
                assertTrue(fresh.pendingRequests().isEmpty())
                assertTrue(fresh.readAuthority() == null)
            }
        }
    }

    private fun fixture(test: (Context, UUID, KeyStore.PrivateKeyEntry, UUID) -> Unit) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val endpoint = UUID.randomUUID()
        val request = UUID.randomUUID()
        val alias = "secpal.work.$endpoint"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256).build())
            }.generateKeyPair()
            test(context, endpoint, keys.getEntry(alias, null) as KeyStore.PrivateKeyEntry, request)
        } finally {
            keys.deleteEntry(alias)
            keys.deleteEntry("secpal.offline.$endpoint.authority")
            keys.deleteEntry("secpal.offline.$endpoint.pending")
            keys.deleteEntry("secpal.offline.$endpoint.visible.$request")
            File(context.noBackupFilesDir, "work-offline-$endpoint").deleteRecursively()
        }
    }
}
