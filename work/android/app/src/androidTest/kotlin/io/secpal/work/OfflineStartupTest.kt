// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.job.JobScheduler
import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.Certificate
import java.util.Base64
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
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
    fun snapshotConflictIsSpecificToTheGrantRequest() {
        val path = "${WorkTransport.API}/offline/prepare?timeChallenge=example"
        val body = """{"reason":"offline_snapshot_limit"}""".toByteArray()
        assertEquals("offline_snapshot_limit", WorkTransport.conflictReason("GET", path, body))
        assertTrue(WorkTransport.conflictReason("GET", path, body.copyOf(257)) == null)
        assertTrue(WorkTransport.conflictReason("GET", path, """{"reason":"offline_roster_limit"}""".toByteArray()) == null)
        assertTrue(WorkTransport.conflictReason("POST", path, body) == null)
        assertTrue(WorkTransport.conflictReason("GET", "${WorkTransport.API}/offline/submit", body) == null)
        assertEquals("guard_retention", WorkTransport.conflictReason("POST", "/guard-log/entries",
            """{"reason":"guard_retention"}""".toByteArray()))
    }

    @Test
    fun oversizedSnapshotStopsOfflineWorkAndPreservesOriginalUntilRefresh() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, id ->
            val store = OfflineWorkStore(context, endpoint)
            var disconnected = false
            val exact = ByteArray(524_288) { 1 }
            store.replaceAuthority(exact)
            assertArrayEquals(exact, store.readAuthority())
            assertThrows(OfflineSnapshotTooLarge::class.java) { store.replaceAuthority(exact.copyOf(524_289)) }
            assertArrayEquals(exact, store.readAuthority())
            store.invalidateAuthority()
            var remoteLimit = false
            var overflowAfterReceipt = false
            var transfers = 0
            val original = """{"movement":{},"submission":{"ticket":"original"}}""".toByteArray()
            val work = OfflineWork(context, endpoint, key, { disconnected }) { path, method, data ->
                if (method == "GET") {
                    if (remoteLimit) throw WorkRequestException(409, "offline_snapshot_limit")
                    val challenge = android.net.Uri.parse(path).getQueryParameter("timeChallenge")
                    val grant = JSONObject().put("attachmentFormats", JSONArray()).put("timeChallenge", challenge)
                        .put("id", UUID.randomUUID().toString()).put("endpoint", endpoint.toString())
                        .put("issuedAt", 10000L).put("expiresAt", 70000L)
                        .put("rpId", WorkTransport.HOST).put("credentials", JSONArray().put(JSONObject()))
                    if (overflowAfterReceipt && transfers == 2) {
                        // This response fits on the wire. Escaped slashes leave
                        // insufficient space for the device's timing envelope.
                        val prefix = "ü" + "/".repeat(512)
                        grant.put("padding", prefix)
                        grant.put("padding", prefix + "x".repeat(524_288 - grant.toString().toByteArray().size))
                        assertEquals(524_288, grant.toString().toByteArray().size)
                        assertTrue(grant.toString().replace("\\/", "/").toByteArray().size <= 524000)
                    }
                    grant
                } else {
                    assertEquals("original", checkNotNull(data).getString("ticket"))
                    transfers++
                    JSONObject().put("state", "accepted").put("entryId", id.toString()).put("version", id.toString())
                }
            }
            fun limited(status: JSONObject) {
                assertFalse(status.getBoolean("ready"))
                assertEquals("offline_snapshot_limit", status.getString("reason"))
                assertTrue(store.readAuthority() == null)
                assertTrue(runCatching { work.begin() }.isFailure)
            }
            assertTrue(work.prepare { }.getBoolean("ready"))
            store.append(id, original)
            remoteLimit = true
            limited(work.prepare { limited(it) })
            assertEquals(1, transfers)
            assertArrayEquals(original, store.readPending(id))
            disconnected = true
            limited(work.prepare { })
            disconnected = false
            remoteLimit = false
            overflowAfterReceipt = true
            limited(work.prepare { assertTrue(it.getBoolean("ready")) })
            limited(work.status())
            assertArrayEquals(original, store.readPending(id))
            assertFalse(store.canShowPending(id))
            assertEquals(2, transfers)
            overflowAfterReceipt = false
            val restored = work.prepare { }
            assertTrue(restored.getBoolean("ready"))
            assertFalse(restored.has("reason"))
            assertEquals(3, transfers)
            assertTrue(store.pendingRequests().isEmpty())
        }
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
    fun combinedInspectionWaitsForBothOriginalsAfterALostSealReceipt() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            // Put the child first in the rotating UUID order.
            val (check, loan, seal) = listOf(request, UUID.randomUUID(), UUID.randomUUID()).sorted()
            fun pending(id: UUID): ByteArray = JSONObject().put("movement", JSONObject())
                .put("submission", JSONObject().put("ticket", id.toString()))
                .apply {
                    if (id == check) put("matterAfter", loan.toString()).put("sealAfter", seal.toString())
                }.toString().toByteArray()
            val sent = mutableListOf<UUID>()
            var lost = false
            fun start() = OfflineWork(context, endpoint, key, noDefaultNetwork = { false }) { path, method, data ->
                if (method == "GET") {
                    val uri = android.net.Uri.parse(path)
                    assertEquals(setOf("timeChallenge"), uri.queryParameterNames)
                    JSONObject().put("attachmentFormats", JSONArray()).put("timeChallenge", uri.getQueryParameter("timeChallenge"))
                        .put("id", UUID.randomUUID().toString()).put("endpoint", endpoint.toString())
                        .put("issuedAt", 10000L).put("expiresAt", 70000L)
                        .put("rpId", WorkTransport.HOST).put("credentials", JSONArray())
                } else {
                    val id = UUID.fromString(checkNotNull(data).getString("ticket"))
                    sent.add(id)
                    assertFalse(store.canShowPending(id))
                    if (id == seal && !lost) {
                        lost = true
                        throw IOException("Synthetic lost seal receipt")
                    }
                    JSONObject().put("state", "accepted").put("entryId", id.toString()).put("version", id.toString())
                }
            }.prepare { assertFalse(it.getBoolean("ready")) }

            try {
                for (id in listOf(check, loan, seal)) store.append(id, pending(id))
                start()
                assertEquals(listOf(loan, seal), sent)
                assertTrue(store.canShowPending(check))
                assertArrayEquals(pending(seal), store.readPending(seal))
                start()
                assertEquals(listOf(loan, seal, seal, check), sent)
                assertTrue(store.pendingRequests().isEmpty())
            } finally {
                for (id in store.pendingRequests()) store.hidePending(id)
            }
        }
    }

    @Test
    fun signedGroupSurvivesHandoverLostReceiptAndMixedReconciliation() = sharedStock(false)

    @Test
    fun consumablesSurviveRestartHandoverAndLostReceipt() = sharedStock(true)

    @Test
    fun noticeWriterRequiresAReasonForTheExactCurrentSourceWithoutDeclaringDuty() {
        val id = UUID.randomUUID()
        val target = UUID.randomUUID()
        val grant = JSONObject("""{"duty":[{"revision":"prepared","brief":{"notices":[
            {"id":"$target","until":"2026-10-25T01:25:00Z"}]}}]}""")
        val end = java.time.Instant.parse("2026-10-25T01:25:00Z").toEpochMilli()
        val statement = JSONObject("""{"confirmed":true,"requestId":"$id","revision":"prepared",
            "decision":"notice","note":"Use east gate","minutes":"1","target":"$target"}""")
        val request = JSONObject().put("statement", statement).put("active", JSONArray().put(target.toString()))
        fun original() = dutyDeclaration(grant, request, end - 1, true).second.getJSONObject("statement")
        assertTrue(runCatching { original() }.isFailure)
        statement.put("reason", "Private reason")
        val area = grant.rows("duty").single()
        val draft = dutyNoticeDraft(area, statement, end - 1)
        assertEquals("Private reason", draft.getString("reason"))
        assertEquals(target.toString(), draft.getString("target"))
        assertEquals("1", draft.getString("minutes"))
        assertFalse(draft.has("confirmed") || draft.has("requestId") || draft.has("revision"))
        assertTrue(runCatching { dutyNoticeDraft(area, statement, end) }.isFailure)
        assertTrue(runCatching { dutyNoticeDraft(area, JSONObject(statement.toString()).put("book", "other"), end - 1) }.isFailure)
        assertTrue(runCatching { dutyDeclaration(grant, request, end - 1) }.isFailure)
        assertEquals("Private reason", original().getString("reason"))
        assertTrue(runCatching { dutyDeclaration(grant, request, end, true) }.isFailure)
        statement.put("decision", "withdrawn")
        statement.remove("note")
        statement.remove("minutes")
        assertEquals("Private reason", original().getString("reason"))
        statement.remove("reason")
        assertTrue(runCatching { original() }.isFailure)
        statement.put("decision", "accepted")
        statement.remove("target")
        assertTrue(runCatching { original() }.isFailure)
    }

    @Test
    fun dutyUsesTheActiveSubsetAndNeverRenewsExpiredNotices() {
        val area = JSONObject("""{"book":"gate","revision":"prepared","brief":{"notices":[
            {"id":"first","until":"2026-12-01T04:05:08Z"},{"id":"second","until":null}]}}""")
        val response = JSONObject().put("duty", JSONArray().put(area)).put("issuedAt", 10000L)
        val expiry = java.time.Instant.parse("2026-12-01T04:05:08Z").toEpochMilli()
        val id = UUID.randomUUID()
        val request = JSONObject("""{"statement":{"book":"gate","decision":"accepted","confirmed":true,
            "requestId":"$id","revision":"prepared"},"active":["first","second"]}""")
        assertEquals(id, dutyDeclaration(response, request, expiry - 1).first)
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        val fresh = dutyProjection(response, expiry, 5000L, JSONArray(), null)
        assertEquals("second", fresh.rows("areas").single().getJSONObject("brief").rows("notices").single().getString("id"))
        assertEquals(2, area.getJSONObject("brief").rows("notices").size)
        request.put("active", JSONArray().put("second"))
        assertEquals(listOf("second"), dutyDeclaration(response, request, expiry).second.ids("active"))
        area.getJSONObject("brief").put("plan", JSONObject("""{"points":[
            {"id":"hinge","allowNa":false,"collective":false,"photo":true}]}"""))
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        val answer = JSONObject("""{"point":"hinge","state":"ok","collective":true}""")
        request.getJSONObject("statement").put("checks", JSONArray().put(answer))
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        val brief = area.getJSONObject("brief")
        brief.getJSONObject("plan").rows("points").single().put("collective", true)
        brief.put("sources", JSONArray().put(JSONObject("""{"entry":"gate","open":true,"knownFor":["hinge"]}""")))
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        answer.put("state", "exception").put("collective", false).put("observation", "Broken").put("source", "gate")
        assertEquals("exception", dutyDeclaration(response, request, expiry).second.getJSONObject("statement")
            .rows("checks").single().getString("state"))
        answer.put("photo", "1")
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        request.put("attachments", JSONArray().put(JSONObject()))
        assertEquals("1", dutyDeclaration(response, request, expiry).second.getJSONObject("statement")
            .rows("checks").single().getString("photo"))
        brief.getJSONObject("plan").rows("points").single().put("journal", JSONObject().put("kind", "matter"))
        answer.put("journal", "matter")
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        answer.remove("source")
        assertEquals("matter", dutyDeclaration(response, request, expiry).second.getJSONObject("statement")
            .rows("checks").single().getString("journal"))
        answer.remove("journal")
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        answer.put("journal", "matter")
        val rule = JSONObject().put("purpose", "Repair").put("urgent", true).put("required", true)
        brief.getJSONObject("plan").rows("points").single().put("report", rule)
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        answer.put("report", false)
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
        rule.put("required", false)
        assertEquals(false, dutyDeclaration(response, request, expiry).second.getJSONObject("statement")
            .rows("checks").single().getBoolean("report"))
        answer.put("report", true)
        rule.put("required", true)
        assertEquals(true, dutyDeclaration(response, request, expiry).second.getJSONObject("statement")
            .rows("checks").single().getBoolean("report"))
        area.remove("revision")
        assertTrue(runCatching { dutyDeclaration(response, request, expiry) }.isFailure)
    }

    @Test
    fun dutyStockPreservesEveryOtherPlaceAndBindsTheOriginalMovement() {
        val catalog = JSONObject("""{"places":[{"id":"A"},{"id":"B"}],"units":[
            {"item":"paper","kind":"material","place":"A","balance":"20","last":"first","basis":"last"},
            {"item":"paper","kind":"material","place":"B","balance":"9","last":"last","basis":"last"}]}""")
        val item = JSONObject("""{"id":"paper","pending":true,"current":{"levels":[
            {"place":"A","balance":"18","last":"change"},{"place":"B","balance":"9","last":"last"}]}}""")
        val stock = JSONObject().put("items", JSONArray().put(item))
        val move = JSONObject("""{"id":"change","item":"paper","kind":"consume","recipient":"Private",
            "previous":"last","stock":{"material":"paper","place":"A","previous":"last","amount":"2"}}""")
        catalog.put("journalBook", "gate")
        val refs = dutySources(listOf(move), "payload".toByteArray())
        val projection = DutyStockSnapshot(catalog, stock, refs)
        val rows = projection.effective.rows("units")
        assertEquals(2, rows.size)
        assertEquals("18", rows.first().getString("balance"))
        assertTrue(rows.first().getBoolean("uncertain"))
        assertEquals(catalog.rows("units").last().toString(), rows.last().toString())
        assertEquals("20", catalog.rows("units").first().getString("balance"))
        val signed = JSONObject()
        projection.attach(signed)
        assertFalse(signed.toString().contains("Private"))
        assertEquals("A", signed.rows("changes").single().field("place"))
        assertEquals("last", signed.rows("movements").single().field("stockPrevious"))
        assertEquals("2", signed.rows("movements").single().field("amount"))
        val bookingStatement = JSONObject("""{"book":"gate","checks":[{"movement":"change","journal":"entry"}]}""")
        projection.validateBookings(bookingStatement)
        bookingStatement.put("book", "other")
        assertTrue(runCatching { projection.validateBookings(bookingStatement) }.isFailure)
        bookingStatement.put("book", "gate")
        bookingStatement.rows("checks").single().remove("journal")
        assertTrue(runCatching { projection.validateBookings(bookingStatement) }.isFailure)
        bookingStatement.rows("checks").single().put("journal", "entry")
        item.put("stockUncertain", true)
        val mixed = DutyStockSnapshot(catalog, stock, refs)
        assertTrue(mixed.effective.rows("units").all { it.getBoolean("unresolved") })
        assertTrue(runCatching { mixed.validateBookings(bookingStatement) }.isFailure)
        item.remove("stockUncertain")
        val other = DutyStockSnapshot(catalog, stock, dutySources(listOf(move), "other".toByteArray()))
        assertFalse(other.revision == projection.revision)
        val hidden = DutyStockSnapshot(catalog, stock, emptyList())
        assertEquals("20", hidden.effective.rows("units").first().getString("balance"))
        assertTrue(hidden.effective.rows("units").all { it.getBoolean("uncertain") })
        val reading = JSONObject("""{"item":"paper","place":"A","quantity":"18.001"}""")
        val statement = JSONObject().put("readings", JSONArray().put(reading))
        assertEquals("18.001", projection.readings(statement)!!.getJSONObject(0).field("quantity"))
        reading.put("quantity", "-1")
        assertTrue(runCatching { projection.readings(statement) }.isFailure)
    }

    @Test
    fun dutyQuantitiesRespectTheConfiguredCustodyUnit() {
        val catalog = JSONObject("""{"places":[{"id":"A"}],"checks":["quantity"],"units":[
            {"item":"set","kind":"keyset","status":"stored","place":"A"},
            {"item":"key","kind":"key","status":"contained","parent":"set"},
            {"item":"loan","kind":"radio","status":"personal"}]}""")
        val view = JSONObject("""{"items":[{"id":"set","current":{}},{"id":"key","current":{}},{"id":"loan","current":{}}]}""")
        val snapshot = DutyStockSnapshot(catalog, view, emptyList())
        val count = JSONObject("""{"item":"set","place":"A","quantity":"1"}""")
        val statement = JSONObject().put("readings", JSONArray().put(count))
        assertEquals("1", snapshot.readings(statement)!!.getJSONObject(0).field("quantity"))
        count.put("quantity", "1.5")
        assertTrue(runCatching { snapshot.readings(statement) }.isFailure)
        count.put("quantity", "1")
        count.remove("place")
        for (item in listOf("key", "loan")) {
            count.put("item", item)
            assertTrue(runCatching { snapshot.readings(statement) }.isFailure)
        }
    }

    @Test
    fun localObservationRequiresExplicitSharingAndTheSameGrant() {
        val grant = JSONObject("""{"installation":"app","endpoint":"device","tenant":"org","site":"site",
            "policy":"policy","id":"grant"}""")
        val item = JSONObject(grant.toString()).put("membership", "A").put("photos", JSONArray().put("private"))
            .put("duty", JSONObject("""{"decision":"refused","requestId":"source","note":"Side gate"}"""))
        assertTrue(dutyObservation(item, grant, "B", true) == null)
        item.put("sharedGrant", "grant")
        val observation = checkNotNull(dutyObservation(item, grant, "B", true))
        assertEquals(2, observation.length())
        assertEquals("Side gate", observation.getString("text"))
        assertEquals("source", observation.getString("request"))
        assertTrue(dutyObservation(item, grant, "B", false) == null)
        assertTrue(dutyObservation(item, grant, "A", true) == null)
        for (field in listOf("installation", "endpoint", "site", "tenant", "policy", "id"))
            assertTrue(dutyObservation(item, JSONObject(grant.toString()).put(field, "different"), "B", true) == null)
        assertTrue(dutyObservation(item.put("state", "withheld"), grant, "B", true) == null)
    }

    @Test
    fun competingNoticesKeepOnlyTheAuthorizedSubsetUntilTheQualifiedBoundary() {
        val grant = JSONObject("""{"installation":"app","endpoint":"device","tenant":"org","site":"site",
            "policy":"policy","id":"grant","issuedAt":10000,"duty":[{"book":"gate","revision":"prepared",
            "brief":{"notices":[{"id":"previous","text":"Earlier notice"}]}}]}""")
        val item = JSONObject(grant.toString()).put("membership", "A").put("sharedGrant", "grant")
            .put("noticeEarliest", 10000L).put("duty", JSONObject("""{"revision":"prepared","book":"gate",
                "decision":"notice","target":"previous","requestId":"b","note":"Use east gate","minutes":"1",
                "reason":"Private reason"}"""))
        fun read() = dutyObservation(item, grant, "B", true)
        val change = checkNotNull(read())
        assertFalse(change.toString().contains("Private"))
        assertTrue(dutyObservation(item, grant, "B", false) == null)
        val statement = item.getJSONObject("duty")
        statement.put("book", "other")
        assertTrue(read() == null)
        statement.put("book", "gate").put("revision", "other")
        assertTrue(read() == null)
        statement.put("revision", "prepared").remove("target")
        val addition = checkNotNull(read()).put("request", "c")
        statement.put("decision", "withdrawn").put("requestId", "a").put("target", "previous")
        statement.remove("minutes")
        statement.remove("note")
        val withdrawal = checkNotNull(read())
        assertEquals("", withdrawal.getString("text"))
        val rows = listOf(change, addition, withdrawal, JSONObject("""{"request":"d","text":"Opted in"}"""))
        val active = listOf("previous")
        val projected = dutyProjection(grant, 68000, 60000, JSONArray(), null)
        val area = projected.rows("areas").single()
        showDutyObservations(projected, area, rows, 68000, false)
        val visible = area.getJSONArray("provisional")
        assertEquals(listOf("a/withdrawn", "b/notice", "c/notice"), visible.observationKeys())
        assertEquals(1998L, projected.getLong("validForMillis"))
        val expired = dutyObservations(rows, active, 70000, true)
        assertEquals(listOf("a/withdrawn", "b/lapsed", "d"), expired.observationKeys())
        assertFalse(expired.toString().contains("Use east gate"))
        assertEquals("Use east gate", visible.getJSONObject(1).getString("text"))
        assertEquals(0, dutyObservations(rows, emptyList(), 70000, false).length())
    }

    @Test
    fun dutyOriginalStaysPrivateAcrossRestartAndLostReceipt() = sharedStock(false, duty = true)

    @Test
    fun dutyWriterAndDeclarantReviewTheSamePendingChangesAfterRestart() = sharedStock(false, duty = true, notices = true)

    @Test
    fun dutyCustodyKeepsOnlyAPrivateReceiptAfterExactAcknowledgement() =
        sharedStock(false, duty = true, withheld = true)

    @Test
    fun dutyIssueReplaysOnlyWithinOneSignInAndTransfersWithoutRenewingAccess() =
        sharedStock(false, dutyMovement = true)

    private fun sharedStock(consumables: Boolean, duty: Boolean = false, notices: Boolean = false,
        withheld: Boolean = false, dutyMovement: Boolean = false) {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            val (returned, group, radio) = listOf(request, UUID.randomUUID(), UUID.randomUUID()).sorted()
            val grant = UUID.randomUUID().toString()
            val clocks = checkNotNull(WorkBootTime.read(context))
            val keys = List(2) {
                KeyPairGenerator.getInstance("EC").apply {
                    initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
                }.generateKeyPair()
            }
            val users = JSONArray()
            fun encode(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
            for ((n, signer) in keys.withIndex()) {
                val credential = encode(byteArrayOf(n.toByte()))
                users.put(JSONObject().put("id", grant).put("membership", "member-$n").put("ticket", "ticket-$n")
                    .put("credential", credential).put("userHandle", credential).put("publicKey", encode(signer.public.encoded))
                    .put("canRead", false).put("canWrite", false).put("expiresAt", 70000L)
                    .put("equipment", JSONObject().put("expiresAt", 70000L)
                        .put("permissions", (1L shl 41) or (1L shl (42 + n)))))
            }
            val catalog = JSONObject("""{"revision":"policy","policy":{"receipt":"required","checks":[]},
                "parties":[{"id":"staff","name":"Sam","kind":"employee"}],"places":[{"id":"A"}],"items":[]}""")
            for (id in listOf("key", "radio")) {
                catalog.getJSONArray("items").put(JSONObject("""{"id":"$id","revision":"rev",
                    "details":{"kind":"$id","name":"$id"},"rules":{"mode":"any","allowed":[]},
                    "current":{"status":"stored","place":"A","condition":"good","usable":true}}"""))
            }
            if (consumables) {
                catalog.put("stockEnabled", true).put("history", JSONArray())
                catalog.getJSONArray("places").put(JSONObject().put("id", "B"))
                catalog.getJSONArray("items").put(JSONObject("""{"id":"cells","revision":"rev",
                    "details":{"kind":"material","name":"Batteries","unit":"pieces"},
                    "current":{"status":"unchecked","levels":[{"place":"A","balance":"24"}]}}"""))
                users.getJSONObject(1).getJSONObject("equipment").put("permissions", (1L shl 41) or (1L shl 42))
                users.getJSONObject(0).getJSONObject("equipment").put("permissions", (1L shl 41) or (1L shl 42) or (1L shl 49))
            }
            val response = JSONObject().put("equipment", catalog).put("credentials", users).put("logbook", JSONObject())
                .put("installation", "test").put("site", "site").put("timeZone", "UTC").put("siteName", "Test")
                .put("tenant", "org").put("endpoint", endpoint.toString()).put("policy", "outer")
                .put("attachmentFormats", JSONArray()).put("timeChallenge", "synthetic").put("id", grant).put("rpId", WorkTransport.HOST)
                .put("issuedAt", 10000L).put("expiresAt", 70000L)
            val site = UUID.randomUUID()
            val author = UUID.randomUUID()
            if (dutyMovement) {
                users.getJSONObject(0).put("dutyStockUntil", 70000L)
                response.put("dutyStock", JSONObject("""{"checks":[],"units":[
                    {"item":"key","kind":"key","status":"stored","place":"A"},
                    {"item":"radio","kind":"radio","status":"stored","place":"A"}]}"""))
            }
            if (duty || dutyMovement) {
                users.getJSONObject(0).put("membership", author.toString()).put("dutyUntil", 70000L).put("canRead", true)
                users.getJSONObject(1).put("canRead", true)
                response.put("site", site.toString()).put("attachmentFormats", JSONArray().put("image/jpeg")).put("logbook", JSONObject().put("entries", JSONArray()))
                    .put("duty", JSONArray().put(JSONObject().put("revision", "prepared")
                        .put("brief", JSONObject().put("site", "Test").put("zone", "Europe/Berlin").put("notices", JSONArray()))))
            }
            val previous = UUID.randomUUID().toString()
            if (notices) {
                val writer = users.getJSONObject(0)
                writer.remove("dutyUntil")
                writer.put("noticeUntil", 70000L)
                users.getJSONObject(1).put("dutyUntil", 70000L)
                response.rows("duty").single().getJSONObject("brief").getJSONArray("notices")
                    .put(JSONObject().put("id", previous).put("text", "Earlier notice"))
            }
            val past = clocks.elapsedMillis - 5000
            store.replaceAuthority(JSONObject().put("boot", clocks.bootCount).put("started", past).put("received", past)
                .put("grant", response).toString().toByteArray())

            fun disconnected() = OfflineWork(context, endpoint, key, { true }) { _, _, _ -> error("Offline") }
            fun authenticate(work: OfflineWork, n: Int) = authenticate(work, n, keys)
            fun issue(id: UUID, item: String) = JSONObject("""{"id":"$id","item":"$item","kind":"issue",
                "person":"staff","personal":true,"confirmed":true,"policy":"policy","revision":"rev"}""")
            fun text(id: UUID, item: String) = "Ich bestätige den Empfang von $item ($item) als Sam. " +
                "Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: $id. Persönliche Überlassung."
            val movement = issue(group, "key").put("additional", JSONArray().put(issue(radio, "radio")))
                .put("ink", encode(ByteArray(5120) { 1 })).put("declaration", text(group, "key") + "\n" + text(radio, "radio"))
            fun pending(id: UUID) = JSONObject(store.readPending(id).toString(Charsets.UTF_8))
            try {
                val first = disconnected()
                val a = authenticate(first, 0)
                if (notices) {
                    fun entry(id: UUID, decision: String, note: String?, observations: JSONArray = JSONArray()): JSONObject {
                        val statement = JSONObject().put("requestId", id.toString()).put("revision", "prepared")
                            .put("confirmed", true).put("decision", decision).put("note", note)
                        if (decision != "accepted") statement.put("target", previous).put("reason", "Private reason")
                        if (decision == "notice") statement.put("minutes", "5")
                        return JSONObject().put("duty", JSONObject().put("statement", statement)
                            .put("active", JSONArray().put(previous)).put("observations", observations))
                    }
                    val change = entry(group, "notice", "Shared correction")
                    val draft = change.getJSONObject("duty").getJSONObject("statement")
                    first.resumeDuty(a, author, site, draft)
                    val resumed = first.snapshot(a).getJSONObject("duty").getJSONObject("draft")
                    assertFalse(resumed.has("requestId") || resumed.has("confirmed"))
                    assertEquals(previous, resumed.getString("target"))
                    assertEquals("Private reason", resumed.getString("reason"))
                    assertFalse(first.snapshot(a).getJSONObject("duty").has("draft"))
                    first.record(a, change) { it() }
                    first.record(a, entry(radio, "withdrawn", null)) { it() }
                    val original = pending(group).getJSONObject("submission").getString("payload")
                    assertTrue(Base64.getDecoder().decode(original).toString(Charsets.UTF_8).contains("Private reason"))
                    first.clear()
                    val second = disconnected()
                    val b = authenticate(second, 1)
                    val view = second.snapshot(b).getJSONObject("duty")
                    assertTrue(view.getBoolean("canDeclare") && !view.getBoolean("canWriteNotice"))
                    assertEquals(0, view.getJSONArray("pending").length())
                    assertFalse(view.toString().contains("Private reason"))
                    val rows = view.rows("areas").single().getJSONArray("provisional")
                    assertEquals(setOf("$group/notice", "$radio/withdrawn"), rows.observationKeys().toSet())
                    val empty = entry(returned, "accepted", "Personal B")
                    assertTrue(runCatching { second.record(b, empty) { it() } }.isFailure)
                    second.record(b, entry(returned, "accepted", "Personal B", JSONArray(rows.observationKeys()))) { it() }
                    val payload = pending(returned).getJSONObject("submission").getString("payload")
                    val recorded = JSONObject(Base64.getDecoder().decode(payload).toString(Charsets.UTF_8)).getJSONObject("duty")
                    assertEquals(rows.observationKeys(), recorded.getJSONArray("provisional").observationKeys())
                    assertFalse(recorded.toString().contains("Private reason"))
                    assertTrue(recorded.toString().contains("Shared correction"))
                    assertEquals(original, pending(group).getJSONObject("submission").getString("payload"))
                    store.hidePending(group)
                    val next = second.snapshot(b).getJSONObject("duty").rows("areas").single()
                    assertEquals(listOf("$radio/withdrawn"), next.getJSONArray("provisional").observationKeys())
                    second.clear()
                    return@fixture
                }
                if (duty) {
                    val draft = JSONObject().put("decision", "refused").put("note", "Private observation")
                    assertTrue(runCatching { first.resumeDuty(a, UUID.randomUUID(), site, draft) }.isFailure)
                    assertTrue(runCatching { first.resumeDuty(a, author, UUID.randomUUID(), draft) }.isFailure)
                    first.resumeDuty(a, author, site, draft)
                    assertEquals("Private observation", first.snapshot(a).getJSONObject("duty").getJSONObject("draft").getString("note"))
                    val statement = draft.put("requestId", request.toString()).put("revision", "prepared").put("confirmed", true)
                    val input = JSONObject().put("duty", JSONObject().put("statement", statement).put("active", JSONArray()))
                    val photo = encode(byteArrayOf(-1, -40, 0, 0, 0, 0, -1, -39))
                    input.getJSONObject("duty").put("attachments", JSONArray().put(JSONObject()
                        .put("source", "captured").put("capturedAt", "2026-12-01T04:05:06Z").put("bytes", photo)))
                    first.record(a, input) { it() }
                    val sealed = pending(request).getJSONObject("submission")
                    assertEquals(photo, sealed.rows("attachments").single().getString("bytes"))
                    val signed = JSONObject(Base64.getDecoder().decode(sealed.getString("payload")).toString(Charsets.UTF_8))
                    assertEquals("image/jpeg", signed.rows("originals").single().getString("type"))
                    first.record(a, input) { it() }
                    assertEquals(sealed.toString(), pending(request).getJSONObject("submission").toString())
                    assertFalse(store.canShowPending(request))
                    val local = first.snapshot(a).getJSONObject("duty").rows("pending").single()
                    assertEquals("refused", local.getString("decision"))
                    assertEquals("pending", local.getString("state"))
                    assertEquals("Europe/Berlin", local.getString("zone"))
                    assertEquals(1, local.getInt("photos"))
                    assertEquals(signed.getLong("captureEarliest"), local.getLong("earliest"))
                    assertEquals(signed.getLong("captureLatest"), local.getLong("latest"))
                    assertFalse(local.toString().contains("Private observation") || local.has("submission") || local.has("membership"))
                    assertEquals(null, dutyPendingReceipt(request, pending(request), response, UUID.randomUUID().toString()))
                    assertEquals(null, dutyPendingReceipt(request, pending(request),
                        JSONObject(response.toString()).put("endpoint", UUID.randomUUID().toString()), author.toString()))
                    assertEquals(null, dutyPendingReceipt(request, pending(request),
                        JSONObject(response.toString()).put("duty", JSONArray()), author.toString()))
                    first.clear()
                    val second = disconnected()
                    val next = second.snapshot(authenticate(second, 1))
                    assertFalse(next.has("duty") || next.toString().contains("Private observation"))
                    second.clear()
                    if (withheld) {
                        fun transfer(reply: JSONObject) = OfflineWork(context, endpoint, key, { false }) { _, method, data ->
                            assertEquals("POST", method)
                            assertEquals(photo, checkNotNull(data).rows("attachments").single().getString("bytes"))
                            assertEquals(sealed.getString("payload"), data.getString("payload"))
                            reply
                        }.sendDuty { false }
                        val reply = JSONObject().put("entryId", request.toString()).put("version", request.toString())
                        assertTrue(transfer(reply))
                        assertTrue(transfer(reply.put("state", "withheld").put("version", UUID(0L, 0L).toString())))
                        assertEquals(sealed.toString(), pending(request).getJSONObject("submission").toString())
                        assertFalse(transfer(reply.put("version", request.toString())))
                        val retained = pending(request)
                        assertTrue(retained.has("dutyReceipt"))
                        assertFalse(retained.has("submission") || retained.has("photos") || retained.has("sharedGrant"))
                        assertFalse(retained.toString().contains("Private observation") || retained.toString().contains(photo))
                        assertEquals(null, dutyPendingReceipt(request, retained, response, "member-1"))
                        val resumed = disconnected()
                        val viewer = authenticate(resumed, 0)
                        val own = resumed.snapshot(viewer).getJSONObject("duty").rows("pending").single()
                        assertEquals(local.put("state", "withheld").toString(), own.toString())
                        assertEquals("withheld", resumed.record(viewer, input) { it() }.getString("state"))
                        statement.put("note", "Changed observation")
                        assertTrue(runCatching { resumed.record(viewer, input) { it() } }.isFailure)
                        assertEquals(retained.toString(), pending(request).toString())
                        resumed.clear()
                        val checkDelivery = OfflineWork(context, endpoint, key, { false }) { _, method, _ ->
                            check(method == "GET")
                            throw IOException("Synthetic refresh unavailable")
                        }
                        assertFalse(checkDelivery.sendDuty { false })
                        checkDelivery.prepare { }
                        assertEquals(retained.toString(), pending(request).toString())
                        fun prepareClosure(outcome: String) {
                            OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                                if (method == "GET") {
                                    JSONObject(response.toString()).put("timeChallenge",
                                        android.net.Uri.parse(path).getQueryParameter("timeChallenge"))
                                } else {
                                    check(path.endsWith("/duty-closures"))
                                    val probe = checkNotNull(data)
                                    assertFalse(probe.toString().contains(request.toString()))
                                    assertFalse(probe.toString().contains(author.toString()))
                                    val replyBody = JSONObject().put("challenge", probe.getString("challenge"))
                                    for (field in listOf("installation", "endpoint", "tenant", "site"))
                                        replyBody.put(field, response.getString(field))
                                    if (outcome == "other-device") replyBody.put("endpoint", UUID.randomUUID().toString())
                                    if (outcome == "previous") replyBody.put("challenge", UUID.randomUUID().toString())
                                    replyBody.put("cleared", if (outcome == "protected") JSONArray() else probe.getJSONArray("references"))
                                }
                            }.prepare { }
                        }
                        for (outcome in listOf("protected", "other-device", "previous")) {
                            prepareClosure(outcome)
                            assertEquals(retained.toString(), pending(request).toString())
                        }
                        prepareClosure("closed")
                        assertFalse(request in store.pendingRequests())
                        return@fixture
                    }
                    var calls = 0
                    fun reconcile() = OfflineWork(context, endpoint, key, { false }) { _, method, data ->
                        assertEquals("POST", method)
                        assertEquals(photo, checkNotNull(data).rows("attachments").single().getString("bytes"))
                        assertEquals(sealed.getString("payload"), checkNotNull(data).getString("payload"))
                        assertEquals(sealed.getString("signature"), data.getString("signature"))
                        if (++calls == 1) throw IOException("Lost confirmation")
                        JSONObject().put("state", "accepted").put("entryId", request.toString()).put("version", request.toString())
                    }.sendDuty { false }
                    assertTrue(reconcile())
                    assertEquals(listOf(request), store.pendingRequests())
                    val resumed = disconnected()
                    val own = resumed.snapshot(authenticate(resumed, 0)).getJSONObject("duty").rows("pending").single()
                    assertEquals(local.toString(), own.toString())
                    resumed.clear()
                    assertFalse(reconcile())
                    assertTrue(store.pendingRequests().isEmpty())
                    return@fixture
                }
                if (consumables) {
                    fun move(id: UUID, kind: String, stock: JSONObject) = JSONObject().put("movement",
                        JSONObject().put("id", id.toString()).put("kind", kind).put("item", "cells")
                            .put("confirmed", true).put("policy", "policy").put("revision", "rev")
                            .put("previous", stock.opt("previous")).put("stock", stock))
                    val transfer = move(group, "relocate", JSONObject("""{"material":"cells","place":"A","amount":"9","destination":"B"}"""))
                    first.record(a, transfer) { it() }
                    val original = store.readPending(group)
                    first.clear()
                    val second = disconnected()
                    val b = authenticate(second, 1)
                    fun balances(): Map<String, String> {
                        val view = second.snapshot(b).getJSONObject("equipment")
                        assertFalse(view.has("history") || view.toString().contains("ticket-0"))
                        return view.rows("items").last().getJSONObject("current").rows("levels")
                            .associate { it.getString("place") to it.getString("balance") }
                    }
                    assertEquals(mapOf("A" to "15", "B" to "9"), balances())
                    second.record(b, move(returned, "consume", JSONObject("""{"material":"cells","place":"B","amount":"4","previous":"$group"}"""))) { it() }
                    assertEquals(mapOf("A" to "15", "B" to "5"), balances())
                    assertEquals(listOf(group.toString()), pending(returned).ids("movementAfter"))
                    second.clear()
                    val sent = mutableListOf<UUID>()
                    val accepted = mutableSetOf<UUID>()
                    fun reconnect() = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                        if (method == "GET") {
                            val uri = android.net.Uri.parse(path)
                            assertEquals(setOf("timeChallenge"), uri.queryParameterNames)
                            JSONObject(response.toString()).put("timeChallenge", uri.getQueryParameter("timeChallenge"))
                                .put("credentials", JSONArray())
                        } else {
                            val submission = checkNotNull(data)
                            val id = if (submission.field("ticket") == "ticket-0") group else returned
                            val payload = Base64.getDecoder().decode(submission.getString("payload"))
                            val captured = JSONObject(payload.toString(Charsets.UTF_8))
                            assertEquals(id.toString(), captured.getJSONObject("movement").field("id"))
                            assertTrue(java.security.Signature.getInstance("SHA256withECDSA").run {
                                initVerify(key.certificate.publicKey)
                                update(payload)
                                verify(Base64.getDecoder().decode(submission.getString("signature")))
                            })
                            sent.add(id)
                            if (accepted.add(id) && id == group) throw IOException("Lost stock receipt")
                            JSONObject().put("entryId", id.toString()).put("version", id.toString()).put("state", "accepted")
                        }
                    }.prepare { assertFalse(it.getBoolean("ready")) }
                    reconnect()
                    assertEquals(listOf(group), sent)
                    assertArrayEquals(original, store.readPending(group))
                    assertFalse(store.canShowPending(group))
                    reconnect()
                    assertEquals(listOf(group, group, returned), sent)
                    assertEquals(setOf(group, returned), accepted)
                    assertTrue(store.pendingRequests().isEmpty())
                    return@fixture
                }
                val budget = first.snapshot(a).getJSONObject("equipment").getInt("movementBytes")
                val booking = JSONObject().put("movement", movement)
                if (dutyMovement) {
                    booking.put("dutyRevision", "prepared")
                    val lost = runCatching {
                        first.record(a, booking) { write ->
                            write()
                            throw IOException("Local answer interrupted")
                        }
                    }
                    assertTrue(lost.exceptionOrNull() is IOException)
                    val persisted = store.readPending(group)
                    val retry = first.record(a, JSONObject(booking.toString())) { it() }
                    assertEquals(group.toString(), retry.getString("requestId"))
                    assertEquals("pending", retry.getString("state"))
                    for ((field, value) in listOf("person" to "someone", "ink" to encode(ByteArray(5120) { 2 }),
                        "declaration" to "Changed", "id" to radio.toString())) {
                        val changed = JSONObject(booking.toString())
                        changed.getJSONObject("movement").put(field, value)
                        assertTrue(runCatching { first.record(a, changed) { it() } }.isFailure)
                    }
                    val collision = JSONObject().put("movement", issue(radio, "radio"))
                    assertTrue(runCatching { first.record(a, collision) { it() } }.isFailure)
                    assertArrayEquals(persisted, store.readPending(group))
                    first.clear()
                    val resumed = disconnected()
                    val later = authenticate(resumed, 0)
                    assertTrue(runCatching { resumed.record(later, booking) { it() } }.isFailure)
                    resumed.clear()
                    val other = authenticate(resumed, 1)
                    assertTrue(runCatching { resumed.record(other, booking) { it() } }.isFailure)
                    resumed.clear()
                    assertArrayEquals(persisted, store.readPending(group))
                    val original = pending(group).getJSONObject("submission")
                    val before = store.readAuthority()
                    var attempts = 0
                    fun upload() = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                        assertEquals("POST", method)
                        assertTrue(path.endsWith("/offline/submit"))
                        assertEquals(original.getString("payload"), checkNotNull(data).getString("payload"))
                        assertEquals(original.getString("signature"), data.getString("signature"))
                        attempts++
                        if (attempts == 1) throw IOException("Lost server receipt")
                        JSONObject().put("entryId", group.toString()).put("version", group.toString())
                            .put("state", "accepted").put("outcomes", JSONArray(listOf(group, radio).map {
                                JSONObject().put("id", it.toString()).put("state", "accepted")
                            }))
                    }.sendDuty { false }
                    assertTrue(upload())
                    assertFalse(upload())
                    assertFalse(upload())
                    assertEquals(2, attempts)
                    assertArrayEquals(before, store.readAuthority())
                    assertFalse(store.canShowPending(group))
                    assertEquals("transferred", pending(group).getString("state"))
                    // Until a fresh catalog is installed the pre-issue snapshot
                    // cannot offer this equipment as usable in storage.
                    val stale = disconnected()
                    val viewer = authenticate(stale, 0)
                    val snapshot = stale.snapshot(viewer)
                    val stock = snapshot.getJSONObject("duty").rows("areas").single().getJSONObject("brief").getJSONObject("stock")
                    assertTrue(stock.isNull("movements"))
                    assertEquals(2, stock.rows("units").size)
                    assertTrue(stock.rows("units").all {
                        it.optBoolean("unresolved") && it.optBoolean("pending") && it.optBoolean("uncertain") &&
                            it.field("status") == "stored" && it.field("place") == "A"
                    })
                    assertEquals(10000L, snapshot.getJSONObject("equipment").getLong("prepared"))
                    assertTrue(snapshot.getJSONObject("equipment").rows("items").all {
                        it.getJSONObject("current").field("status") == "uncertain"
                    })
                    stale.clear()
                    val calls = mutableListOf<String>()
                    OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                        calls.add(method)
                        if (method == "GET") {
                            val challenge = android.net.Uri.parse(path).getQueryParameter("timeChallenge")
                            JSONObject(response.toString()).put("timeChallenge", challenge)
                                .put("credentials", JSONArray())
                        } else {
                            assertEquals(original.getString("payload"), checkNotNull(data).getString("payload"))
                            JSONObject().put("entryId", group.toString()).put("version", group.toString())
                                .put("state", "accepted").put("outcomes", JSONArray(listOf(group, radio).map {
                                    JSONObject().put("id", it.toString()).put("state", "accepted")
                                }))
                        }
                    }.prepare { }
                    assertEquals(listOf("GET", "POST", "GET"), calls)
                    assertTrue(store.pendingRequests().isEmpty())
                    return@fixture
                }
                first.record(a, booking) { it() }
                val sealed = pending(group).getJSONObject("submission")
                val signed = Base64.getDecoder().decode(sealed.getString("payload"))
                assertTrue(budget in movement.toString().toByteArray().size..65_536)
                assertTrue(budget + signed.size - movement.toString().toByteArray().size <= 65_536)
                assertTrue(java.security.Signature.getInstance("SHA256withECDSA").run {
                    initVerify(key.certificate.publicKey)
                    update(signed)
                    verify(Base64.getDecoder().decode(sealed.getString("signature")))
                })
                assertEquals(movement.toString(), JSONObject(signed.toString(Charsets.UTF_8)).getJSONObject("movement").toString())
                assertEquals(1, store.pendingRequests().size)
                first.clear()

                val second = disconnected()
                val b = authenticate(second, 1)
                val items = second.snapshot(b).getJSONObject("equipment")
                assertFalse(items.toString().contains("Sam") || items.toString().contains("staff") || items.has("ink"))
                assertEquals(radio.toString(), items.rows("items").last().getJSONObject("current").getString("loan"))
                val intake = JSONObject("""{"id":"$returned","item":"radio","kind":"return","previous":"$radio",
                    "place":"A","confirmed":true,"policy":"policy","revision":"rev"}""")
                second.record(b, JSONObject().put("movement", intake)) { it() }
                assertEquals(listOf(radio.toString()), pending(returned).ids("movementAfter"))
                val after = second.snapshot(b).getJSONObject("equipment").rows("items")
                assertTrue(after.first().getJSONObject("current").getBoolean("personal"))
                assertFalse(after.last().getJSONObject("current").has("personal"))
                second.clear()

                val sent = mutableListOf<UUID>()
                var resolved = false
                var loseRefresh = false
                fun transfer() = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                    if (method == "GET") {
                        if (loseRefresh) throw IOException("Refresh interrupted")
                        val challenge = android.net.Uri.parse(path).getQueryParameter("timeChallenge")
                        JSONObject(response.toString()).put("timeChallenge", challenge)
                    } else {
                        val submission = checkNotNull(data)
                        val id = if (submission.getString("ticket") == "ticket-0") group else returned
                        sent.add(id)
                        val receipt = JSONObject().put("entryId", id.toString()).put("version", id.toString())
                        if (id == returned) {
                            loseRefresh = sent.size == 3
                            receipt.put("state", "accepted")
                        } else {
                            assertEquals(sealed.getString("payload"), submission.getString("payload"))
                            assertEquals(sealed.getString("signature"), submission.getString("signature"))
                            if (sent.size == 1) throw IOException("Receipt interrupted")
                            val state = if (resolved) "declined" else "withheld"
                            receipt.put("state", state).put("outcomes", JSONArray()
                                .put(JSONObject().put("id", group.toString()).put("state", state))
                                .put(JSONObject().put("id", radio.toString()).put("state", "accepted")))
                        }
                    }
                }.prepare { }
                transfer()
                assertEquals(listOf(group), sent)
                assertFalse(store.canShowPending(group))
                assertTrue(store.canShowPending(returned))
                transfer()
                assertEquals(listOf(group, group, returned), sent)
                assertFalse(pending(group).has("unresolved"))
                assertEquals(2, store.pendingRequests().size)
                loseRefresh = false
                transfer()
                assertEquals(listOf(group.toString()), pending(group).ids("unresolved"))
                assertEquals(listOf(group), store.pendingRequests())
                resolved = true
                transfer()
                assertTrue(store.pendingRequests().isEmpty())
            } finally {
                for (id in store.pendingRequests()) store.hidePending(id)
            }
        }
    }

    @Test
    fun latePrivateOriginalSurvivesUnavailableStorageAndLostReceiptWithoutALogin() = resumeOriginal(false)

    @Test
    fun latePrivatePngWaitsForCompatibleStorageAfterRestartAndRecoversByReceipt() = resumeOriginal(true)

    private fun resumeOriginal(png: Boolean) {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            val recipient = UUID.randomUUID().toString()
            val bytes = if (png) "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
                else Base64.getEncoder().encodeToString(byteArrayOf(-1, -40, 0, 1, 2, 3, -1, -39))
            val uploadsForTicket = JSONArray().put(JSONObject().put("source", "imported").put("bytes", bytes))
            val files = OfflineGuardFiles.Submission(uploadsForTicket, OfflineGuardFiles.sealedOriginals(uploadsForTicket, png))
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
            if (png) item.put("requiresPng", true)
            val before = item.toString().toByteArray()
            store.append(request, before, shared = false)
            var pngAvailable = false
            var fresh = false
            var available = false
            var uploads = 0
            fun start() = OfflineWork(context, endpoint, key, noDefaultNetwork = { false }) { path, method, data ->
                if (method == "GET") {
                    val challenge = checkNotNull(android.net.Uri.parse(path).getQueryParameter("timeChallenge"))
                    JSONObject(scope.toString()).put("timeChallenge", if (fresh) challenge else "stale")
                        .put("id", UUID.randomUUID().toString()).put("rpId", WorkTransport.HOST)
                        .put("issuedAt", 10000L).put("expiresAt", 70000L)
                        .put("credentials", JSONArray()).put("attachmentFormats", JSONArray().apply {
                            if (available) put("image/jpeg")
                            if (pngAvailable) put("image/png")
                        })
                } else {
                    val body = checkNotNull(data)
                    if (path.endsWith("/submit")) {
                        assertTrue(fresh && available)
                        assertFalse(body.has("archive"))
                        assertEquals(original, body.getString("payload"))
                        assertEquals(bytes, body.getJSONArray("attachments").getJSONObject(0).getString("bytes"))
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
            if (png) {
                start()
                assertEquals(0, uploads)
                assertArrayEquals(before, store.readPending(request))
                pngAvailable = true
            }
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
    fun foregroundNoticeAcceptanceRefreshesThePreparedView() = fixture { context, endpoint, key, request ->
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        val store = OfflineWorkStore(context, endpoint)
        val upload = JSONObject().put("duty", JSONObject().put("decision", "withdrawn"))
            .put("submission", JSONObject().put("ticket", request.toString()))
        store.append(request, upload.toString().toByteArray(), shared = false)
        val attempts = mutableListOf<String>()
        OfflineWork(context, endpoint, key, { false }) { path, method, data ->
            attempts.add(method)
            if (method == "GET") {
                val challenge = android.net.Uri.parse(path).getQueryParameter("timeChallenge")
                JSONObject().put("attachmentFormats", JSONArray())
                    .put("timeChallenge", challenge).put("id", UUID.randomUUID().toString())
                    .put("endpoint", endpoint.toString()).put("rpId", WorkTransport.HOST)
                    .put("issuedAt", 10000L).put("expiresAt", 70000L).put("credentials", JSONArray())
            } else {
                assertEquals(request.toString(), checkNotNull(data).getString("ticket"))
                JSONObject().put("entryId", request.toString()).put("version", request.toString()).put("state", "accepted")
            }
        }.prepare { }
        assertEquals(listOf("GET", "POST", "GET"), attempts)
        assertTrue(store.pendingRequests().isEmpty())
    }

    @Test
    fun backgroundNoticeRefreshSurvivesLostReceiptAndRestart() = fixture { context, endpoint, key, request ->
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        val store = OfflineWorkStore(context, endpoint)
        val scope = JSONObject().put("endpoint", endpoint.toString()).put("installation", "app")
            .put("tenant", "org").put("site", "site")
        val grant = JSONObject(scope.toString()).put("duty",
            JSONArray("""[{"book":"front","revision":"prepared"},{"book":"side","revision":"other"}]"""))
        store.replaceAuthority(JSONObject().put("grant", grant).toString().toByteArray())
        val upload = JSONObject(scope.toString()).put("duty", JSONObject()
            .put("decision", "withdrawn").put("book", "front").put("reason", "Private"))
            .put("submission", JSONObject().put("ticket", request.toString()))
        store.markNoticeTransfer(JSONObject(upload.toString()).put("tenant", "another"))
        assertTrue(store.outdatedNotices().isEmpty())
        store.append(request, upload.toString().toByteArray(), shared = false)
        var lost = true
        fun background() = OfflineWork(context, endpoint, key, { false }) { _, method, _ ->
            assertEquals("POST", method)
            assertEquals(setOf("front"), store.outdatedNotices())
            if (lost) throw IOException("Synthetic lost reply")
            JSONObject().put("entryId", request.toString()).put("version", request.toString()).put("state", "accepted")
        }.sendDuty { false }
        assertTrue(background())
        assertEquals(listOf(request), store.pendingRequests())
        lost = false
        assertFalse(background())
        assertTrue(store.pendingRequests().isEmpty())
        val restarted = OfflineWorkStore(context, endpoint)
        assertEquals(setOf("front"), restarted.outdatedNotices())
        OfflineWork(context, endpoint, key, { false }) { path, method, _ ->
            assertEquals("GET", method)
            val challenge = android.net.Uri.parse(path).getQueryParameter("timeChallenge")
            grant.put("attachmentFormats", JSONArray())
                .put("timeChallenge", challenge).put("id", UUID.randomUUID().toString())
                .put("rpId", WorkTransport.HOST).put("issuedAt", 10000L)
                .put("expiresAt", 70000L).put("credentials", JSONArray())
        }.prepare { }
        assertTrue(restarted.outdatedNotices().isEmpty())
    }

    @Test
    fun dutyHistoryRequiresOwnGrantAndThePreparedChangeHead() {
        val member = JSONObject("""{"membership":"A","canRead":true}""")
        val response = JSONObject("""{"tenant":"company","site":"east","issuedAt":100000,"expiresAt":200000}""")
            .put("id", UUID.randomUUID().toString()).put("credentials", JSONArray().put(member))
        val grant = OfflineWork.Grant(response, WorkBootTime(1, 0), WorkBootTime(1, 100))
        val history = JSONObject("""{"until":180000,"stockUntil":150000,"truncated":false}""")
        member.put("dutyHistory", history)
        val row = JSONObject("""{"document":{"membership":"A","tenant":"company","site":"east","id":"source",
            "brief":{"company":"C","site":"E","zone":"UTC"}},"ticket":"protected","amendUntil":130000,
            "photos":0,"cancelled":false,"change":{"original":"source","head":"last","revision":"prepared"}}""")
        history.put("rows", JSONArray().put(row))
        fun at(age: Long, markers: Set<String> = emptySet()) =
            OfflineDutyHistory(grant, member, WorkBootTime(1, age), markers)
        val privateView = checkNotNull(at(200).projection(emptyList()))
        assertFalse(privateView.toString().contains("protected"))
        assertEquals("last", privateView.rows("rows").single().field("head"))
        assertTrue(checkNotNull(at(29000).projection(emptyList())).rows("rows").single().isNull("head"))
        assertEquals(null, at(79000).projection(emptyList()))
        val input = JSONObject("""{"target":"source","decision":"corrected","confirmed":true,
            "revision":"prepared","reason":"Second count","note":"Private update"}""")
            .put("requestId", UUID.randomUUID().toString())
        val request = JSONObject().put("statement", input).put("head", "last")
        for (action in dutyChanges) {
            input.put("decision", action).put("note", if (action == "cancelled") null else "Private update")
            val duty = privateDutyChange(at(200).target(request), request).second
            assertEquals("source", duty.getJSONObject("statement").getString("target"))
            assertFalse(duty.optBoolean("shared"))
            assertTrue(runCatching { privateDutyChange(row, request.apply { input.put("reason", " ") }) }.isFailure)
            input.put("reason", "Second count")
        }
        assertTrue(runCatching { at(200, setOf("target/A/source")).target(request) }.isFailure)
        assertTrue(runCatching { at(200).target(request.put("head", "prior")) }.isFailure)
        row.getJSONObject("document").getJSONObject("brief").put("stock", JSONObject())
        fun receipt(age: Long) = checkNotNull(at(age).projection(emptyList())).rows("rows").single()
        val equipment = JSONObject().put("permissions", 1L shl 41).put("expiresAt", 120000L)
        member.put("equipment", equipment)
        row.put("assessment", JSONObject().put("reassess", true))
        assertFalse(receipt(200).has("assessment"))
        equipment.put("permissions", (1L shl 41) or (1L shl 49))
        assertTrue(receipt(200).getJSONObject("assessment").getBoolean("reassess"))
        assertTrue(checkNotNull(at(200).projection(emptyList())).getLong("validForMillis") < 20000L)
        assertFalse(receipt(22000).has("assessment"))
        assertTrue(checkNotNull(at(49000).projection(emptyList())).rows("rows").isEmpty())
        member.put("membership", "B")
        assertTrue(checkNotNull(at(200).projection(emptyList())).rows("rows").isEmpty())
        member.put("canRead", false)
        assertEquals(null, at(200).projection(emptyList()))
    }

    @Test
    fun dutyReportReceiptUsesOnlyTheOriginalOrders() {
        val grant = JSONObject("""{"installation":"app","endpoint":"device","tenant":"company","policy":"v1","site":"gate",
            "duty":[{"book":"main","revision":"prepared","brief":{"site":"Gate","book":"Main","zone":"Europe/Berlin",
            "notices":[],"plan":{"points":[
            {"id":"suggestion","report":{"required":false,"urgent":true,"purpose":"Private purpose"}},
            {"id":"required","report":{"required":true,"urgent":false,"purpose":"Private purpose"}}]}}}]}""")
        fun capture(selected: Boolean, urgent: Boolean) {
            val id = UUID.randomUUID()
            val request = JSONObject("""{"active":[],"statement":{"requestId":"$id","confirmed":true,"decision":"refused",
                "book":"main","revision":"prepared","note":"Private note","checks":[
                {"point":"suggestion","state":"exception","collective":false,"observation":"Private damage","report":$selected},
                {"point":"required","state":"exception","collective":false,"observation":"Private finding","report":true}]}}""")
            val prepared = JSONObject(grant.toString())
            prepared.rows("duty").single().getJSONObject("brief").getJSONObject("plan").rows("points").last()
                .getJSONObject("report").put("urgent", urgent)
            val duty = dutyDeclaration(prepared, request, 10000L).second
            val item = JSONObject().put("membership", "A").put("duty", duty.getJSONObject("statement"))
            for (field in dutyScope) item.put(field, grant.getString(field))
            val payload = JSONObject(item.toString()).put("duty", duty).put("captureEarliest", 10000L).put("captureLatest", 11000L)
            item.put("submission", JSONObject().put("payload", Base64.getEncoder().encodeToString(payload.toString().toByteArray())))
            val before = item.toString()
            val receipt = checkNotNull(dutyPendingReceipt(id, item, grant, "A"))
            val orders = receipt.getJSONObject("reports")
            assertEquals(2, orders.length())
            assertEquals(if (selected) 2 else 1, orders.getInt("count"))
            assertEquals(selected || urgent, orders.getBoolean("urgent"))
            assertFalse(receipt.toString().contains("Private"))
            assertEquals(null, dutyPendingReceipt(id, item, grant, "B"))
            val held = withheldDutyReceipt(id, item)
            val reopened = checkNotNull(dutyPendingReceipt(id, JSONObject(held.toString()), grant, "A"))
            assertEquals(orders.toString(), reopened.getJSONObject("reports").toString())
            assertFalse(held.toString().contains("Private"))
            assertEquals(before, item.toString())
        }
        capture(selected = false, urgent = true)
        capture(selected = false, urgent = false)
        capture(selected = true, urgent = false)
    }

    @Test
    fun dutyCustodyReceiptRetainsTheOriginalScopeAndRetryBinding() {
        val request = UUID.randomUUID()
        val grant = JSONObject("""{"installation":"app","endpoint":"device","tenant":"company","policy":"v1","site":"gate",
            "duty":[{"book":"main"}]}""")
        val item = JSONObject(grant.toString()).put("membership", "first")
        val statement = JSONObject().put("requestId", request.toString()).put("confirmed", true)
            .put("decision", "refused").put("book", "main").put("note", "Private observation")
        val brief = JSONObject().put("site", "Gate").put("zone", "Europe/Berlin").put("book", "Main")
        val capture = JSONObject(item.toString()).put("duty", JSONObject().put("statement", statement).put("brief", brief))
            .put("captureEarliest", 10000L).put("captureLatest", 11000L).put("originals", JSONArray().put(JSONObject()))
        item.put("duty", statement).put("submission", JSONObject()
            .put("payload", Base64.getEncoder().encodeToString(capture.toString().toByteArray()))
            .put("attachments", JSONArray().put("Synthetic attachment")))
        val retained = withheldDutyReceipt(request, item)
        assertFalse(retained.has("submission") || retained.toString().contains("Private observation"))
        assertEquals(dutyRetryDigest(item), retained.getString("retry"))
        statement.put("note", "Edited")
        assertFalse(dutyRetryDigest(item) == retained.getString("retry"))
        val receipt = checkNotNull(dutyPendingReceipt(request, retained, grant, "first"))
        assertEquals("withheld", receipt.getString("state"))
        assertEquals("refused", receipt.getString("decision"))
        assertEquals(1, receipt.getInt("photos"))
        assertFalse(receipt.has("reports"))
        assertEquals(null, dutyPendingReceipt(request, retained, grant, "second"))
        for (field in listOf("installation", "endpoint", "tenant", "policy", "site"))
            assertEquals(null, dutyPendingReceipt(request, retained, JSONObject(grant.toString()).put(field, "different"), "first"))
        assertEquals(null, dutyPendingReceipt(request, retained, grant.put("duty", JSONArray()), "first"))
    }

    @Test
    fun dutyTransferFollowsOnlyTheBoundMovementChain() {
        val endpoint = UUID.randomUUID()
        val selection = DutyTransfers(endpoint)
        val (declaration, child, line, parent, unrelated) = List(5) { UUID.randomUUID() }.sorted()
        fun scoped() = JSONObject().put("endpoint", endpoint.toString())
            .put("installation", "app").put("tenant", "org").put("site", "site")
        fun movement(id: UUID) = scoped().put("movement", JSONObject().put("id", id.toString()))
        val batch = movement(parent)
        batch.getJSONObject("movement").put("additional", JSONArray().put(JSONObject().put("id", line.toString())))
        val foreign = UUID.randomUUID()
        val hidden = UUID.randomUUID()
        val check = JSONObject().put("journal", "entry").put("movement", child.toString())
        selection.include(declaration, scoped().put("duty", JSONObject().put("checks", JSONArray()
            .put(check).put(JSONObject().put("movement", unrelated.toString())))))
        selection.include(child, movement(child).put("movementAfter", JSONArray(listOf(line, foreign, hidden).map { it.toString() })))
        // An unreadable parent group can own the secondary line. Hold both
        // dependants until the index can be completed.
        assertTrue(selection.selected(incomplete = true).isEmpty())
        selection.include(parent, batch)
        selection.include(unrelated, movement(unrelated))
        selection.include(foreign, movement(foreign).put("site", "other"))
        selection.include(hidden, movement(hidden).put("confidential", true))
        val old = UUID.randomUUID()
        selection.include(old, movement(old).put("endpoint", UUID.randomUUID().toString()).put("dutyRevision", "old"))
        val selected = selection.selected()
        assertEquals(listOf(parent, child, declaration), causalOrder(selected.keys.sorted(), selected))

        // A separate booking survives abandoning the declaration.
        val standalone = DutyTransfers(endpoint)
        standalone.include(child, movement(child).put("dutyRevision", "prepared").put("sealAfter", line.toString()))
        assertTrue(standalone.selected(incomplete = true).isEmpty())
        assertEquals(setOf(child), standalone.selected().keys)
        standalone.include(parent, batch)
        standalone.include(unrelated, movement(unrelated))
        val chain = standalone.selected()
        assertEquals(listOf(parent, child), causalOrder(chain.keys.sorted(), chain))
        assertEquals(chain, standalone.selected(incomplete = true))
    }

    @Test
    fun dutyJobRefusalWaitsForAnotherOpportunityAndSurvivesRestart() {
        val attempts = mutableListOf<Boolean>()
        val plan = DutyJobPlan { capture ->
            attempts.add(capture)
            when (attempts.size) {
                1 -> JobScheduler.RESULT_FAILURE
                2 -> throw IllegalStateException("Scheduler unavailable")
                else -> JobScheduler.RESULT_SUCCESS
            }
        }
        plan.beforeCapture()
        assertEquals(listOf(true), attempts)
        plan.resume { true }
        assertEquals(listOf(true, false), attempts)
        plan.resume { true }
        plan.resume { error("Already scheduled") }
        assertEquals(listOf(true, false, false), attempts)

        // No process flag or personal session is required to recover a refusal.
        val refused = DutyJobPlan { JobScheduler.RESULT_FAILURE }
        refused.beforeCapture()
        val restart = DutyJobPlan { capture ->
            attempts.add(capture)
            JobScheduler.RESULT_SUCCESS
        }
        restart.resume { true }
        restart.resume { true }
        assertEquals(listOf(true, false, false, false), attempts)
        val empty = DutyJobPlan {
            attempts.add(it)
            JobScheduler.RESULT_SUCCESS
        }
        empty.resume { false }
        assertEquals(4, attempts.size)
        val unreadable = DutyJobPlan {
            attempts.add(it)
            JobScheduler.RESULT_SUCCESS
        }
        unreadable.resume { throw IOException("Listing unavailable") }
        assertEquals(5, attempts.size)
        assertFalse(attempts.last())
    }

    @Test
    fun dutyReadFailureRetriesWithoutDisplacingReadableOriginals() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            fun append(id: UUID) {
                val item = JSONObject().put("endpoint", endpoint.toString()).put("installation", "app")
                    .put("tenant", "org").put("site", "site").put("duty", JSONObject())
                    .put("submission", JSONObject().put("ticket", id.toString()))
                store.append(id, item.toString().toByteArray(), shared = false)
            }
            val sent = mutableListOf<UUID>()
            var loseReply = true
            fun attempt() = OfflineWork(context, endpoint, key, { false }) { _, method, data ->
                assertEquals("POST", method)
                val id = UUID.fromString(checkNotNull(data).getString("ticket"))
                sent.add(id)
                if (id == request && loseReply) {
                    loseReply = false
                    throw IOException("Lost confirmation")
                }
                JSONObject().put("state", "accepted").put("entryId", id.toString()).put("version", id.toString())
            }.sendDuty { false }

            append(request)
            val original = store.readPending(request)
            // Keep the encrypted bytes intact while the listed path cannot be read.
            val path = File(context.noBackupFilesDir, "work-offline-$endpoint/pending-$request")
            val parked = File(path.parentFile, "fixture-unavailable")
            check(path.renameTo(parked) && path.mkdir())
            assertTrue(OfflineWorkStore.hasPending(context, endpoint))
            assertTrue(attempt())
            assertTrue(sent.isEmpty())
            val other = UUID.randomUUID()
            append(other)
            assertTrue(attempt())
            assertEquals(listOf(other), sent)
            assertEquals(listOf(request), store.pendingRequests())
            check(path.delete() && parked.renameTo(path))
            assertTrue(attempt())
            assertArrayEquals(original, store.readPending(request))
            assertFalse(attempt())
            assertFalse(attempt())
            assertEquals(listOf(other, request, request), sent)
            assertFalse(OfflineWorkStore.hasPending(context, endpoint))
        }
    }

    private class JobReply(
        url: URL,
        val receipt: JSONObject,
        val status: Int = 200,
        val received: () -> Unit,
    ) : HttpsURLConnection(url) {
        var afterWrite: () -> Unit = {}
        val sent = object : ByteArrayOutputStream() {
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                super.write(bytes, offset, length)
                afterWrite()
            }
        }
        var closed = false
        override fun connect() = error("No real network in this test")
        override fun disconnect() { closed = true }
        override fun usingProxy() = false
        override fun getCipherSuite() = "synthetic"
        override fun getServerCertificates() = emptyArray<Certificate>()
        override fun getLocalCertificates() = emptyArray<Certificate>()
        override fun getOutputStream() = sent
        override fun getContentType() = "application/json"
        override fun getResponseCode(): Int {
            received()
            return status
        }
        override fun getInputStream() = receipt.toString().byteInputStream()
    }

    @Test
    fun mandateCompletionRequires200EvenWithAReceiptBody() = fixture { _, _, key, member ->
        val path = "${WorkTransport.API}/tenants/$member/qualification-mandates/verify"
        val id = UUID.randomUUID().toString()
        val receipt = JSONObject().put("requestId", id).put("fingerprint", "ab".repeat(32))
        fun verify(status: Int): JSONObject {
            val route = DutyJobNetwork("test", { "test" }) { _, url ->
                assertEquals(path, url.path)
                JobReply(url, receipt, status) {}
            }
            return WorkTransport(key, route).request(path, "POST", JSONObject().put("ticket", "synthetic"), "test")
        }
        assertEquals(id, verify(200).getString("requestId"))
        assertThrows(IOException::class.java) { verify(201) }
        assertThrows(IOException::class.java) { verify(204) }
        assertEquals(409, assertThrows(WorkRequestException::class.java) { verify(409) }.status)
    }

    @Test
    fun dutyJobNeverFallsBackFromAssignedNetwork() = fixture { _, _, key, _ ->
        val address = Uri.parse("${WorkTransport.ORIGIN}${WorkTransport.API}/offline/submit")
        var active: String? = "vpn"
        val opened = mutableListOf<String>()
        fun route(assigned: String?) = DutyJobNetwork(assigned, { active }) { network, url ->
            opened.add(network)
            assertEquals(address.toString(), url.toString())
            JobReply(url, JSONObject()) {}
        }
        val missing = route(null)
        val physical = route("wifi")
        assertThrows(IOException::class.java) { WorkTransport(key, missing).connection(address) }
        assertThrows(IOException::class.java) { WorkTransport(key, physical).connection(address) }
        val job = route("vpn")
        val client = WorkTransport(key, job)
        assertThrows(IllegalArgumentException::class.java) { client.connection(Uri.parse("https://other.invalid/api/work/android/offline/submit")) }
        assertThrows(IllegalArgumentException::class.java) { client.connection(Uri.parse("http://${WorkTransport.HOST}/api/work/android/offline/submit")) }
        assertTrue(opened.isEmpty())
        job.changed("vpn")
        val connection = client.connection(address)
        assertFalse(connection.instanceFollowRedirects)
        assertFalse(connection.useCaches)
        assertTrue(connection.sslSocketFactory !== HttpsURLConnection.getDefaultSSLSocketFactory())
        connection.disconnect()
        active = null
        assertThrows(IOException::class.java) { client.connection(address) }
        active = "vpn"
        assertThrows(IOException::class.java) { client.connection(address) }
        val changed = route("vpn")
        changed.changed("wifi")
        assertThrows(IOException::class.java) { WorkTransport(key, changed).connection(address) }
        val stopped = route("vpn")
        stopped.stop()
        assertThrows(IOException::class.java) { WorkTransport(key, stopped).connection(address) }
        assertEquals(listOf("vpn"), opened)

        lateinit var upload: JobReply
        val interrupted = DutyJobNetwork("vpn", { active }) { _, url ->
            upload = JobReply(url, JSONObject()) { error("Incomplete upload") }
            upload.afterWrite = { active = "wifi" }
            upload
        }
        assertThrows(IOException::class.java) {
            WorkTransport(key, interrupted).request("${WorkTransport.API}/offline/submit", "POST",
                JSONObject().put("payload", "x".repeat(90_000)))
        }
        assertTrue(upload.closed && upload.sent.size() in 1 until 90_000)
    }

    @Test
    fun dutyJobReplaysOnFreshAssignmentForBothBindings() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        for (historical in listOf(false, true)) fixture { context, endpoint, key, request ->
            val binding = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
            val store = OfflineWorkStore(context, endpoint)
            val item = JSONObject().put("endpoint", endpoint.toString()).put("installation", "app")
                .put("tenant", "org").put("site", "site").put("duty", JSONObject())
                .put("submission", JSONObject().put("ticket", "original").put("payload", "x".repeat(90_000)))
            val original = item.toString().toByteArray()
            store.append(request, original, shared = false)
            val receipt = JSONObject().put("entryId", request.toString()).put("version", request.toString())
                .put("state", "accepted")
            val replies = mutableListOf<JobReply>()
            var active: String? = "vpn"
            fun attempt(assigned: String?): Boolean {
                val route = DutyJobNetwork(assigned, { active }) { network, url ->
                    assertEquals(active, network)
                    val path = "${WorkTransport.API}/offline/submit" + if (historical) "?custody=true" else ""
                    assertEquals(WorkTransport.ORIGIN + path, url.toString())
                    JobReply(url, receipt) { if (replies.size == 1) active = null }.also(replies::add)
                }
                return OfflineWork.sendBoundDuty(context, binding, route, historical)
            }
            assertTrue(attempt(null))
            assertTrue(attempt("wifi"))
            assertTrue(replies.isEmpty())
            assertTrue(attempt("vpn"))
            assertTrue(replies.single().closed)
            assertArrayEquals(original, store.readPending(request))
            active = "new-vpn"
            assertFalse(attempt("new-vpn"))
            assertFalse(attempt("new-vpn"))
            assertEquals(2, replies.size)
            assertTrue(replies.all { it.closed && it.sent.size() > 90_000 })
            assertArrayEquals(replies.first().sent.toByteArray(), replies.last().sent.toByteArray())
            assertTrue(store.pendingRequests().isEmpty())
        }
    }

    @Test
    fun persistentDutyTransferCarriesNoPersonalState() {
        val info = DutyTransferJob.info(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(info.isPersisted)
        assertTrue(info.extras.isEmpty)
        assertTrue(info.transientExtras.isEmpty)
        assertTrue(info.requiredNetwork != null)
    }

    private fun authenticate(work: OfflineWork, n: Int, keys: List<java.security.KeyPair>): String {
        val attempt = work.begin()
        val proof = attempt.fido
        val credential = byteArrayOf(n.toByte())
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val auth = digest.digest(proof.rpId.toByteArray()) + byteArrayOf(5, 0, 0, 0, 1)
        val signature = java.security.Signature.getInstance("SHA256withECDSA").run {
            initSign(keys[n].private)
            update(auth)
            update(digest.digest(proof.clientDataJson))
            sign()
        }
        return work.finish(attempt, OfflineFidoAssertion(credential, proof.clientDataJson, auth, signature, credential))
            .getString("sessionId")
    }

    private fun sealed(key: KeyStore.PrivateKeyEntry, capture: JSONObject, files: JSONArray): JSONObject {
        val payload = capture.toString().toByteArray()
        val signature = java.security.Signature.getInstance("SHA256withECDSA").run {
            initSign(key.privateKey)
            update(payload)
            sign()
        }
        return JSONObject().put("ticket", "old").put("payload", Base64.getEncoder().encodeToString(payload))
            .put("signature", Base64.getEncoder().encodeToString(signature)).put("attachments", files)
    }

    // fcde644a: only site, policy and membership were duplicated outside
    // the signed payload. Synthetic proof fields and ticket, never submitted.
    private fun legacyPdf(endpoint: UUID, key: KeyStore.PrivateKeyEntry, request: UUID, member: String,
        recipient: String? = null, size: Int = 64): JSONObject {
        fun id() = UUID.randomUUID().toString()
        val grant = id()
        val date = "2026-12-01T04:05:06.000000+00:00"
        val record = JSONObject().put("requestId", request.toString()).put("bookId", id())
            .put("categoryId", id()).put("templateVersion", id()).put("occurredAt", date).put("capturedAt", date)
            .put("content", JSONObject().put("title", "Private content").put("notes", "").put("answers", JSONObject()))
            .put("confidential", recipient != null).put("openMatter", false)
        val pdf = "%PDF-1.4\nSynthetic\n".padEnd(size) + "%%EOF"
        val files = JSONArray().put(JSONObject().put("source", "imported")
            .put("bytes", Base64.getEncoder().encodeToString(pdf.toByteArray())))
        val capture = JSONObject().put("grant", grant).put("installation", "app").put("endpoint", endpoint.toString())
            .put("tenant", "org").put("site", "site").put("policy", "old").put("membership", member)
            .put("credentialFingerprint", "a".repeat(64)).put("proofEarliest", 10000L).put("proofLatest", 11000L)
            .put("captureEarliest", 12000L).put("captureLatest", 13000L).put("nonce", "AA==")
            .put("clientDataJson", "AA==").put("authenticatorData", "AA==").put("assertionSignature", "AA==")
            .put("userHandle", "AA==").put("record", record)
        val item = JSONObject().put("site", "site").put("policy", "old").put("membership", member)
        if (recipient != null) {
            val change = JSONObject().put("kind", "opened").put("entryId", request.toString())
                .put("expectedVersion", request.toString())
            record.put("route", "primary").put("expectedRecipient", recipient)
            capture.put("amendment", change).put("routeRevision", id())
            item.put("matterGrant", grant).put("confidential", true).put("recipient", recipient)
                .put("authority", id()).put("expiresAt", 130000L).put("openingTarget", id())
                .put("route", "primary").put("amendment", change)
        }
        capture.put("originals", OfflineGuardFiles.sealedOriginals(files, false))
        return item.put("submission", sealed(key, capture, files)).put("visibleRecord", record)
    }

    @Test
    fun contradictoryPdfBindingNeverSpendsTheWitnessOrDisclosesANotice() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, _ ->
            val binding = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
            val store = OfflineWorkStore(context, endpoint)
            val member = UUID.randomUUID().toString()
            val grant = JSONObject().put("installation", "app").put("tenant", "org").put("site", "site")
            val requests = mutableMapOf<UUID, ByteArray>()
            for (field in listOf("installation", "endpoint", "tenant", "membership", "site", "policy",
                "visibleRecord", "signature", "matterGrant", "signedEndpoint")) {
                val id = UUID.randomUUID()
                val source = if (field == "signedEndpoint") UUID.randomUUID() else endpoint
                val item = legacyPdf(source, key, id, member, UUID.randomUUID().toString())
                when (field) {
                    "visibleRecord" -> item.getJSONObject(field).put("requestId", UUID.randomUUID().toString())
                    "signature" -> item.getJSONObject("submission").put(field, "AA==")
                    else -> if (field != "signedEndpoint") item.put(field, UUID.randomUUID().toString())
                }
                val bytes = item.toString().toByteArray()
                store.append(id, bytes)
                requests[id] = bytes
            }
            OfflineWork.recover(context, binding, { false }) { _, path, body ->
                assertEquals("${WorkTransport.API}/offline/receipt", path)
                val data = checkNotNull(body)
                assertTrue(data.getBoolean("retirePdf"))
                assertFalse(data.has("payload") || data.has("attachments") || data.getBoolean("register"))
                JSONObject().put("request", data.getString("request")).put("digest", data.getString("digest"))
                    .put("state", "pdf-aborted") // Even a positive reply cannot repair a contradictory binding.
            }
            assertTrue(OfflineWorkStore.historicalPdfNotices(context, binding, grant, member).isEmpty())
            for ((id, bytes) in requests) {
                assertTrue(store.canShowPending(id))
                assertArrayEquals(bytes, store.readPending(id))
            }
        }
    }

    // Two instrumentation processes in a disposable, never-enrolled test
    // package. Keep it disconnected until removal (see Android runbook).
    @Test
    fun disconnectedAppRetiresLegacyPdfsBeforeNetworkReturns() {
        val phase = InstrumentationRegistry.getArguments().getString("pdfStartup")
        assumeTrue(phase != null)
        check(phase == "seed" || phase == "restart")
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        check(android.os.Build.MODEL == "SM-G556B" && app.packageName != "io.secpal" && app.hasNoDefaultNetwork())
        val prefs = app.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE)
        val enrollment = EndpointEnrollment(prefs)
        val state = app.getSharedPreferences("test.pdf.startup", Context.MODE_PRIVATE)
        fun enroll() {
            val id = UUID.randomUUID()
            val key = generateKey("secpal.work.$id")
            enrollment.complete(enrollment.active()?.id, { true }, { id to "synthetic" }) { _, _, _ ->
                JSONObject().put("id", id.toString()).put("fingerprint", endpointFingerprint(key))
            }
        }
        if (phase == "seed") {
            check(prefs.all.isEmpty() && state.all.isEmpty())
            check(app.noBackupFilesDir.listFiles()!!.none { it.name.startsWith("work-offline-") })
            enroll()
            enroll()
            check(state.edit().putLong("started", android.os.Process.getStartElapsedRealtime())
                .putString("request", UUID.randomUUID().toString()).putString("member", UUID.randomUUID().toString())
                .putString("uncertain", UUID.randomUUID().toString()).commit())
        } else {
            check(android.os.Process.getStartElapsedRealtime() > state.getLong("started", Long.MAX_VALUE))
        }
        val active = checkNotNull(enrollment.active())
        val previous = enrollment.history().single()
        val request = UUID.fromString(state.getString("request", null))
        val uncertain = UUID.fromString(state.getString("uncertain", null))
        val member = checkNotNull(state.getString("member", null))
        val current = OfflineWorkStore(app, active.id)
        fun file(binding: EndpointBinding, id: UUID) = File(app.noBackupFilesDir, "work-offline-${binding.id}/pending-$id")
        fun backup(id: UUID, requestId: UUID) = File(app.noBackupFilesDir, "backup-$id-$requestId")
        fun verifyNotice(binding: EndpointBinding) {
            val store = OfflineWorkStore(app, binding.id)
            assertFalse(store.canShowPending(request))
            val bytes = store.readPending(request)
            assertTrue(bytes.size < 1024)
            val item = JSONObject(bytes.toString(Charsets.UTF_8))
            assertEquals("pdf-aborted", item.getString("state"))
            assertFalse(item.has("visibleRecord") || item.has("submission"))
            val grant = JSONObject().put("installation", "app").put("tenant", "org").put("site", "site")
            val notice = checkNotNull(PdfNotice.from(item, binding.id, grant, member))
            assertEquals(if (binding == previous) "confidential" else null, notice.scope)
        }
        for (binding in listOf(active, previous)) {
            val store = OfflineWorkStore(app, binding.id)
            val saved = backup(binding.id, request)
            if (phase == "seed") {
                val recipient = if (binding == previous) UUID.randomUUID().toString() else null
                val item = legacyPdf(binding.id, binding.entry(), request, member, recipient, 65536)
                store.append(request, item.toString().toByteArray())
                assertTrue(store.canShowPending(request))
                file(binding, request).copyTo(saved)
                store.append(uncertain, legacyPdf(binding.id, binding.entry(), uncertain, member, recipient).toString().toByteArray())
                store.hidePending(uncertain)
                file(binding, uncertain).copyTo(backup(binding.id, uncertain))
            } else {
                verifyNotice(binding)
                saved.copyTo(file(binding, request), overwrite = true)
            }
        }
        if (phase == "seed") {
            // Fill the real ciphertext budget, leaving no room even for a
            // small independent photo. No synthetic filler leaves the device.
            var free = 64L * 1024 * 1024 - current.pendingRequests().sumOf { file(active, it).length() }
            while (free > 28) {
                val length = minOf(free - 28, 4L * 1024 * 1024).toInt()
                val filler = """{"movement":{}}""".padEnd(length).toByteArray()
                current.append(UUID.randomUUID(), filler, shared = false)
                free -= filler.size + 28
            }
            assertThrows(IllegalStateException::class.java) {
                capturePhoto(app, active.id, active.entry(), current, member)
            }
        }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val offline = java.util.concurrent.LinkedBlockingQueue<String>()
            val deadline = android.os.SystemClock.elapsedRealtime() + 30000L
            val script = "navigator.onLine === false && !!document.querySelector('#root > *')"
            while (true) {
                scenario.onActivity { activity ->
                    activity.getBridge().webView.evaluateJavascript(script) { offline.offer(it) }
                }
                if (offline.poll(1, java.util.concurrent.TimeUnit.SECONDS) == "true") break
                check(android.os.SystemClock.elapsedRealtime() < deadline) { "WORK did not render offline" }
                android.os.SystemClock.sleep(100)
            }
            // load() enqueues current work first; it dispatches the old
            // binding to recovery. Await both writers, not the snapshot.
            for (queue in listOf(DutyTransferJob.transport, DutyTransferJob.recovery))
                queue.submit {}.get(90, java.util.concurrent.TimeUnit.SECONDS)
            assertTrue(app.hasNoDefaultNetwork())
            for (binding in listOf(active, previous)) {
                verifyNotice(binding)
                assertArrayEquals(backup(binding.id, uncertain).readBytes(), file(binding, uncertain).readBytes())
            }
        }
        if (phase == "seed") {
            val (photo, _) = capturePhoto(app, active.id, active.entry(), current, member)
            file(active, photo).copyTo(backup(active.id, photo))
            check(state.edit().putString("photo", photo.toString()).commit())
        } else {
            val photo = UUID.fromString(state.getString("photo", null))
            assertArrayEquals(backup(active.id, photo).readBytes(), file(active, photo).readBytes())
            assertTrue(current.canShowPending(photo))
        }
        assertTrue(app.hasNoDefaultNetwork())
    }

    @Test
    fun confidentialPdfOpeningFollowsOnlyTheAuthorizedSenderAcrossReplacement() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        fixture { context, endpoint, key, request ->
            fixture { _, replacement, newKey, _ ->
                val prior = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
                val old = OfflineWorkStore(context, endpoint)
                val fresh = OfflineWorkStore(context, replacement)
                val members = List(3) { UUID.randomUUID().toString() }
                val keys = List(3) {
                    KeyPairGenerator.getInstance("EC").apply {
                        initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
                    }.generateKeyPair()
                }
                fun encode(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
                val original = legacyPdf(endpoint, key, request, members[0], members[1]).toString().toByteArray()
                old.append(request, original)
                old.hidePending(request) // A transfer could already have committed.
                val file = File(context.noBackupFilesDir, "work-offline-$endpoint/pending-$request")
                val backup = file.readBytes()

                fun approve(active: UUID, until: Long? = 130000L, mismatch: String? = null) {
                    val grant = UUID.randomUUID().toString()
                    val users = JSONArray()
                    val inboxes = JSONObject()
                    for ((n, signer) in keys.withIndex()) {
                        val handle = encode(byteArrayOf(n.toByte()))
                        val user = JSONObject().put("id", grant).put("membership", members[n]).put("credential", handle)
                            .put("userHandle", handle).put("publicKey", encode(signer.public.encoded))
                            .put("canRead", true).put("canWrite", true).put("expiresAt", 130000L)
                        if (n != 0 || until != null) user.put("confidential", JSONObject()
                            .put("expiresAt", if (n == 0) until else 130000L).put("routes", JSONArray()))
                        if (n == 1 || n == 0 && until == null) {
                            user.put("privateMatters", JSONObject().put("permissions", 0L).put("expiresAt", 130000L))
                            inboxes.put(members[n], JSONObject().put("entries", JSONArray()).put("truncated", false))
                        }
                        users.put(user)
                    }
                    val book = JSONObject().put("entries", JSONArray()).put("books", JSONArray())
                        .put("templates", JSONArray()).put("confidentialTemplates", JSONArray())
                    val response = JSONObject().put("id", grant).put("credentials", users).put("logbook", book)
                        .put("privateMatters", inboxes).put("endpoint", active.toString()).put("rpId", WorkTransport.HOST)
                        .put("attachmentFormats", JSONArray()).put("timeChallenge", "synthetic").put("issuedAt", 10000L).put("expiresAt", 130000L)
                        .put("installation", "app").put("tenant", "org").put("site", "site")
                        .put("policy", "new").put("siteName", "Test").put("timeZone", "UTC")
                    if (mismatch != null) response.put(mismatch, "other")
                    val clock = checkNotNull(WorkBootTime.read(context))
                    val past = clock.elapsedMillis - 5000
                    val store = if (active == endpoint) old else fresh
                    store.replaceAuthority(JSONObject().put("boot", clock.bootCount).put("started", past)
                        .put("received", past).put("grant", response).toString().toByteArray())
                }

                fun verify(active: UUID, expected: String?, history: List<EndpointBinding> = emptyList()) {
                    val work = OfflineWork(context, active, if (active == endpoint) key else newKey, { true }) { _, _, _ ->
                        error("No network in a personal read")
                    }
                    for (n in listOf(0, 1, 2, 0)) {
                        val session = authenticate(work, n, keys)
                        val view = work.snapshot(session, history)
                        val status = view.optJSONObject("confidential")
                        for (flag in listOf("pdfCheck", "pdfAborted")) {
                            val visible = n == 0 && flag == expected
                            assertEquals(visible, status?.optBoolean(flag) == true)
                            assertEquals(visible, view.toString().contains(flag))
                        }
                        assertFalse(view.has("pdfCheck") || view.has("pdfAborted"))
                        assertFalse(status?.optBoolean("pending") == true || status?.optBoolean("held") == true)
                        assertEquals(0, view.getJSONArray("pending").length())
                        assertEquals(0, view.getJSONArray("entries").length())
                        assertEquals(0, view.optJSONObject("privateMatters")?.getJSONArray("pending")?.length() ?: 0)
                        if (n == 0 && expected != null) assertFalse(view.has("privateMatters"))
                        for (hidden in members + listOf(request.toString(), endpoint.toString(), "Private content", "pdf-",
                            "matterGrant", "submission", "visibleRecord")) assertFalse(view.toString().contains(hidden))
                        work.clear()
                        assertThrows(IllegalStateException::class.java) { work.snapshot(session, history) }
                    }
                }

                var probes = 0
                fun probe(state: String) {
                    OfflineWork.recover(context, prior, { false }) { presented, path, body ->
                        probes++
                        assertEquals(key.certificate, presented.certificate)
                        assertEquals("${WorkTransport.API}/offline/receipt", path)
                        val data = checkNotNull(body)
                        assertTrue(data.getBoolean("retirePdf"))
                        assertFalse(data.getBoolean("register") || data.has("payload") || data.has("attachments"))
                        assertEquals(members[1], data.getString("recipient"))
                        JSONObject().put("request", request.toString()).put("digest", data.getString("digest")).put("state", state)
                    }
                }

                approve(endpoint)
                verify(endpoint, "pdfCheck")
                // Even a notice issued before re-registration follows A.
                probe("pdf-aborted")
                verify(endpoint, "pdfAborted")
                old.invalidateAuthority()
                approve(replacement)
                verify(replacement, null)
                verify(replacement, null, listOf(prior.copy(fingerprint = endpointFingerprint(newKey))))
                val history = listOf(prior)
                val temporary = File(file.parentFile, "write-recovery.tmp").apply { writeBytes(backup) }
                verify(replacement, "pdfAborted", history)
                assertArrayEquals(backup, temporary.readBytes())
                file.writeBytes(backup)
                verify(replacement, "pdfCheck", history)
                probe("unconfirmed")
                assertArrayEquals(original, old.readPending(request))
                verify(replacement, "pdfCheck", history)
                probe("pdf-aborted")
                val notice = old.readPending(request)
                verify(replacement, "pdfAborted", history)
                probe("pdf-aborted")
                assertEquals(3, probes)
                for (field in listOf("installation", "tenant", "site")) {
                    approve(replacement, mismatch = field)
                    verify(replacement, null, history)
                }
                for (until in listOf(null, 11000L)) {
                    approve(replacement, until)
                    verify(replacement, null, history)
                }
                assertArrayEquals(notice, old.readPending(request))
                assertTrue(fresh.pendingRequests().isEmpty())
                approve(replacement)
                file.writeBytes(backup)
                verify(replacement, "pdfCheck", history)
                probe("pdf-aborted")
                assertArrayEquals(notice, old.readPending(request))
                verify(replacement, "pdfAborted", history)
                file.writeBytes(backup)
                probe("pdf-closed")
                assertEquals(5, probes)
                assertTrue(old.pendingRequests().isEmpty())
                verify(replacement, null, history)

                // A different opening still has the original witness. A
                // historical read must not settle it or spend that witness.
                val local = UUID.randomUUID()
                val pending = legacyPdf(endpoint, key, local, members[0], members[1]).toString().toByteArray()
                old.append(local, pending)
                verify(replacement, "pdfAborted", history)
                assertTrue(old.canShowPending(local))
                assertArrayEquals(pending, old.readPending(local))
                OfflineWork.recover(context, prior, { true }) { _, _, _ -> error("Offline") }
                assertFalse(old.canShowPending(local))
                assertFalse(JSONObject(old.readPending(local).toString(Charsets.UTF_8)).has("submission"))
                verify(replacement, "pdfAborted", history)
                approve(replacement, null)
                verify(replacement, null, history)
            }
        }
    }

    @Test
    fun unsentPdfIsCancelledOfflineEvenAfterCiphertextRestore() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        for (personal in listOf(false, true)) for (sent in listOf(false, true)) for (legacy in listOf(false, true)) {
            checkOfflineCancellation(personal, sent, legacy)
        }
    }

    private fun checkOfflineCancellation(personal: Boolean, sent: Boolean, legacy: Boolean) =
        fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            val member = UUID.randomUUID().toString()
            val item = legacyPdf(endpoint, key, request, member, if (personal) UUID.randomUUID().toString() else null)
            val grant = JSONObject().put("installation", "app").put("tenant", "org").put("site", "site")
            if (!legacy) item.put("installation", "app").put("tenant", "org").put("endpoint", endpoint.toString())
            store.append(request, item.toString().toByteArray())
            val file = File(context.noBackupFilesDir, "work-offline-$endpoint/pending-$request")
            val backup = file.readBytes()
            assertTrue(store.canShowPending(request))
            if (sent) {
                // A restored pending file cannot undo destruction of the visibility key.
                store.hidePending(request)
                file.writeBytes(backup)
                OfflineWork(context, endpoint, key, { true }) { _, _, _ -> error("Offline") }.prepare {}
                assertEquals("pdf-check", store.pendingItem(request, key.certificate.publicKey).getString("state"))
                assertArrayEquals(backup, file.readBytes())
                return@fixture
            }
            fun restart(disconnected: Boolean) {
                OfflineWork(context, endpoint, key, { disconnected }) { _, method, _ ->
                    if (method == "GET") throw WorkRequestException(403)
                    error("No transfer or probe for a provably unsent request")
                }.prepare {}
                val notice = JSONObject(store.readPending(request).toString(Charsets.UTF_8))
                assertEquals("pdf-aborted", notice.getString("state"))
                assertFalse(store.canShowPending(request))
                assertFalse(notice.has("submission") || notice.has("visibleRecord") || notice.has("recipient"))
                assertEquals(if (personal) "confidential" else null,
                    checkNotNull(PdfNotice.from(notice, endpoint, grant, member)).scope)
            }
            restart(true)
            val cancelled = store.readPending(request)
            restart(false)
            file.writeBytes(backup)
            restart(false)
            assertArrayEquals(cancelled, store.readPending(request))
        }

    private fun capturePhoto(context: Context, endpoint: UUID, key: KeyStore.PrivateKeyEntry,
        store: OfflineWorkStore, member: String): Pair<UUID, JSONObject> {
        val signer = KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val handle = Base64.getEncoder().encodeToString(byteArrayOf(0))
        val book = UUID.randomUUID().toString()
        val template = JSONObject().put("version", UUID.randomUUID().toString()).put("categoryId", UUID.randomUUID().toString())
            .put("form", JSONObject().put("fields", JSONArray()).put("attachmentsRequired", true))
        val logbook = JSONObject().put("books", JSONArray().put(JSONObject().put("id", book)))
            .put("templates", JSONArray().put(template)).put("entries", JSONArray())
        val grant = UUID.randomUUID().toString()
        val user = JSONObject().put("id", grant).put("membership", member).put("credential", handle)
            .put("userHandle", handle).put("publicKey", Base64.getEncoder().encodeToString(signer.public.encoded))
            .put("ticket", "photo").put("canRead", true).put("expiresAt", 130000L)
        val response = JSONObject().put("id", grant).put("credentials", JSONArray().put(user)).put("logbook", logbook)
            .put("endpoint", endpoint.toString()).put("rpId", WorkTransport.HOST).put("timeChallenge", "synthetic")
            .put("issuedAt", 10000L).put("expiresAt", 130000L).put("installation", "app").put("tenant", "org")
            .put("site", "site").put("policy", "new")
        val photo = java.io.ByteArrayOutputStream().use { output ->
            val image = android.graphics.Bitmap.createBitmap(2, 2, android.graphics.Bitmap.Config.ARGB_8888)
            try {
                check(image.compress(android.graphics.Bitmap.CompressFormat.JPEG, 90, output))
                Base64.getEncoder().encodeToString(output.toByteArray())
            } finally { image.recycle() }
        }
        val attachments = JSONArray().put(JSONObject().put("source", "captured")
            .put("capturedAt", "2026-12-01T04:05:06Z").put("bytes", photo))
        val draft = JSONObject().put("bookId", book).put("templateVersion", template.getString("version"))
            .put("title", "Independent photo").put("attachments", attachments)
        fun record(write: Boolean, photos: Boolean, obsolete: String? = null): UUID {
            user.put("canWrite", write)
            val snapshot = JSONObject(response.toString())
            if (obsolete != null) snapshot.put(obsolete, true).put("pngAttachments", true)
            else snapshot.put("attachmentFormats", if (photos) JSONArray().put("image/jpeg") else JSONArray())
            val clock = checkNotNull(WorkBootTime.read(context))
            val past = clock.elapsedMillis - 5000
            store.replaceAuthority(JSONObject().put("boot", clock.bootCount).put("started", past)
                .put("received", past).put("grant", snapshot).toString().toByteArray())
            val work = OfflineWork(context, endpoint, key, { true }) { _, _, _ -> error("Offline") }
            if (obsolete != null) assertFalse(work.status().getBoolean("ready"))
            val session = authenticate(work, 0, listOf(signer))
            return UUID.fromString(work.record(session, draft) { it() }.getString("requestId"))
        }
        val before = store.pendingRequests().toSet()
        for (obsolete in listOf("attachments", "photoAttachments")) {
            assertThrows(IllegalStateException::class.java) { record(true, true, obsolete) }
            assertEquals(before, store.pendingRequests().toSet())
        }
        for ((write, photos) in listOf(false to true, true to false)) {
            assertThrows(IllegalStateException::class.java) { record(write, photos) }
            assertEquals(before, store.pendingRequests().toSet())
        }
        val id = record(true, true)
        assertEquals(before + id, store.pendingRequests().toSet())
        val submission = store.pendingItem(id, key.certificate.publicKey).getJSONObject("submission")
        assertEquals(setOf("ticket", "signature", "payload", "attachments"), submission.keys().asSequence().toSet())
        assertEquals("photo", submission.getString("ticket"))
        assertEquals(attachments.toString(), submission.getJSONArray("attachments").toString())
        val payload = Base64.getDecoder().decode(submission.getString("payload"))
        val capture = JSONObject(payload.toString(Charsets.UTF_8))
        assertEquals(id.toString(), capture.getJSONObject("record").getString("requestId"))
        assertEquals("Independent photo", capture.getJSONObject("record").getJSONObject("content").getString("title"))
        assertEquals(OfflineGuardFiles.sealedOriginals(attachments, false).toString(), capture.getJSONArray("originals").toString())
        assertTrue(java.security.Signature.getInstance("SHA256withECDSA").run {
            initVerify(key.certificate)
            update(payload)
            verify(Base64.getDecoder().decode(submission.getString("signature")))
        })
        return id to submission
    }

    @Test
    fun sealedPdfNeverLeavesDeviceAcrossRecoveryRestartAndMixedPhotoSync() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        for (supplement in listOf(false, true)) for (personal in listOf(false, true))
            fixture { context, endpoint, key, request ->
                val store = OfflineWorkStore(context, endpoint)
                val binding = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
                val recipient = UUID.randomUUID().toString()
                val jpeg = Base64.getEncoder().encodeToString(byteArrayOf(-1, -40, 0, 1, 2, 3, -1, -39))
                val pdf = Base64.getEncoder().encodeToString("%PDF-1.4\nSynthetic\n%%EOF".toByteArray())
                val files = JSONArray(listOf(jpeg, pdf).map { JSONObject().put("source", "imported").put("bytes", it) })
                val record = JSONObject().put("requestId", request.toString()).put("confidential", personal)
                val item = JSONObject().put("membership", recipient).put("endpoint", endpoint.toString())
                    .put("installation", "app").put("tenant", "org").put("site", "site").put("policy", "old")
                val capture = JSONObject(item.toString()).put("record", record)
                    .put("originals", OfflineGuardFiles.sealedOriginals(files, false))
                if (personal) {
                    record.put("expectedRecipient", recipient)
                    item.put("confidential", true).put("recipient", recipient)
                    capture.put("membership", recipient)
                }
                if (supplement) {
                    val change = JSONObject().put("entryId", UUID.randomUUID().toString()).put("kind", "supplemented")
                        .put("expectedVersion", UUID.randomUUID().toString())
                    item.put("amendment", change)
                    capture.put("amendment", change)
                    if (personal) {
                        record.put("route", "entry")
                        capture.put("target", "bound").put("routeRevision", change.getString("expectedVersion"))
                    }
                }
                item.put("state", if (personal) "held" else "rejected")
                val payload = capture.toString().toByteArray()
                val digest = Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(payload))
                val envelope = sealed(key, capture, files)
                val sealed = item.put("submission", envelope).toString().toByteArray()
                store.append(request, sealed, shared = !personal)
                val (photo, expected) = capturePhoto(context, endpoint, key, store, recipient)
                var probes = 0
                var photos = 0
                var verdict = "unconfirmed"
                fun reply(path: String, data: JSONObject?): JSONObject {
                    val body = checkNotNull(data)
                    if (path.endsWith("/receipt")) {
                        probes++
                        assertTrue(body.getBoolean("retirePdf"))
                        val fields = setOf("retirePdf", "register", "ticket", "signature", "digest", "request", "recipient")
                        if (personal && supplement) assertEquals("bound", body.getString("target"))
                        assertEquals(if (personal && supplement) fields + "target" else fields, body.keys().asSequence().toSet())
                        assertFalse(body.getBoolean("register"))
                        assertEquals(digest, body.getString("digest"))
                        assertEquals(envelope.getString("signature"), body.getString("signature"))
                        assertEquals(if (personal) recipient else UUID(0, 0).toString(), body.getString("recipient"))
                        assertEquals("old", body.getString("ticket"))
                        assertEquals(request.toString(), body.getString("request"))
                        return JSONObject().put("state", verdict).put("request", request.toString())
                            .put("digest", if (probes == 2) "wrong" else body.getString("digest"))
                    }
                    assertEquals("${WorkTransport.API}/offline/submit", path)
                    assertEquals(setOf("ticket", "signature", "payload", "attachments", "reviewReceipt"),
                        body.keys().asSequence().toSet())
                    for (field in listOf("ticket", "signature", "payload")) assertEquals(expected.get(field), body.get(field))
                    assertEquals(true, body.get("reviewReceipt"))
                    assertEquals(expected.getJSONArray("attachments").toString(), body.getJSONArray("attachments").toString())
                    photos++
                    return JSONObject().put("entryId", photo.toString()).put("version", photo.toString())
                }
                fun restart() = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                    if (method == "GET") throw WorkRequestException(403)
                    assertEquals("POST", method)
                    reply(path, data)
                }.prepare {}
                fun recover() = OfflineWork.recover(context, binding, { false }) { _, path, data -> reply(path, data) }

                restart() // Old peer: no final receipt.
                assertEquals(1, photos)
                assertEquals(listOf(request), store.pendingRequests())
                assertFalse(store.canShowPending(request))
                assertArrayEquals(sealed, store.readPending(request))
                verdict = "pdf-aborted"
                recover() // Mismatched digest.
                assertArrayEquals(sealed, store.readPending(request))
                restart()
                val notice = JSONObject(store.readPending(request).toString(Charsets.UTF_8))
                assertEquals("pdf-aborted", notice.getString("state"))
                assertFalse(notice.has("submission") || notice.has("visibleRecord"))
                recover()
                restart()
                assertEquals(3, probes)
                store.markHeld(request, sealed) // An older authenticated backup.
                recover()
                assertEquals("pdf-aborted", JSONObject(store.readPending(request).toString(Charsets.UTF_8)).getString("state"))
                store.markHeld(request, sealed)
                verdict = "pdf-closed" // A matching already committed request.
                restart()
                assertTrue(store.pendingRequests().isEmpty())
                assertEquals(5, probes)
                assertEquals(1, photos)
            }
    }

    @Test
    fun oversizedPhotoSupplementCanBeCorrectedBeforeSealingAndRecoveredByReceipt() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        for (png in listOf(false, true)) fixture { context, endpoint, key, entry ->
            val store = OfflineWorkStore(context, endpoint)
            val (other, photo) = capturePhoto(context, endpoint, key, store, UUID.randomUUID().toString())
            val original = store.readPending(other)
            val persisted = JSONObject(checkNotNull(store.readAuthority()).toString(Charsets.UTF_8))
            val grant = persisted.getJSONObject("grant").put("siteName", "Site").put("timeZone", "Europe/Berlin")
            if (png) grant.getJSONArray("attachmentFormats").put("image/png")
            val signer = KeyPairGenerator.getInstance("EC").apply {
                initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            grant.getJSONArray("credentials").getJSONObject(0)
                .put("publicKey", Base64.getEncoder().encodeToString(signer.public.encoded))
                .put("canWrite", false).put("ticket", "edit")
                .put("changes", JSONObject().put("permissions", (1L shl 18) or (1L shl 24) or (1L shl 26))
                    .put("expiresAt", 130000L).put("ownerToken", "owner"))
            val log = grant.getJSONObject("logbook")
            val template = log.getJSONArray("templates").getJSONObject(0)
            val answers = JSONObject()
            val fields = template.getJSONObject("form").getJSONArray("fields")
            for (i in 0..10) {
                fields.put(JSONObject().put("key", "f$i").put("kind", "long").put("required", false).put("choices", JSONArray()))
                if (i < 10) answers.put("f$i", "x".repeat(4000))
            }
            val version = UUID.randomUUID().toString()
            log.getJSONArray("entries").put(JSONObject().put("id", entry.toString()).put("version", version)
                .put("bookId", log.getJSONArray("books").getJSONObject(0).getString("id"))
                .put("categoryId", template.getString("categoryId")).put("templateVersion", template.getString("version"))
                .put("form", template.getJSONObject("form")).put("ownerToken", "owner").put("target", "target")
                .put("occurredAt", "2026-12-01T04:05:06Z")
                .put("content", JSONObject().put("title", "A").put("notes", "N").put("answers", answers)))
            store.replaceAuthority(persisted.toString().toByteArray())
            val work = OfflineWork(context, endpoint, key, { true }) { _, _, _ -> error("Offline") }
            val session = authenticate(work, 0, listOf(signer))
            assertEquals(png, work.checkAttachmentSession(session))
            val files = if (!png) photo.getJSONArray("attachments") else JSONArray().put(JSONObject().put("source", "imported")
                .put("bytes", "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC"))
            val draft = JSONObject().put("notes", "M").put("attachments", files)
                .put("amendment", JSONObject().put("kind", "supplemented").put("entryId", entry.toString())
                    .put("expectedVersion", version))
            fun save(value: String) = work.record(session, draft.put("answers", JSONObject().put("f10", value))) { it() }
            val selected = files.toString()
            fun unchanged() {
                assertEquals(selected, files.toString())
                assertEquals(listOf(other), store.pendingRequests())
                assertArrayEquals(original, store.readPending(other))
                assertFalse(work.snapshot(session).getJSONArray("entries").getJSONObject(0).optBoolean("ownChangePending"))
            }
            val amendment = draft.getJSONObject("amendment")
            for (blank in listOf("\u0085", " \u0085 ")) {
                assertThrows(IllegalStateException::class.java) { save(blank) }
                unchanged()
                fun reject(input: JSONObject) {
                    assertThrows(IllegalArgumentException::class.java) {
                        work.record(session, input) { error("Invalid draft reached persistence") }
                    }
                    unchanged()
                }
                reject(JSONObject().put("amendment", amendment).put("notes", blank))
                val correction = JSONObject(amendment.toString()).put("kind", "corrected")
                val edit = JSONObject().put("amendment", correction).put("answers", answers)
                reject(edit.put("title", blank).put("amendment", correction.put("reason", "R")))
                reject(edit.put("title", "A").put("amendment", correction.put("reason", blank)))
            }
            for (oversize in listOf("x".repeat(4000), "x".repeat(832), "ä".repeat(139))) {
                assertThrows(IllegalArgumentException::class.java) { save(oversize) }
                unchanged()
            }
            val value = "x\u0085" + "ä".repeat(137) + if (png) "//" else "/"
            val request = save(value).getString("requestId")
            assertThrows(IllegalStateException::class.java) { save(value) }
            assertArrayEquals(original, store.readPending(other))

            val id = UUID.fromString(request)
            val pending = store.readPending(id)
            // Disconnect after the failed refresh, before either outbox item can be sent.
            var disconnected = false
            val limited = OfflineWork(context, endpoint, key, { disconnected }) { _, method, _ ->
                assertEquals("GET", method)
                disconnected = true
                throw WorkRequestException(409, "offline_snapshot_limit")
            }
            assertEquals("offline_snapshot_limit", limited.prepare { }.getString("reason"))
            assertTrue(store.readAuthority() == null)
            assertTrue(runCatching { limited.begin() }.isFailure)
            assertEquals(setOf(other, id), store.pendingRequests().toSet())
            assertArrayEquals(original, store.readPending(other))
            assertArrayEquals(pending, store.readPending(id))

            val submission = JSONObject(pending.toString(Charsets.UTF_8)).getJSONObject("submission")
            val bytes = Base64.getDecoder().decode(submission.getString("payload"))
            val hash = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            val digest = Base64.getEncoder().encodeToString(hash)
            hash[0] = hash[0].inc()
            val wrong = Base64.getEncoder().encodeToString(hash)
            val exchanges = mutableListOf<String>()
            var independent = 0
            fun reconnect(state: String, replyDigest: String) = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                if (method == "GET") {
                    JSONObject(grant.toString()).put("credentials", JSONArray()).put("id", UUID.randomUUID().toString())
                        .put("timeChallenge", Uri.parse(path).getQueryParameter("timeChallenge"))
                } else {
                    val body = checkNotNull(data)
                    assertEquals("POST", method)
                    if (path == "${WorkTransport.API}/offline/receipt") {
                        assertEquals(request, body.getString("request"))
                        assertFalse(body.has("attachments") || body.has("payload"))
                        assertEquals(digest, body.getString("digest"))
                        assertEquals(submission.getString("signature"), body.getString("signature"))
                        exchanges.add("receipt")
                        JSONObject().put("request", request).put("digest", replyDigest).put("state", state)
                    } else if (body.getString("ticket") == "photo") {
                        assertEquals(photo.getString("payload"), body.getString("payload"))
                        independent++
                        JSONObject().put("entryId", other.toString()).put("version", other.toString())
                    } else {
                        exchanges.add("submit")
                        assertEquals("${WorkTransport.API}/offline/submit", path)
                        assertEquals(submission.getString("payload"), body.getString("payload"))
                        assertEquals(files.toString(), body.getJSONArray("attachments").toString())
                        val payload = Base64.getDecoder().decode(body.getString("payload"))
                        val record = JSONObject(payload.toString(Charsets.UTF_8)).getJSONObject("record")
                        assertEquals(request, record.getString("requestId"))
                        val delta = record.getJSONObject("content")
                        assertEquals("M", delta.getString("notes"))
                        assertEquals(1, delta.getJSONObject("answers").length())
                        assertEquals(value, delta.getJSONObject("answers").getString("f10"))
                        throw IOException("Lost response after commit")
                    }
                }
            }.prepare { assertFalse(it.getBoolean("ready")) }
            reconnect("unconfirmed", wrong)
            assertEquals(listOf("receipt"), exchanges)
            assertArrayEquals(pending, store.readPending(id))
            reconnect("unconfirmed", digest)
            assertEquals(listOf("receipt", "receipt", "submit"), exchanges)
            val uncertain = store.readPending(id)
            val retained = JSONObject(uncertain.toString(Charsets.UTF_8))
            assertEquals("uncertain", retained.getString("state"))
            assertEquals(submission.toString(), retained.getJSONObject("submission").toString())
            reconnect("accepted", wrong)
            assertEquals(listOf("receipt", "receipt", "submit", "receipt"), exchanges)
            assertArrayEquals(uncertain, store.readPending(id))
            reconnect("accepted", digest)
            assertEquals(listOf("receipt", "receipt", "submit", "receipt", "receipt"), exchanges)
            assertEquals(1, independent)
            assertTrue(store.pendingRequests().isEmpty())
        }
    }

    @Test
    fun mixedPngEvidenceRecoversWithoutAReplacementGrantOrASecondAmendmentUpload() {
        assumeTrue(android.os.Build.MODEL == "SM-G556B")
        for (supplement in listOf(false, true)) fixture { context, endpoint, key, request ->
            val store = OfflineWorkStore(context, endpoint)
            val binding = EndpointBinding(endpoint, endpoint, endpointFingerprint(key))
            val scope = JSONObject().put("installation", "app").put("endpoint", endpoint.toString())
                .put("tenant", "org").put("site", "site").put("policy", "active")
            val png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
            val jpeg = Base64.getEncoder().encodeToString(byteArrayOf(-1, -40, 0, 1, 2, 3, -1, -39))
            val uploadsForTicket = JSONArray(listOf(jpeg, png).map {
                JSONObject().put("source", "imported").put("bytes", it)
            })
            val files = OfflineGuardFiles.Submission(uploadsForTicket, OfflineGuardFiles.sealedOriginals(uploadsForTicket, true))
            val record = JSONObject().put("requestId", request.toString()).put("confidential", false)
            val capture = JSONObject().put("record", record).put("originals", files.originals)
            val item = JSONObject(scope.toString()).put("requiresPng", true)
            if (supplement) {
                val change = JSONObject().put("entryId", UUID.randomUUID().toString()).put("kind", "supplemented")
                    .put("expectedVersion", UUID.randomUUID().toString())
                item.put("amendment", change)
                capture.put("amendment", change)
            }
            val payload = Base64.getEncoder().encodeToString(capture.toString().toByteArray())
            val envelope = JSONObject().put("ticket", "original").put("signature", "proof")
                .put("payload", payload).put("attachments", files.uploads)
            store.append(request, item.put("submission", envelope).toString().toByteArray(), shared = !supplement)
            var committed = false
            var reviewed = false
            fun disposition() = if (reviewed) "accepted" else "withheld"
            var probes = 0
            var uploads = 0
            fun respond(path: String, data: JSONObject?, failure: Int?, historical: Boolean): JSONObject {
                val body = checkNotNull(data)
                assertEquals("original", body.getString("ticket"))
                assertEquals("proof", body.getString("signature"))
                if (path.endsWith("/receipt")) {
                    assertTrue(supplement)
                    probes++
                    assertFalse(body.getBoolean("register"))
                    assertFalse(body.has("attachments") || body.has("payload"))
                    assertEquals(request.toString(), body.getString("request"))
                    return JSONObject().put("request", request.toString()).put("digest", body.getString("digest"))
                        .put("state", if (committed) disposition() else "unconfirmed")
                }
                assertEquals("${WorkTransport.API}/offline/submit" + if (historical) "?custody=true" else "", path)
                assertEquals(payload, body.getString("payload"))
                assertEquals(files.uploads.toString(), body.getJSONArray("attachments").toString())
                assertTrue(body.getBoolean("reviewReceipt"))
                assertFalse(body.has("archive"))
                uploads++
                if (failure != null) throw WorkRequestException(failure)
                if (!committed) {
                    committed = true
                    throw IOException("Lost response after commit")
                }
                assertFalse(supplement)
                return JSONObject().put("state", disposition()).put("entryId", request.toString())
                    .put("version", request.toString())
            }
            fun reconnect(withdrawn: Boolean) = OfflineWork(context, endpoint, key, { false }) { path, method, data ->
                if (method == "GET") {
                    if (withdrawn) throw WorkRequestException(403)
                    assertTrue(path.startsWith("${WorkTransport.API}/offline/prepare?timeChallenge=") && !path.contains("&"))
                    JSONObject(scope.toString()).put("id", UUID.randomUUID().toString())
                        .put("timeChallenge", android.net.Uri.parse(path).getQueryParameter("timeChallenge"))
                        .put("rpId", WorkTransport.HOST).put("issuedAt", 10000L).put("expiresAt", 70000L)
                        .put("attachmentFormats", JSONArray().put("image/jpeg")).put("credentials", JSONArray())
                } else respond(path, data, 403, false)
            }.prepare { assertFalse(it.getBoolean("ready")) }
            fun recover(failure: Int? = null) = OfflineWork.recover(context, binding, { false }) { presented, path, data ->
                assertEquals(key.certificate, presented.certificate)
                respond(path, data, failure, true)
            }

            reconnect(false) // PNG decoder unavailable. Probe only.
            assertEquals(if (supplement) 1 else 0, probes)
            assertEquals(0, uploads)
            reconnect(true) // Withdrawn, no receiving window yet.
            assertEquals(1, uploads)
            assertFalse(store.canShowPending(request))
            for (status in listOf(403, 422, 503)) {
                recover(status)
                assertEquals(listOf(request), store.pendingRequests())
                assertTrue(store.readAuthority() == null)
            }
            recover()
            assertTrue(committed)
            assertEquals(5, uploads)
            assertEquals(listOf(request), store.pendingRequests())
            recover()
            assertEquals(if (supplement) 5 else 6, uploads)
            assertEquals("withheld", JSONObject(store.readPending(request).toString(Charsets.UTF_8)).getString("state"))
            assertFalse(store.canShowPending(request))
            assertTrue(store.readAuthority() == null)
            reviewed = true
            recover()
            assertEquals(if (supplement) 5 else 7, uploads)
            assertTrue(store.pendingRequests().isEmpty())
            assertTrue(store.readAuthority() == null)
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
                val duty = UUID.randomUUID()
                val linked = UUID.randomUUID()
                val scope = JSONObject().put("endpoint", endpoint.toString()).put("installation", "app")
                    .put("tenant", "org").put("site", "site")
                val declaration = JSONObject(scope.toString()).put("duty", JSONObject()
                    .put("checks", JSONArray().put(JSONObject().put("journal", "entry").put("movement", linked.toString()))))
                    .put("submission", JSONObject().put("ticket", "sealed duty"))
                old.append(duty, declaration.toString().toByteArray(), shared = false)
                val booking = JSONObject(scope.toString()).put("movement", JSONObject().put("id", linked.toString()))
                    .put("submission", JSONObject().put("ticket", "linked movement"))
                old.append(linked, booking.toString().toByteArray(), shared = false)
                val recovered = mutableListOf<String>()
                fun sendDuty(offline: Boolean): Boolean {
                    val route = DutyJobNetwork("vpn", { if (offline) null else "vpn" }) { _, _ -> error("Unexpected connection") }
                    return OfflineWork.sendBoundDuty(context, prior, route, historical = true) { presented, path, data ->
                        assertEquals(key.certificate, presented.certificate)
                        assertTrue(path.endsWith("/submit?custody=true"))
                        recovered.add(checkNotNull(data).getString("ticket"))
                        val received = if (recovered.size == 1) linked else duty
                        JSONObject().put("state", "accepted").put("entryId", received.toString()).put("version", received.toString())
                    }
                }
                assertTrue(OfflineWorkStore.hasPending(context, endpoint))
                assertFalse(OfflineWorkStore.hasPending(context, replacement))
                assertTrue(sendDuty(true))
                assertFalse(sendDuty(false))
                assertEquals(listOf("linked movement", "sealed duty"), recovered)
                assertTrue(fresh.pendingRequests().isEmpty())
                assertEquals(listOf(request), old.pendingRequests())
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

    private fun generateKey(alias: String): KeyStore.PrivateKeyEntry {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256).build())
        }.generateKeyPair()
        return KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getEntry(alias, null) as KeyStore.PrivateKeyEntry
    }

    private fun fixture(test: (Context, UUID, KeyStore.PrivateKeyEntry, UUID) -> Unit) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val endpoint = UUID.randomUUID()
        val request = UUID.randomUUID()
        val alias = "secpal.work.$endpoint"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            test(context, endpoint, generateKey(alias), request)
        } finally {
            keys.deleteEntry(alias)
            keys.deleteEntry("secpal.offline.$endpoint.authority")
            keys.deleteEntry("secpal.offline.$endpoint.pending")
            for (id in OfflineWorkStore(context, endpoint).pendingRequests() + request) {
                keys.deleteEntry("secpal.offline.$endpoint.visible.$id")
                keys.deleteEntry("secpal.offline.$endpoint.cancelled.$id")
            }
            File(context.noBackupFilesDir, "work-offline-$endpoint").deleteRecursively()
        }
    }
}
