// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OfflineGrantWindowTest {
    @Test
    fun namedEditorNeedsMatchingVersionAuthorityAndDirectReadForPrivateTransfer() {
        val response = JSONObject("""
            {"id":"eed23f07-9168-4725-8bac-6ec92edaf830","issuedAt":10000,"expiresAt":20000,
             "attachments":true,"credentials":[{"membership":"named","privateChanges":{
             "ownerToken":"editor","permissions":4429447168,"authority":"current","expiresAt":16000}}],
             "privateEntries":[{"id":"private","version":"base","recipient":"named","ownerToken":"creator"},
                {"id":"hidden","version":"base","recipient":"other","ownerToken":"creator"}]}
        """)
        val item = JSONObject("""
            {"membership":"named","authority":"current","expiresAt":14000,
             "recipient":"named","submission":{"attachments":[]},
             "amendment":{"entryId":"private","expectedVersion":"base","kind":"supplemented"}}
        """)
        val grant = OfflineWork.Grant(response, WorkBootTime(71, 0), WorkBootTime(71, 100))
        val now = WorkBootTime(71, 2995)
        val credential = grant.credentials.getJSONObject(0)
        assertEquals("private", grant.privateTargets(credential, now).single().getString("id"))
        assertTrue(grant.permitsPrivateTransfer(item, now))
        assertFalse(grant.permitsPrivateTransfer(item, WorkBootTime(71, 2996)))
        assertFalse(grant.permitsPrivateTransfer(item, WorkBootTime(72, 200)))
        assertTrue(grant.privateTargets(credential, WorkBootTime(71, 6000)).isEmpty())
        val change = item.getJSONObject("amendment")
        change.put("expectedVersion", "stale")
        assertFalse(grant.permitsPrivateTransfer(item, now))
        change.put("expectedVersion", "base").put("kind", "cancelled")
        assertFalse(grant.permitsPrivateTransfer(item, now))
        credential.getJSONObject("privateChanges").put("permissions", (1L shl 18) or (1L shl 24) or (1L shl 27))
        assertTrue(grant.privateTargets(credential, now).isEmpty())
    }

    @Test
    fun fullRoundTripCountsAgainstAuthorityAcrossTwelveHourShift() {
        val started = WorkBootTime(71, 3_000)
        val received = WorkBootTime(71, 4_000)
        val issued = 1_798_000_000_000L
        val hours = 3_600_000L
        val expiry = issued + 24 * hours
        val grant = OfflineGrantWindow(started, received, issued, expiry)
        val afterProcessRestart = OfflineGrantWindow(started, received, issued, expiry)
        val shift = WorkBootTime(71, started.elapsedMillis + 12 * hours)

        assertEquals(OfflineCaptureWindow(issued + 12 * hours - 45_201L, issued + 12 * hours + 44_201L, 12 * hours), grant.at(shift))
        assertEquals(grant.at(shift), afterProcessRestart.at(shift))
        assertNull(grant.at(WorkBootTime(71, 3_000 + 24 * hours - 1)))
        assertNull(OfflineGrantWindow(started, WorkBootTime(71, 33_001), issued, expiry).at(shift))
        assertNull(grant.at(WorkBootTime(71, 3_000 + 24 * hours)))
    }

    @Test
    fun privateTransferRequiresFreshMatchingAuthorityRouteAndOriginalDeadline() {
        val response = JSONObject("""
            {"id":"eed23f07-9168-4725-8bac-6ec92edaf830","issuedAt":10000,"expiresAt":20000,
             "attachments":true,"credentials":[{"membership":"author","confidential":{
             "authority":"current","expiresAt":16000,
             "routes":[{"route":"primary","membershipId":"recipient"}]}}]}
        """)
        val item = JSONObject("""
            {"membership":"author","authority":"current","expiresAt":14000,
             "route":"primary","recipient":"recipient","submission":{"attachments":[]}}
        """)
        val fresh = OfflineWork.Grant(response, WorkBootTime(71, 0), WorkBootTime(71, 100))
        val now = WorkBootTime(71, 2995)
        assertTrue(fresh.permitsPrivateTransfer(item, now))
        assertFalse(fresh.permitsPrivateTransfer(item, WorkBootTime(71, 2996)))
        assertFalse(fresh.permitsPrivateTransfer(item, WorkBootTime(72, 200)))
        for (field in listOf("membership", "authority", "route", "recipient")) {
            assertFalse(fresh.permitsPrivateTransfer(JSONObject(item.toString()).put(field, "different"), now))
        }
        assertFalse(fresh.permitsPrivateTransfer(item.put("expiresAt", 10000), now))
        assertFalse(fresh.permitsPrivateTransfer(item.put("expiresAt", 18000), WorkBootTime(71, 6000)))
        response.put("attachments", false)
        assertFalse(fresh.permitsPrivateTransfer(item, now))
    }

    @Test
    fun timeEnvelopeAndLateTransferDoNotNeedTheOriginalLogin() {
        val response = JSONObject("""
            {"id":"eed23f07-9168-4725-8bac-6ec92edaf830","issuedAt":10000,"expiresAt":16007,
             "installation":"app","endpoint":"device","tenant":"org","site":"site","policy":"current",
             "attachments":true,"credentials":[]}
        """)
        val item = JSONObject("""
            {"installation":"app","endpoint":"device","tenant":"org","site":"site","policy":"current",
             "confidential":true,"membership":"prior","submission":{"attachments":[]},"expiresAt":9999}
        """)
        val fresh = OfflineWork.Grant(response, WorkBootTime(71, 0), WorkBootTime(71, 100))
        val now = WorkBootTime(71, 5000)
        assertEquals(OfflineCaptureWindow(10897, 13003, 2000), fresh.window.at(WorkBootTime(71, 2000)))
        assertEquals(OfflineCaptureWindow(13894, 16006, 5000), fresh.window.at(now))
        assertTrue(fresh.permitsLateTransfer(item, now))
        assertFalse(fresh.permitsLateTransfer(item, WorkBootTime(71, 5001)))
        assertFalse(fresh.transportAvailable(item, WorkBootTime(71, 5001)))
        assertFalse(fresh.permitsLateTransfer(item, WorkBootTime(72, 5000)))
        for (field in listOf("installation", "endpoint", "tenant", "site", "policy")) {
            assertFalse(fresh.permitsLateTransfer(JSONObject(item.toString()).put(field, "different"), now))
        }
        assertFalse(fresh.permitsLateTransfer(JSONObject(item.toString()).put("state", "held"), now))
        response.put("attachments", false)
        assertFalse(fresh.permitsLateTransfer(item, now))
        assertFalse(fresh.transportAvailable(item, now))
        response.put("photoAttachments", true).put("pngAttachments", true)
        assertTrue(fresh.transportAvailable(item.put("requiresPng", true), now))
        response.put("pngAttachments", false)
        assertFalse(fresh.transportAvailable(item, now))
        item.remove("requiresPng")
        assertTrue(fresh.transportAvailable(item, now))
        response.put("photoAttachments", false)
        assertFalse(fresh.transportAvailable(item, now))
        response.put("attachments", true)
        assertTrue(fresh.transportAvailable(item, now))
        assertTrue(fresh.permitsLateTransfer(item, now))
    }

    @Test
    fun rejectsRebootAndElapsedTimeBeforeReception() {
        val grant = OfflineGrantWindow(WorkBootTime(71, 3_000), WorkBootTime(71, 4_000), 10_000, 20_000)
        assertNull(grant.at(WorkBootTime(72, 5_000)))
        assertNull(grant.at(WorkBootTime(71, 3_999)))
    }
}
