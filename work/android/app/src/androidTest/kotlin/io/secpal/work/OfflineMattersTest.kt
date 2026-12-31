// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.UUID

class OfflineMattersTest {
    private val grant = JSONObject("""{"id":"grant","site":"depot","policy":"current"}""")
    private val root = UUID.randomUUID()
    private val link = UUID.randomUUID()
    private val closed = UUID.randomUUID()
    private val reopened = UUID.randomUUID()

    private fun item(id: UUID, kind: String, base: UUID, after: UUID? = null): JSONObject =
        JSONObject().put("matterGrant", "grant").put("site", "depot").put("policy", "current")
            .put("membership", if (id == root) "employee A" else "employee B")
            .put("visibleRecord", JSONObject().put("requestId", id.toString()).put("confidential", false))
            .put("amendment", JSONObject().put("entryId", root.toString()).put("kind", kind)
                .put("expectedVersion", base.toString()))
            .put("matterAfter", after?.toString())

    @Test
    fun employeeChangeUsesTheActualPredecessorAcrossProcessRestart() {
        val projection = OfflineMatters(grant)
        projection.include(reopened, item(reopened, "reopened", closed, closed), true)
        projection.include(closed, item(closed, "closed", root, link), true)
        projection.include(root, item(root, "opened", root), true)
        projection.include(link, item(link, "linked", root, root), true)
        val row = projection.view().getJSONObject(0)
        assertEquals("open", row.getString("state"))
        assertEquals(reopened.toString(), row.getString("version"))
        assertEquals(reopened.toString(), row.getString("after"))
        val events = row.getJSONArray("events")
        assertEquals(listOf(link, closed, reopened).map { it.toString() },
            (0 until events.length()).map { events.getJSONObject(it).getString("requestId") })
        assertFalse(row.has("confirmedState"))
        assertFalse(row.toString().contains("employee A"))
    }

    @Test
    fun changedBaseAndInvisibleEventsNeverChangeTheConfirmedProjection() {
        grant.put("matters", JSONArray().put(JSONObject().put("id", root.toString()).put("root", root.toString())
            .put("state", "open").put("version", root.toString()).put("target", "protected")))
        val projection = OfflineMatters(grant)
        projection.include(closed, item(closed, "closed", UUID.randomUUID()), true)
        projection.include(link, item(link, "linked", root), false)
        val row = projection.view().getJSONObject(0)
        assertEquals("open", row.getString("confirmedState"))
        assertEquals("open", row.getString("state"))
        assertEquals(0, row.getJSONArray("events").length())
        assertFalse(row.has("target"))
        val next = OfflineMatters(grant)
        next.include(closed, item(closed, "closed", root), true)
        val changed = next.view().getJSONObject(0)
        assertEquals("open", changed.getString("confirmedState"))
        assertEquals("closed", changed.getString("state"))
    }

    @Test
    fun noOrphanFromAConfidentialWithdrawnOrHeldParent() {
        for ((key, value) in listOf("confidential" to true, "state" to "withheld", "state" to "uncertain",
            "policy" to "old", "site" to "other", "matterGrant" to "earlier")) {
            val projection = OfflineMatters(grant)
            projection.include(root, item(root, "opened", root).put(key, value), true)
            projection.include(link, item(link, "linked", root, root), true)
            assertEquals(0, projection.view().length())
        }
    }

    @Test
    fun rotationCannotOvertakeASubmittedParentAndMissingLocalFilesAreNotInvented() {
        val chain = List(25) { UUID.randomUUID() }
        val edges = chain.zipWithNext().associate { (before, next) -> next to listOf(before) }
        assertEquals(chain.take(20), causalOrder(chain.reversed(), edges).take(20))
        assertEquals(chain.drop(20), causalOrder(chain.drop(20).reversed(), edges))
        assertThrows(IllegalStateException::class.java) {
            causalOrder(chain, edges + (chain.first() to listOf(chain.last())))
        }
    }

    @Test
    fun onlyTheAddressedEmployeeCanContinueTheSubmittedPrivateChain() {
        val opening = item(root, "opened", root).put("confidential", true)
            .put("recipient", "employee B").put("openingTarget", "opaque")
        opening.getJSONObject("visibleRecord").put("confidential", true)
            .put("expectedRecipient", "employee B").put("route", "alternate")
        val child = item(link, "linked", root, root).put("confidential", true)
            .put("recipient", "employee B")
        child.getJSONObject("visibleRecord").put("confidential", true)
            .put("expectedRecipient", "employee B").put("route", "matter")
        for (reader in listOf(null, "employee A", "employee C")) {
            val view = OfflineMatters(grant, reader)
            view.include(root, opening, true)
            view.include(link, child, true)
            assertEquals(0, view.view().length())
        }
        val personal = OfflineMatters(grant, "employee B")
        personal.include(link, child, true)
        personal.include(root, opening, true)
        personal.include(closed, item(closed, "closed", root, link), true)
        val row = personal.view().getJSONObject(0)
        assertEquals(link.toString(), row.getString("after"))
        assertEquals(1, row.getJSONArray("events").length())
        assertFalse(row.toString().contains("employee"))
        assertFalse(row.toString().contains("opaque"))
        val held = OfflineMatters(grant, "employee B")
        held.include(root, opening, false)
        held.include(link, child, true)
        assertEquals(0, held.view().length())
    }

    @Test
    fun confirmedPrivateRootsNeverFallBackToSharedRowsOrExposeTargetCapabilities() {
        val row = JSONObject().put("id", root.toString()).put("root", root.toString())
            .put("state", "open").put("version", closed.toString())
            .put("target", "protected").put("originalMember", "employee A")
        grant.put("privateMatters", JSONObject().put("employee B", JSONObject().put("entries", JSONArray().put(row))))
        val personal = OfflineMatters(grant, "employee B").view().getJSONObject(0)
        assertEquals(closed.toString(), personal.getString("confirmedVersion"))
        assertFalse(personal.has("target"))
        assertFalse(personal.has("originalMember"))
        assertEquals(0, OfflineMatters(grant).view().length())
        grant.put("matters", JSONArray().put(row))
        assertEquals(0, OfflineMatters(grant, "employee C").view().length())
    }

    @Test
    fun originalBoundProbeDistinguishesTheOpeningFromTheRecipientsFollowUp() {
        fun pending(id: UUID, kind: String, route: String): JSONObject {
            val opening = kind == "opened"
            val pending = item(id, kind, root).put("confidential", true).put("recipient", "employee B")
            val payload = JSONObject().put("membership", pending.getString("membership"))
                .put("record", pending.getJSONObject("visibleRecord").put("confidential", true)
                    .put("route", route).put("expectedRecipient", "employee B"))
                .put("amendment", pending.getJSONObject("amendment")).put("routeRevision", root.toString())
            if (!opening) payload.put("target", "protected").put("matterAfter", root.toString())
            return pending.put("submission", JSONObject().put("ticket", "ticket").put("signature", "proof")
                .put("payload", java.util.Base64.getEncoder().encodeToString(payload.toString().toByteArray())))
        }
        val opening = privateProbe(root, pending(root, "opened", "primary"), false)
        assertFalse(opening.has("target"))
        val change = pending(link, "linked", "matter")
        val probe = privateProbe(link, change, false)
        assertEquals("protected", probe.getString("target"))
        assertEquals("employee B", probe.getString("recipient"))
        assertEquals(probe.getString("digest"), privateProbe(link, change, true).getString("digest"))
        assertThrows(IllegalStateException::class.java) { privateProbe(link, pending(link, "linked", "entry"), true) }
        assertThrows(IllegalStateException::class.java) { privateProbe(link, change.put("recipient", "employee A"), false) }
    }

    @Test
    fun confidentialLinksRequireMoreThanReadAndManageOrAnOldApproval() {
        val response = JSONObject("""
            {"id":"eed23f07-9168-4725-8bac-6ec92edaf830","issuedAt":10000,"expiresAt":20000,
             "attachmentFormats":["image/jpeg"],"credentials":[{"membership":"named","privateMatters":{
             "permissions":7550009344,"authority":"current","expiresAt":16000}}]}
        """)
        val pending = JSONObject("""
            {"membership":"named","authority":"current","expiresAt":14000,"matterGrant":"earlier",
             "recipient":"named","submission":{"attachments":[]},"amendment":{"kind":"linked"}}
        """)
        val live = OfflineWork.Grant(response, WorkBootTime(71, 0), WorkBootTime(71, 100))
        val now = WorkBootTime(71, 2995)
        val scope = live.credentials.getJSONObject(0).getJSONObject("privateMatters")
        assertEquals(true, live.permitsPrivateTransfer(pending, now))
        assertFalse(live.permitsPrivateTransfer(pending, WorkBootTime(71, 2996)))
        assertFalse(live.permitsPrivateTransfer(pending, WorkBootTime(72, 0)))
        for (bit in listOf(25, 30, 31, 32)) {
            scope.put("permissions", 7550009344L xor (1L shl bit))
            assertFalse(live.permitsPrivateTransfer(pending, now))
        }
        scope.put("permissions", (1L shl 18) or (1L shl 30) or (1L shl 32))
        pending.getJSONObject("amendment").put("kind", "closed")
        assertEquals(true, live.permitsPrivateTransfer(pending, now))
        scope.put("authority", "changed")
        assertFalse(live.permitsPrivateTransfer(pending, now))
    }

    @Test
    fun onlyConfirmedEntriesUseTheirOwnAuthorAndVersionWithoutLeakingTargets() {
        fun row(id: UUID, owner: String) = JSONObject().put("id", id.toString()).put("root", root.toString())
            .put("version", UUID.randomUUID().toString()).put("state", "open")
            .put("ownerToken", owner).put("target", "protected").put("originalMember", "historical")
        val opening = row(root, "A")
        val child = row(link, "B")
        val rows = JSONArray().put(opening).put(child).put(row(UUID.randomUUID(), "B").put("cancelled", true))
        grant.put("matters", rows)
        val changes = JSONObject().put("ownerToken", "B").put("permissions", (1L shl 18) or (1L shl 24) or (1L shl 26))
        val shared = OfflineMatters(grant) { offlineActions(changes, it) }.view().getJSONObject(0)
        assertEquals(0, shared.getJSONArray("actions").length())
        val events = shared.getJSONArray("events")
        assertEquals("corrected", events.getJSONObject(0).getJSONArray("actions").getString(0))
        assertEquals(child.getString("version"), events.getJSONObject(0).getString("version"))
        assertFalse(events.getJSONObject(1).has("actions"))
        grant.remove("matters")
        grant.put("privateMatters", JSONObject().put("B", JSONObject().put("entries", rows)))
        opening.put("recipient", "B")
        child.put("recipient", "B")
        changes.put("permissions", (1L shl 18) or (1L shl 32) or (1L shl 27))
        val inbox = OfflineMatters(grant, "B") { offlineActions(changes, it) }.view().getJSONObject(0)
        assertEquals("supplemented", inbox.getJSONArray("actions").getString(1))
        assertEquals(0, inbox.getJSONArray("events").getJSONObject(0).getJSONArray("actions").length())
        assertEquals(0, matterTargets(grant, "A").size)
        for (key in listOf("ownerToken", "target", "recipient", "originalMember")) {
            assertFalse(inbox.toString().contains(key))
            assertFalse(shared.toString().contains(key))
        }
        assertEquals("protected", opening.getString("target"))
    }

    @Test
    fun addressedAmendmentTransferChecksTheChildBaseAndMatterWithoutManagement() {
        val response = JSONObject("""
            {"id":"$root","issuedAt":10000,"expiresAt":20000,"attachmentFormats":["image/jpeg"],"privateEntries":[],
             "credentials":[{"membership":"named","privateMatters":{"permissions":4295229440,"expiresAt":16000},
                "privateChanges":{"permissions":4362338304,"ownerToken":"self","authority":"edit","expiresAt":16000}}],
             "privateMatters":{"named":{"entries":[{"id":"$link","root":"$root","version":"base",
                "ownerToken":"self","recipient":"named","target":"protected"}]}}}
        """)
        val item = JSONObject("""
            {"membership":"named","recipient":"named","authority":"edit","expiresAt":14000,
             "submission":{"attachments":[]},"amendment":{"kind":"supplemented","matterId":"$root",
                "entryId":"$link","expectedVersion":"base"}}
        """)
        val live = OfflineWork.Grant(response, WorkBootTime(71, 0), WorkBootTime(71, 100))
        val now = WorkBootTime(71, 1500)
        assertEquals(true, live.permitsPrivateTransfer(item, now))
        val change = item.getJSONObject("amendment")
        change.put("matterId", link.toString())
        assertFalse(live.permitsPrivateTransfer(item, now))
        change.put("matterId", root.toString()).put("expectedVersion", "stale")
        assertFalse(live.permitsPrivateTransfer(item, now))
    }

    @Test
    fun ownPendingVersionIsRebuiltFromOutboxAndDoesNotLockOtherWork() {
        val scope = JSONObject("""{"installation":"app","endpoint":"work","tenant":"org","site":"gate"}""")
        fun change(kind: String) = JSONObject().put("entryId", root.toString()).put("expectedVersion", "v1").put("kind", kind)
        fun row(id: UUID, version: String) = JSONObject().put("id", id.toString()).put("version", version)
            .put("actions", JSONArray().put("corrected"))
        for (personal in listOf(false, true)) {
            val item = JSONObject(scope.toString()).put("membership", "A").put("confidential", personal)
                .put("amendment", change("corrected")).put("recipient", if (personal) "A" else null)
            val refreshed = JSONObject(scope.toString()).put("id", "fresh")
            for (state in listOf(null, "uncertain")) {
                val serialized = item.put("state", state).toString()
                val bases = setOf(checkNotNull(PendingBase.from(JSONObject(serialized), refreshed, "A")))
                val opening = row(root, "v1")
                val child = row(link, "v1")
                opening.put("events", JSONArray().put(child))
                JSONArray().put(opening).markOwnChanges(bases, personal)
                assertEquals(true, opening.getBoolean("ownChangePending"))
                assertFalse(opening.has("actions"))
                assertEquals(true, child.has("actions"))
                for (kind in listOf("corrected", "supplemented", "flagged", "cancelled", "closed", "reopened")) {
                    val candidate = checkNotNull(PendingBase.forChange(change(kind), personal))
                    assertThrows(IllegalStateException::class.java) { candidate.requireAvailable(bases) }
                    candidate.copy(version = "v2").requireAvailable(bases)
                    candidate.copy(entry = link.toString()).requireAvailable(bases)
                    candidate.copy(personal = !personal).requireAvailable(bases)
                }
                assertEquals(null, PendingBase.forChange(change("linked"), personal))
                assertEquals(null, PendingBase.from(item, refreshed, "B"))
                val next = row(root, "v2")
                JSONArray().put(next).markOwnChanges(bases, personal)
                assertEquals(true, next.has("actions"))
                for (key in listOf("installation", "endpoint", "tenant", "site"))
                    assertEquals(null, PendingBase.from(item, JSONObject(refreshed.toString()).put(key, "other"), "A"))
            }
            for (state in listOf("held", "withheld", "clarification", "rejected"))
                assertEquals(null, PendingBase.from(item.put("state", state), refreshed, "A"))
        }
    }
}
