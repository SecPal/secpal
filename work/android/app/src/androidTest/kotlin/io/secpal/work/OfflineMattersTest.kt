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
        val edges = chain.zipWithNext().associate { (before, next) -> next to before }
        assertEquals(chain.take(20), causalOrder(chain.reversed(), edges).take(20))
        assertEquals(chain.drop(20), causalOrder(chain.drop(20).reversed(), edges))
        assertThrows(IllegalStateException::class.java) {
            causalOrder(chain, edges + (chain.first() to chain.last()))
        }
    }
}
