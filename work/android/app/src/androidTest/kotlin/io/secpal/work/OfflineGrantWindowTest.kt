// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OfflineGrantWindowTest {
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

        assertEquals(OfflineCaptureWindow(issued + 12 * hours - 1_000L, issued + 12 * hours), grant.at(shift))
        assertEquals(grant.at(shift), afterProcessRestart.at(shift))
        assertEquals(expiry - 1, checkNotNull(grant.at(WorkBootTime(71, 3_000 + 24 * hours - 1))).latestEpochMillis)
        assertNull(grant.at(WorkBootTime(71, 3_000 + 24 * hours)))
    }

    @Test
    fun rejectsRebootAndElapsedTimeBeforeReception() {
        val grant = OfflineGrantWindow(WorkBootTime(71, 3_000), WorkBootTime(71, 4_000), 10_000, 20_000)
        assertNull(grant.at(WorkBootTime(72, 5_000)))
        assertNull(grant.at(WorkBootTime(71, 3_999)))
    }
}
