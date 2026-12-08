// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

package io.secpal.work

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class GuardExportAuthorizationTest {
    @Test
    fun onlyTheOriginalSessionAndSelectionCanFinish() {
        val member = UUID.randomUUID()
        val original = WorkAccess("synthetic original", membership = member)
        val authorization = GuardExportAuthorization(original, 1)
        assertTrue(authorization.isCurrent(original, 1))
        assertFalse(authorization.isCurrent(null, 1))
        assertFalse(authorization.isCurrent(original, 2))
        assertFalse(authorization.isCurrent(WorkAccess("synthetic new", membership = member), 1))
        assertFalse(authorization.isCurrent(original.copy(membership = UUID.randomUUID()), 1))
        // Selecting back, including reuse of the same access token, does not
        // revive the earlier document picker authorization.
        assertFalse(authorization.isCurrent(original.copy(membership = member), 1))
    }
}
