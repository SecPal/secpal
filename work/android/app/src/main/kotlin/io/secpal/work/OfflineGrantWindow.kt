// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.content.Context
import android.os.SystemClock
import android.provider.Settings

internal data class WorkBootTime(val bootCount: Int, val elapsedMillis: Long) {
    companion object {
        fun read(context: Context): WorkBootTime? {
            val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
            return if (boot >= 0) WorkBootTime(boot, SystemClock.elapsedRealtime()) else null
        }
    }
}

internal data class OfflineCaptureWindow(val earliestEpochMillis: Long, val latestEpochMillis: Long)

// The server time was sampled during the authenticated request. Count the
// whole round trip against authority; a slow response cannot extend it.
internal class OfflineGrantWindow(
    private val request: WorkBootTime,
    private val response: WorkBootTime,
    private val issuedEpochMillis: Long,
    private val expiresEpochMillis: Long,
) {
    init {
        require(request.bootCount >= 0 && request.bootCount == response.bootCount)
        require(request.elapsedMillis >= 0 && response.elapsedMillis >= request.elapsedMillis)
        require(issuedEpochMillis > 0 && expiresEpochMillis > issuedEpochMillis)
    }

    fun at(now: WorkBootTime): OfflineCaptureWindow? {
        if (now.bootCount != request.bootCount || now.elapsedMillis < response.elapsedMillis) return null
        val latestAge = now.elapsedMillis - request.elapsedMillis
        if (latestAge >= expiresEpochMillis - issuedEpochMillis) return null
        return OfflineCaptureWindow(
            issuedEpochMillis + (now.elapsedMillis - response.elapsedMillis),
            issuedEpochMillis + latestAge,
        )
    }

    fun remainingMillis(now: WorkBootTime): Long =
        at(now)?.let { expiresEpochMillis - it.latestEpochMillis } ?: 0
}
