// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import java.io.IOException
import java.net.URL
import java.net.URLConnection
import java.util.concurrent.Executors

// Confined to the transport executor. The outboxes are the durable retry
// signal. A new plugin must check them even if the last process was killed.
internal class DutyJobPlan(private val schedule: (Boolean) -> Int) {
    private var needsCheck = true

    fun beforeCapture() {
        // A running job may already have passed this binding.
        needsCheck = !request(newCapture = true)
    }

    fun resume(hasPending: () -> Boolean) {
        if (!needsCheck) return
        // If even the listing is temporarily unavailable, let the job retry.
        needsCheck = runCatching(hasPending).getOrDefault(true) && !request(newCapture = false)
    }

    private fun request(newCapture: Boolean): Boolean = runCatching {
        schedule(newCapture) == JobScheduler.RESULT_SUCCESS
    }.getOrDefault(false)
}

// One assignment per run. Never use a different physical network underneath
// an app VPN, or substitute a new default after a disconnect.
internal class DutyJobNetwork<N : Any>(
    private val assigned: N?,
    private val active: () -> N?,
    private val open: (N, URL) -> URLConnection,
) {
    @Volatile var stopped = false
        private set

    fun stop() { stopped = true }

    fun changed(network: N?) {
        if (network == null || assigned != network) stop()
    }

    fun unavailable(): Boolean {
        if (!stopped && (assigned == null || assigned != active())) stop()
        return stopped
    }

    fun requireCurrent() {
        if (unavailable()) throw IOException("Job network unavailable")
    }

    fun connection(url: URL): URLConnection {
        requireCurrent()
        return open(checkNotNull(assigned), url)
    }
}

// No Activity, personal sign-in, grant replacement or bridge notification.
// The job carries no extras. Resolve the current registration on the same
// serialized queue as endpoint replacement and foreground reconciliation.
class DutyTransferJob : JobService() {
    // Android delivers callbacks on the main thread. A replacement callback
    // can contain a different JobParameters object for the same job ID.
    private var running: DutyJobNetwork<Network>? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val app = applicationContext
        val connectivity = app.getSystemService(ConnectivityManager::class.java)
        val route = DutyJobNetwork(params.network, { connectivity?.activeNetwork }) { network, url ->
            network.openConnection(url)
        }
        running?.stop()
        running = route
        transport.execute {
            val enrollment = EndpointEnrollment(app.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE))
            val current = runCatching { enrollment.active() }
            val retry = runCatching {
                val binding = current.getOrThrow() ?: return@runCatching false
                route.stopped || OfflineWork.sendBoundDuty(app, binding, route, historical = false)
            }.getOrDefault(true)
            val history = runCatching { enrollment.history().filter { it.id != current.getOrThrow()?.id } }
            recovery.execute {
                var again = retry || history.isFailure
                for (prior in history.getOrDefault(emptyList())) {
                    if (route.stopped) break
                    val pending = runCatching {
                        OfflineWork.sendBoundDuty(app, prior, route, historical = true)
                    }.getOrDefault(true)
                    again = again || pending
                }
                app.mainExecutor.execute {
                    if (running === route) {
                        running = null
                        jobFinished(params, again || route.stopped)
                    }
                }
            }
        }
        return true
    }

    override fun onNetworkChanged(params: JobParameters) {
        // Finish this pass with backoff. The next run receives a fresh assignment.
        if (params.jobId == JOB) running?.changed(params.network)
    }

    override fun onStopJob(params: JobParameters): Boolean {
        if (params.jobId == JOB) {
            running?.stop()
            running = null
        }
        return true
    }

    internal companion object {
        val transport = Executors.newSingleThreadExecutor()
        val recovery = Executors.newSingleThreadExecutor()
        private const val JOB = 4601

        fun info(context: Context): JobInfo =
            JobInfo.Builder(JOB, ComponentName(context, DutyTransferJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .setBackoffCriteria(30_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .build()

        fun schedule(context: Context, newCapture: Boolean): Int {
            val scheduler = checkNotNull(context.getSystemService(JobScheduler::class.java))
            // A lifecycle check must not stop an existing job or reset its backoff.
            if (!newCapture && scheduler.getPendingJob(JOB) != null) return JobScheduler.RESULT_SUCCESS
            return scheduler.schedule(info(context))
        }
    }
}
