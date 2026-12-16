// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import java.util.concurrent.Executors

// No Activity, personal sign-in, grant replacement or bridge notification.
// The job carries no extras. Resolve the current registration on the same
// serialized queue as endpoint replacement and foreground reconciliation.
class DutyTransferJob : JobService() {
    @Volatile private var running: JobParameters? = null

    override fun onStartJob(params: JobParameters): Boolean {
        running = params
        transport.execute {
            if (running !== params) return@execute
            val app = applicationContext
            val enrollment = EndpointEnrollment(app.getSharedPreferences("work.endpoint", Context.MODE_PRIVATE))
            val current = runCatching { enrollment.active() }
            val retry = runCatching {
                val binding = current.getOrThrow() ?: return@runCatching false
                OfflineWork(app, binding.id, binding.entry()).sendDuty { running !== params }
            }.getOrDefault(true)
            val history = runCatching { enrollment.history().filter { it.id != current.getOrThrow()?.id } }
            recovery.execute historical@{
                var again = retry || history.isFailure
                for (prior in history.getOrDefault(emptyList())) {
                    if (running !== params) return@historical
                    val pending = runCatching {
                        OfflineWork.recoverDuty(app, prior, { running !== params || app.hasNoDefaultNetwork() })
                    }.getOrDefault(true)
                    again = again || pending
                }
                if (running === params) jobFinished(params, again)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        if (running === params) running = null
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

        fun schedule(context: Context) {
            // Foreground reconciliation is still available if the OS refuses a job.
            runCatching {
                val scheduler = checkNotNull(context.getSystemService(JobScheduler::class.java))
                scheduler.schedule(info(context))
            }
        }
    }
}
