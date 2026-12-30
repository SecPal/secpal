// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.Activity
import android.app.AlertDialog
import android.nfc.NfcAdapter
import android.nfc.tech.MifareUltralight
import android.nfc.tech.NfcA
import android.os.Handler
import android.os.Looper

// Discovery metadata only. A copyable Type 2 presentation, not chip authentication.
internal fun isSimpleBadge(id: ByteArray, technologies: Array<out String>, sak: Int, atqa: ByteArray): Boolean {
    if (id.size != 7 || id[0] != 4.toByte() || sak != 0 || !atqa.contentEquals(byteArrayOf(0x44, 0))) return false
    val typeA = NfcA::class.java.name
    return when (technologies.size) {
        1 -> technologies[0] == typeA
        2 -> typeA in technologies && MifareUltralight::class.java.name in technologies
        else -> false
    }
}

internal class StaticNfcReader(private val activity: Activity, private val result: (ByteArray?) -> Unit) {
    private val loop = Handler(Looper.getMainLooper())
    private val adapter = NfcAdapter.getDefaultAdapter(activity)
    private var dialog: AlertDialog? = null
    private var reading = false
    private var completed = false
    private val timeout = Runnable { complete(null) }

    fun start() {
        if (adapter?.isEnabled != true || activity.isFinishing || activity.isDestroyed) {
            complete(null)
            return
        }
        try {
            dialog = AlertDialog.Builder(activity)
                .setTitle(R.string.work_badge_title)
                .setMessage(R.string.work_badge_tap)
                .setNegativeButton(android.R.string.cancel) { _, _ -> cancel() }
                .setOnCancelListener { cancel() }
                .show()
            adapter.enableReaderMode(activity, { tag ->
                val id = tag.id
                val accepted = try {
                    val typeA = NfcA.get(tag)
                    typeA != null && isSimpleBadge(id, tag.techList, typeA.sak.toInt(), typeA.atqa)
                } catch (_: RuntimeException) {
                    false
                }
                if (!accepted) id.fill(0)
                loop.post { complete(if (accepted) id else null) }
            }, NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null)
            reading = true
            loop.postDelayed(timeout, 30_000)
        } catch (_: RuntimeException) {
            complete(null)
        }
    }

    fun cancel() = complete(null)

    private fun complete(id: ByteArray?) {
        if (completed) {
            id?.fill(0)
            return
        }
        completed = true
        loop.removeCallbacks(timeout)
        if (reading) runCatching { adapter?.disableReaderMode(activity) }
        dialog?.dismiss()
        result(id)
    }
}
