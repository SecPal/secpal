// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.app.Activity
import android.app.AlertDialog
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import com.yubico.yubikit.android.YubiKitManager
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable
import com.yubico.yubikit.android.transport.usb.UsbConfiguration
import com.yubico.yubikit.core.application.CommandState
import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.client.Ctap2Client
import com.yubico.yubikit.fido.client.MultipleAssertionsAvailable
import com.yubico.yubikit.fido.client.clientdata.ClientDataProvider
import com.yubico.yubikit.fido.ctap.Ctap2Session
import com.yubico.yubikit.fido.webauthn.AuthenticatorAssertionResponse
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRequestOptions
import com.yubico.yubikit.fido.webauthn.UserVerificationRequirement
import java.util.concurrent.atomic.AtomicBoolean

// This client is limited to the isolated WORK qualification installation.
// The authenticator checks its PIN via YubiKit's CTAP protocol. No browser,
// SecPal server, online credential endpoint or bridge receives the PIN.
internal class OfflineFidoTransport(
    private val activity: Activity,
    private val proof: WorkFidoRequest,
    private val result: (OfflineFidoAssertion?) -> Unit,
) {
    private val manager = YubiKitManager(activity.applicationContext)
    private val state = CommandState()
    private val inProgress = AtomicBoolean()
    private val finished = AtomicBoolean()
    private val handler = Handler(Looper.getMainLooper())
    private val timeout = Runnable { cancel() }
    private var dialog: AlertDialog? = null
    private var pin: CharArray? = null
    private var editor: EditText? = null
    private var usb = false
    private var nfc = false

    fun start() {
        val input = EditText(activity).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isLongClickable = false
            isSaveEnabled = false
            setTextIsSelectable(false)
        }
        editor = input
        dialog = AlertDialog.Builder(activity)
            .setTitle(R.string.offline_key_pin)
            .setView(input)
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancel() }
            .setPositiveButton(android.R.string.ok, null)
            .setOnCancelListener { cancel() }
            .show().also { prompt ->
                prompt.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                    if (input.length() in 4..63) {
                        synchronized(this) { pin = CharArray(input.length()) { input.text[it] } }
                        input.text.clear()
                        editor = null
                        prompt.dismiss()
                        discover()
                    } else {
                        input.error = activity.getString(R.string.offline_pin_length)
                    }
                }
            }
        handler.postDelayed(timeout, TIMEOUT)
    }

    private fun discover() {
        dialog = AlertDialog.Builder(activity).setTitle(R.string.offline_key_title)
            .setMessage(R.string.offline_key_connect)
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancel() }
            .setOnCancelListener { cancel() }.show()
        try {
            usb = true
            manager.startUsbDiscovery(UsbConfiguration().handlePermissions(true)) { device ->
                device.requestConnection(FidoConnection::class.java) { connection ->
                    attempt { Ctap2Session(connection.value) }
                }
            }
            try {
                manager.startNfcDiscovery(NfcConfiguration().skipNdefCheck(true).timeout(4000), activity) { device ->
                    device.requestConnection(SmartCardConnection::class.java) { connection ->
                        attempt { Ctap2Session(connection.value) }
                    }
                }
                nfc = true
            } catch (_: NfcNotAvailable) {
                // USB remains available.
            }
        } catch (_: Exception) {
            cancel()
        }
    }

    private fun attempt(open: () -> Ctap2Session) {
        if (finished.get() || !inProgress.compareAndSet(false, true)) return
        val credentialPin = synchronized(this) {
            val current = pin ?: return
            pin = null
            current
        }
        val assertion = try {
            val options = PublicKeyCredentialRequestOptions(
                proof.challenge, TIMEOUT, proof.rpId, emptyList(), UserVerificationRequirement.REQUIRED, null,
            )
            open().use { session ->
                val client = Ctap2Client(session)
                val clientData = ClientDataProvider.fromClientDataJson(proof.clientDataJson)
                val answer = try {
                    client.getAssertion(clientData, options, proof.rpId, credentialPin, state)
                } catch (multiple: MultipleAssertionsAvailable) {
                    // Select only a unique candidate. The relevant verifier still checks the full proof.
                    val index = checkNotNull(proof.eligibleAssertionIndex(multiple.users.map { it.id }))
                    multiple.select(index)
                }
                val response = answer.response as AuthenticatorAssertionResponse
                OfflineFidoAssertion(answer.rawId, response.clientDataJson, response.authenticatorData, response.signature,
                    response.userHandle)
            }
        } catch (_: Exception) {
            null
        } finally {
            credentialPin.fill('\u0000')
        }
        activity.runOnUiThread { finish(assertion) }
    }

    fun cancel() = finish(null)

    private fun finish(assertion: OfflineFidoAssertion?) {
        if (!finished.compareAndSet(false, true)) return
        handler.removeCallbacks(timeout)
        state.cancel()
        synchronized(this) {
            pin?.fill('\u0000')
            pin = null
        }
        editor?.text?.clear()
        editor = null
        if (usb) manager.stopUsbDiscovery()
        if (nfc) manager.stopNfcDiscovery(activity)
        dialog?.dismiss()
        dialog = null
        result(assertion)
    }

    private companion object {
        const val TIMEOUT = 90_000L
    }
}
