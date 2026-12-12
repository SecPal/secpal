// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

import android.net.Uri
import org.json.JSONObject
import java.io.IOException
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

internal class WorkTransport(entry: KeyStore.PrivateKeyEntry? = null) {
    private val tls = entry?.let {
        SSLContext.getInstance("TLS").apply {
            init(arrayOf(EndpointKeyManager(it)), null, null)
        }.socketFactory
    }

    fun connection(uri: Uri): HttpsURLConnection {
        require(uri.scheme == "https" && uri.encodedAuthority == HOST && uri.userInfo == null && uri.fragment == null)
        require(uri.path?.let { it == "/work/oauth/token" || it.startsWith("/api/work/android/") } == true)
        return (URL(uri.toString()).openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = 12_000
            readTimeout = 20_000
            useCaches = false
            tls?.let { sslSocketFactory = it }
        }
    }

    fun request(path: String, method: String = "GET", body: JSONObject? = null, token: String? = null): JSONObject {
        val request = connection(Uri.parse(ORIGIN + path))
        try {
            request.requestMethod = method
            if (token != null) request.setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                request.setRequestProperty("Content-Type", "application/json")
                request.doOutput = true
                val encoded = body.toString().toByteArray(Charsets.UTF_8)
                try {
                    request.setFixedLengthStreamingMode(encoded.size)
                    if (path.endsWith("-with-attachments") || path.substringBefore('?').endsWith("/offline/submit") && body.has("attachments")) {
                        request.readTimeout = 60_000
                    }
                    request.outputStream.use { it.write(encoded) }
                } finally {
                    encoded.fill(0)
                }
            }
            val status = request.responseCode
            if (status !in 200..299) {
                val reason = if (status == 409 && method == "POST" &&
                    (path == "$API/enrollment" || path.endsWith("/guard-log/entries") || path.endsWith("/guard-log/entries-with-attachments")) &&
                    request.contentType?.substringBefore(';') == "application/json") {
                    runCatching {
                        request.errorStream?.use { stream ->
                            val bytes = stream.readNBytes(257)
                            val expected = if (path == "$API/enrollment") "enrollment_restart" else "guard_retention"
                            if (bytes.size <= 256 && JSONObject(bytes.toString(Charsets.UTF_8)).optString("reason") == expected)
                                expected
                            else null
                        }
                    }.getOrNull()
                } else null
                throw WorkRequestException(status, reason)
            }
            if (status == 204) return JSONObject()
            val limit = when {
                Uri.parse(path).path?.endsWith("/offline/grant") == true -> 524_288
                path.endsWith("/guard-log/attachment") -> 5_593_000
                "/guard-log/" in path -> 2_097_152
                else -> 262_144
            }
            val data = request.inputStream.use { it.readNBytes(limit + 1) }
            if (data.size > limit) throw IOException("Work response exceeds the supported size")
            return JSONObject(data.toString(Charsets.UTF_8))
        } finally {
            request.disconnect()
        }
    }

    companion object {
        const val HOST = "android.product.preview.secpal.dev"
        const val ORIGIN = "https://$HOST"
        const val API = "/api/work/android"
    }
}

internal class WorkRequestException(val status: Int, val reason: String? = null) : IOException("Work request failed")

private class EndpointKeyManager(private val key: KeyStore.PrivateKeyEntry) : X509ExtendedKeyManager() {
    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) =
        if (keyType == "EC") arrayOf(ALIAS) else null

    override fun chooseClientAlias(keyType: Array<out String>, issuers: Array<out Principal>?, socket: Socket?) =
        ALIAS.takeIf { "EC" in keyType }

    override fun chooseEngineClientAlias(keyType: Array<out String>, issuers: Array<out Principal>?, engine: SSLEngine?) =
        ALIAS.takeIf { "EC" in keyType }

    override fun getCertificateChain(alias: String?): Array<X509Certificate>? = key.x509Chain().takeIf { alias == ALIAS }
    override fun getPrivateKey(alias: String?): PrivateKey? = key.privateKey.takeIf { alias == ALIAS }
    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null

    private companion object {
        const val ALIAS = "work-endpoint"
    }
}
