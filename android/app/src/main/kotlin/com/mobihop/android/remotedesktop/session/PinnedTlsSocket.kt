package com.mobihop.android.remotedesktop.session

import android.os.Build
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Android 侧与远程桌面 Host 的 TLS 1.3 连接：
 * - 协助码模式：校验证书 SPKI SHA-256 与邀请串 `fp` 完全一致（不匹配立即失败）；
 * - 同网直连密码模式：TOFU，记录首次看到的 SPKI 指纹并交给上层显示/后续比对。
 *
 * Host 使用每会话自签证书（rustls TLS 1.3 + ALPN `mrd/1`），因此不能走系统 CA/主机名校验，
 * 而是与 Rust Viewer 的 `SpkiPinVerifier` / `TofuCertVerifier` 保持同等校验强度。
 */
object PinnedTls {
    data class Connection(
        val socket: SSLSocket,
        val observedFingerprint: String,
    )

    fun connect(
        host: String,
        port: Int,
        expectedPinHex: String?,
        connectTimeoutMs: Int = 8000,
        handshakeTimeoutMs: Int = 8000,
    ): Connection {
        val expected = expectedPinHex?.lowercase()
        val observed = AtomicReference<String>("")
        val trustManager = object : X509TrustManager {
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw CertificateException("远端未提供证书")
                val spki = leaf.publicKey?.encoded
                    ?: throw CertificateException("远端证书缺少公钥")
                val digest = MessageDigest.getInstance("SHA-256").digest(spki)
                val hex = digest.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                observed.set(hex)
                if (expected != null && !MessageDigest.isEqual(
                        expected.toByteArray(Charsets.US_ASCII),
                        hex.toByteArray(Charsets.US_ASCII),
                    )
                ) {
                    throw CertificateException("远端证书指纹不匹配")
                }
            }

            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                // 客户端认证不在本协议内使用。
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf(trustManager), SecureRandom())

        val raw = Socket()
        raw.tcpNoDelay = true
        raw.connect(InetSocketAddress(host, port), connectTimeoutMs)
        raw.soTimeout = handshakeTimeoutMs
        val ssl = try {
            sslContext.socketFactory.createSocket(raw, host, port, true) as SSLSocket
        } catch (e: Exception) {
            runCatching { raw.close() }
            throw e
        }
        try {
            ssl.useClientMode = true
            runCatching { ssl.enabledProtocols = arrayOf("TLSv1.3") }
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = null
            // Android 10+ 支持 ALPN；低版本降级（Host 若要求 ALPN 会明确握手失败）。
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching { params.applicationProtocols = arrayOf("mrd/1") }
            }
            ssl.sslParameters = params
            ssl.soTimeout = handshakeTimeoutMs
            ssl.startHandshake()
            ssl.tcpNoDelay = true
        } catch (e: Exception) {
            runCatching { ssl.close() }
            val message = e.message.orEmpty()
            if (message.contains("指纹不匹配") || message.contains("pin", ignoreCase = true)) {
                throw IllegalStateException("远端证书指纹不匹配，已拒绝连接")
            }
            throw e
        }
        val fp = observed.get()
        if (expected != null && !MessageDigest.isEqual(
                expected.toByteArray(Charsets.US_ASCII),
                fp.toByteArray(Charsets.US_ASCII),
            )
        ) {
            runCatching { ssl.close() }
            throw IllegalStateException("远端证书指纹不匹配，已拒绝连接")
        }
        if (fp.isEmpty()) {
            runCatching { ssl.close() }
            throw IllegalStateException("未能读取远端证书指纹")
        }
        return Connection(ssl, "sha256:$fp")
    }
}