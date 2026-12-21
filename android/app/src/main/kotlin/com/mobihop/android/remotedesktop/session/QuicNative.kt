package com.mobihop.android.remotedesktop.session

import com.mobihop.android.core.NativeCore
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.IOException

data class QuicConnectResult(val handle: Long, val fingerprint: String)

/**
 * `libmhop_android.so` 中的远程桌面 QUIC 客户端 JNI 绑定
 * （实现见 `crates/mhop-android/src/quic.rs`，与 Host `quinn` 协议逐字节对齐）。
 *
 * 原生层维护会话表；读取方法阻塞直到收到消息/帧或连接关闭，失败抛 [IOException]。
 */
object QuicNative {
    private val json = Json { ignoreUnknownKeys = true }

    private fun ensureLoaded() {
        if (!NativeCore.ensureLoaded()) {
            throw IOException("原生库加载失败：${NativeCore.loadError ?: "未知原因"}")
        }
    }

    fun connect(
        host: String,
        port: Int,
        pinHex: String?,
        timeoutMs: Int = 8000,
    ): QuicConnectResult {
        ensureLoaded()
        val raw = nativeConnect(host, port, pinHex, timeoutMs)
        val obj = try {
            json.parseToJsonElement(raw).jsonObject
        } catch (_: Exception) {
            throw IOException("QUIC 原生返回内容无效")
        }
        if (obj["ok"]?.jsonPrimitive?.booleanOrNull != true) {
            val err = obj["error"]?.jsonPrimitive?.contentOrNull ?: "QUIC 连接失败"
            throw IllegalStateException(err)
        }
        val handle = obj["handle"]?.jsonPrimitive?.longOrNull
            ?: throw IOException("QUIC 原生返回缺少 handle")
        val fp = obj["fingerprint"]?.jsonPrimitive?.contentOrNull.orEmpty()
        if (fp.isEmpty()) throw IOException("未能读取远端证书指纹")
        return QuicConnectResult(handle, fp)
    }

    fun sendControl(handle: Long, jsonText: String): Boolean {
        ensureLoaded()
        return nativeSendControl(handle, jsonText)
    }

    fun readControl(handle: Long): String {
        ensureLoaded()
        return nativeReadControl(handle) ?: throw IOException("控制流已结束")
    }

    fun readVideo(handle: Long): ByteArray {
        ensureLoaded()
        return nativeReadVideo(handle) ?: throw IOException("视频流已结束")
    }

    fun close(handle: Long) {
        if (!NativeCore.ensureLoaded()) return
        runCatching { nativeClose(handle) }
    }

    @JvmStatic
    external fun nativeConnect(host: String, port: Int, pinHex: String?, timeoutMs: Int): String

    @JvmStatic
    external fun nativeSendControl(handle: Long, jsonText: String): Boolean

    @JvmStatic
    external fun nativeReadControl(handle: Long): String?

    @JvmStatic
    external fun nativeReadVideo(handle: Long): ByteArray?

    @JvmStatic
    external fun nativeClose(handle: Long)
}