package com.mobihop.android.remotedesktop.session

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/** 服务端 `ControlMsg` 中 Android 查看器关心的子集。 */
sealed interface HostControlMessage {
    data class Welcome(
        val sessionId: String,
        val display: Int,
        val codec: String,
        val width: Int,
        val height: Int,
        val fps: Int,
        val permissions: List<String>,
    ) : HostControlMessage

    data class Reject(val code: String, val message: String) : HostControlMessage
    data class PermissionsUpdated(val permissions: List<String>) : HostControlMessage
    data class HostCapabilities(
        val virtualDisplayDetected: Boolean,
        val gamepadDriverDetected: Boolean,
        val gamepadDriverName: String?,
        val gamepadInjectionSupported: Boolean,
    ) : HostControlMessage

    data class CursorShape(
        val visible: Boolean,
        val shapeHash: Long,
        val width: Int,
        val height: Int,
        val hotspotX: Int,
        val hotspotY: Int,
        val hasBitmap: Boolean,
    ) : HostControlMessage

    data class Ping(val seq: Long, val sentMs: Long) : HostControlMessage
    data class Pong(val seq: Long, val sentMs: Long) : HostControlMessage
    data class Stop(val reason: String) : HostControlMessage
    data class RequestKeyframe(val reason: String?) : HostControlMessage
    data class StreamConfigApplied(
        val width: Int,
        val height: Int,
        val fps: Int,
        val bitrateBps: Int,
        val pixelFormat: String,
        val transport: String,
    ) : HostControlMessage

    data class Unknown(val type: String) : HostControlMessage
}

/** 远程桌面控制协议 JSON 编解码（与 `session.rs::ControlMsg` 保持蛇形字段）。 */
object RemoteProtocol {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun encodeHello(target: RemoteDesktopTarget, viewerName: String = "mobihop-android"): String =
        buildJsonObject {
            put("type", "hello")
            put("protocol", 1)
            put("token", target.token.orEmpty())
            target.password?.let { put("password", it) }
            target.username?.let { put("username", it) }
            target.authMode?.let { put("auth_mode", it) }
            put("watch_only", target.watchOnly)
            put("viewer_name", viewerName)
            putJsonObject("capabilities") {
                put("version", 2)
                putJsonArray("codecs") {
                    add(buildJsonObject {
                        put("codec", "h264")
                        put("profile", "high")
                        put("level", "5.2")
                        putJsonArray("pixel_formats") { add(JsonPrimitive("nv12")) }
                        put("max_width", 1920)
                        put("max_height", 1080)
                        put("max_fps", 60)
                        put("hardware_verified", true)
                        put("sample_decoded", true)
                        put("license_ok", true)
                        put("bandwidth_saving_pct", 0)
                    })
                }
                put("max_payload_bytes", 8 * 1024 * 1024)
                putJsonArray("transport_modes") { add(JsonPrimitive("uni_stream")) }
                put("generation", 1)
                put("client_cursor", true)
            }
        }.toString()

    fun encodeRequestKeyframe(): String = """{"type":"request_keyframe"}"""
    fun encodeProbeCapabilities(): String = """{"type":"probe_capabilities"}"""

    fun encodePing(seq: Long, sentMs: Long): String = buildJsonObject {
        put("type", "ping")
        put("seq", seq)
        put("sent_ms", sentMs)
    }.toString()

    fun encodePong(seq: Long, sentMs: Long): String = buildJsonObject {
        put("type", "pong")
        put("seq", seq)
        put("sent_ms", sentMs)
    }.toString()

    fun encodeSwitchDisplay(index: Int): String = buildJsonObject {
        put("type", "switch_display")
        put("index", index)
    }.toString()

    fun parseControl(raw: String): HostControlMessage {
        val obj = json.parseToJsonElement(raw).jsonObject
        val type = obj["type"]?.jsonPrimitive?.content.orEmpty()
        return when (type) {
            "welcome" -> HostControlMessage.Welcome(
                sessionId = obj["session_id"]?.jsonPrimitive?.content.orEmpty(),
                display = obj["display"]?.jsonPrimitive?.intOrNull ?: 0,
                codec = obj["codec"]?.jsonPrimitive?.content.orEmpty().ifEmpty { "h264" },
                width = obj["width"]?.jsonPrimitive?.intOrNull ?: 1280,
                height = obj["height"]?.jsonPrimitive?.intOrNull ?: 720,
                fps = obj["fps"]?.jsonPrimitive?.intOrNull ?: 30,
                permissions = obj.stringList("permissions"),
            )
            "reject" -> HostControlMessage.Reject(
                code = obj["code"]?.jsonPrimitive?.content.orEmpty(),
                message = obj["message"]?.jsonPrimitive?.content.orEmpty(),
            )
            "permissions_updated" -> HostControlMessage.PermissionsUpdated(
                permissions = obj.stringList("permissions"),
            )
            "host_capabilities" -> {
                val caps = obj["capabilities"] as? JsonObject ?: JsonObject(emptyMap())
                HostControlMessage.HostCapabilities(
                    virtualDisplayDetected = caps["virtual_display_detected"]?.jsonPrimitive?.booleanOrNull == true,
                    gamepadDriverDetected = caps["gamepad_driver_detected"]?.jsonPrimitive?.booleanOrNull == true,
                    gamepadDriverName = caps["gamepad_driver_name"]?.let { el ->
                        (el as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content
                    },
                    gamepadInjectionSupported = caps["gamepad_injection_supported"]?.jsonPrimitive?.booleanOrNull == true,
                )
            }
            "cursor_shape" -> HostControlMessage.CursorShape(
                visible = obj["visible"]?.jsonPrimitive?.booleanOrNull ?: true,
                shapeHash = obj["shape_hash"]?.jsonPrimitive?.longOrNull ?: 0L,
                width = obj["width"]?.jsonPrimitive?.intOrNull ?: 0,
                height = obj["height"]?.jsonPrimitive?.intOrNull ?: 0,
                hotspotX = obj["hotspot_x"]?.jsonPrimitive?.intOrNull ?: 0,
                hotspotY = obj["hotspot_y"]?.jsonPrimitive?.intOrNull ?: 0,
                hasBitmap = obj.containsKey("rgba_b64") && obj["rgba_b64"] !is JsonNull,
            )
            "ping" -> HostControlMessage.Ping(
                seq = obj["seq"]?.jsonPrimitive?.longOrNull ?: 0L,
                sentMs = obj["sent_ms"]?.jsonPrimitive?.longOrNull ?: 0L,
            )
            "pong" -> HostControlMessage.Pong(
                seq = obj["seq"]?.jsonPrimitive?.longOrNull ?: 0L,
                sentMs = obj["sent_ms"]?.jsonPrimitive?.longOrNull ?: 0L,
            )
            "stop" -> HostControlMessage.Stop(
                reason = obj["reason"]?.jsonPrimitive?.content.orEmpty(),
            )
            "request_keyframe" -> HostControlMessage.RequestKeyframe(
                reason = obj["reason"]?.jsonPrimitive?.content,
            )
            "stream_config_applied" -> HostControlMessage.StreamConfigApplied(
                width = obj["max_width"]?.jsonPrimitive?.intOrNull ?: 0,
                height = obj["max_height"]?.jsonPrimitive?.intOrNull ?: 0,
                fps = obj["fps"]?.jsonPrimitive?.intOrNull ?: 0,
                bitrateBps = obj["bitrate_bps"]?.jsonPrimitive?.intOrNull ?: 0,
                pixelFormat = obj["pixel_format"]?.jsonPrimitive?.content.orEmpty(),
                transport = obj["transport"]?.jsonPrimitive?.content.orEmpty(),
            )
            else -> HostControlMessage.Unknown(type)
        }
    }

    private fun JsonObject.stringList(key: String): List<String> =
        (this[key] as? JsonArray)?.mapNotNull {
            runCatching { it.jsonPrimitive.content }.getOrNull()
        }.orEmpty()
}

/** TCP/TLS 复用帧格式（与 `transport.rs` 的 `CHAN_*` / `WireVideoFrame` 一致）。 */
object WireFraming {
    const val CHAN_CONTROL: Int = 1
    const val CHAN_VIDEO: Int = 2
    const val MAX_CONTROL_BYTES: Int = 256 * 1024
    const val MAX_VIDEO_BYTES: Int = 4 * 1024 * 1024
    const val VIDEO_HEADER_LEN: Int = 13

    data class VideoHeader(val keyframe: Boolean, val frameId: Long, val ptsUs: Long)

    data class WireVideoFrame(val keyframe: Boolean, val frameId: Long, val ptsUs: Long, val data: ByteArray)

    fun encodeControlFrame(json: String): ByteArray {
        val body = json.toByteArray(Charsets.UTF_8)
        require(body.size <= MAX_CONTROL_BYTES) { "control message too large" }
        val out = ByteArray(5 + body.size)
        out[0] = CHAN_CONTROL.toByte()
        putU32(out, 1, body.size.toLong())
        System.arraycopy(body, 0, out, 5, body.size)
        return out
    }

    fun parseVideoHeader(header: ByteArray): VideoHeader {
        require(header.size >= VIDEO_HEADER_LEN) { "video header too short" }
        val frameId = u32(header, 1)
        var ptsUs = 0L
        for (i in 0 until 8) {
            ptsUs = (ptsUs shl 8) or (header[5 + i].toLong() and 0xFFL)
        }
        return VideoHeader(
            keyframe = (header[0].toInt() and 1) != 0,
            frameId = frameId,
            ptsUs = ptsUs,
        )
    }

    fun encodeVideoPacket(header: VideoHeader, data: ByteArray): ByteArray {
        val payloadLen = VIDEO_HEADER_LEN + data.size
        val out = ByteArray(5 + payloadLen)
        out[0] = CHAN_VIDEO.toByte()
        putU32(out, 1, payloadLen.toLong())
        out[5] = if (header.keyframe) 1 else 0
        putU32(out, 6, header.frameId)
        val pts = header.ptsUs
        for (i in 0 until 8) out[10 + i] = ((pts ushr ((7 - i) * 8)) and 0xFF).toByte()
        System.arraycopy(data, 0, out, 18, data.size)
        return out
    }

    fun u32(bytes: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 4) v = (v shl 8) or (bytes[offset + i].toLong() and 0xFFL)
        return v
    }

    fun putU32(target: ByteArray, offset: Int, value: Long) {
        target[offset] = ((value ushr 24) and 0xFF).toByte()
        target[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        target[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        target[offset + 3] = (value and 0xFF).toByte()
    }
}

/** 从 Annex-B 码流中提取 SPS/PPS，供 MediaCodec 配置使用。 */
object AnnexB {
    const val NAL_SPS = 7
    const val NAL_PPS = 8
    const val NAL_IDR = 5

    /** 返回每个 NAL 的（类型, 含起始码的完整字节）列表。 */
    fun splitNals(data: ByteArray): List<Pair<Int, ByteArray>> {
        val starts = ArrayList<Int>()
        val prefixLens = ArrayList<Int>()
        var i = 0
        while (i + 3 < data.size) {
            if (data[i] == 0.toByte() && data[i + 1] == 0.toByte()) {
                if (data[i + 2] == 1.toByte()) {
                    starts += i
                    prefixLens += 3
                    i += 3
                    continue
                }
                if (i + 4 < data.size && data[i + 2] == 0.toByte() && data[i + 3] == 1.toByte()) {
                    starts += i
                    prefixLens += 4
                    i += 4
                    continue
                }
            }
            i++
        }
        if (starts.isEmpty()) return emptyList()
        val out = ArrayList<Pair<Int, ByteArray>>(starts.size)
        for (idx in starts.indices) {
            val start = starts[idx]
            val prefix = prefixLens[idx]
            val end = if (idx + 1 < starts.size) starts[idx + 1] else data.size
            if (start + prefix >= end) continue
            val nalType = data[start + prefix].toInt() and 0x1F
            out += nalType to data.copyOfRange(start, end)
        }
        return out
    }

    fun findNal(data: ByteArray, nalType: Int): ByteArray? =
        splitNals(data).firstOrNull { it.first == nalType }?.second

    fun isKeyframe(data: ByteArray): Boolean = splitNals(data).any { it.first == NAL_IDR }
}