package com.mobihop.android.remotedesktop.session

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.util.Base64

/**
 * 远程桌面协助码解析（`mrd1.<base64url(JSON)>`）。
 * 与 `plugins/remote-desktop/companion/src/session.rs` 的 `Invite` 字段保持一致。
 */
data class RemoteInvite(
    val version: Int,
    val node: String,
    val vip: String,
    val port: Int,
    val token: String,
    val fingerprint: String,
    val permissions: List<String>,
    val expiresAtMs: Long?,
    val ttlSecs: Long,
    val transport: String,
) {
    val allowControl: Boolean get() = permissions.contains("control")
}

/** 解析后的连接目标：邀请码模式带 SPKI pin + 一次性 token；直连模式走 TOFU + 密码。 */
data class RemoteDesktopTarget(
    val host: String,
    val port: Int,
    val transport: String,
    val token: String? = null,
    val password: String? = null,
    val username: String? = null,
    val authMode: String? = null,
    val watchOnly: Boolean = false,
    val pinHex: String? = null,
    val label: String = "",
) {
    /** 用于日志/UI 的安全描述，绝不包含凭据。 */
    fun safeLabel(): String = if (label.isNotBlank()) label else "$host:$port"
}

object InviteCodec {
    private const val PREFIX = "mrd1."
    private val json = Json { ignoreUnknownKeys = true }

    /**
     * @param nowMs 当前 epoch 毫秒，便于单测注入。
     */
    fun decode(raw: String, nowMs: Long = System.currentTimeMillis()): RemoteInvite {
        val text = raw.trim()
        require(text.startsWith(PREFIX)) { "协助码必须以 mrd1. 开头" }
        val body = text.removePrefix(PREFIX)
        require(body.isNotBlank() && body.length <= 8192) { "协助码长度不合法" }
        val bytes = try {
            Base64.getUrlDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("协助码不是合法的 base64url")
        }
        val obj = try {
            json.parseToJsonElement(bytes.toString(Charsets.UTF_8)).jsonObject
        } catch (_: Exception) {
            throw IllegalArgumentException("协助码内容不是合法 JSON")
        }
        val version = obj["v"]?.jsonPrimitive?.intOrNull ?: 0
        require(version == 1) { "不支持的协助码版本: $version" }
        val vip = obj["vip"]?.jsonPrimitive?.content?.trim().orEmpty()
        val port = obj["port"]?.jsonPrimitive?.intOrNull ?: 0
        val token = obj["token"]?.jsonPrimitive?.content.orEmpty()
        val fp = obj["fp"]?.jsonPrimitive?.content.orEmpty()
        val node = obj["node"]?.jsonPrimitive?.content.orEmpty()
        require(vip.isNotEmpty() && port in 1..65535) { "协助码中的地址或端口不合法" }
        require(token.length >= 16) { "协助码缺少有效令牌" }
        require(PinUtil.isValidFingerprint(fp)) { "协助码证书指纹不合法" }
        val expRaw = obj["exp"]?.jsonPrimitive?.content.orEmpty()
        // 服务端「不过期」用 u64::MAX（18446744073709551615），超出 Kotlin Long 范围。
        val expLong = expRaw.toLongOrNull()
        val exp: Long? = when {
            expRaw.isEmpty() -> null
            expLong != null -> expLong
            expRaw.toBigIntegerOrNull() != null -> null // > Long.MAX 视为不过期
            else -> throw IllegalArgumentException("协助码有效期字段不合法")
        }
        require(exp == null || exp > 0L) { "协助码有效期字段不合法" }
        if (exp != null && nowMs >= exp) throw IllegalArgumentException("协助码已过期")
        val perms = (obj["perm"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull {
            runCatching { it.jsonPrimitive.content }.getOrNull()
        }.orEmpty()
        val ttlSecs = obj["ttl_secs"]?.jsonPrimitive?.longOrNull ?: 0L
        val transport = obj["transport"]?.jsonPrimitive?.content?.lowercase().orEmpty()
            .ifEmpty { "quic" }
        return RemoteInvite(
            version = version,
            node = node,
            vip = vip,
            port = port,
            token = token,
            fingerprint = fp,
            permissions = perms,
            expiresAtMs = exp,
            ttlSecs = ttlSecs,
            transport = transport,
        )
    }

    fun toTarget(invite: RemoteInvite): RemoteDesktopTarget = RemoteDesktopTarget(
        host = invite.vip,
        port = invite.port,
        transport = invite.transport,
        token = invite.token,
        password = null,
        username = null,
        authMode = null,
        watchOnly = false,
        pinHex = PinUtil.fingerprintToHex(invite.fingerprint),
        label = invite.vip,
    )
}

object PinUtil {
    fun isValidFingerprint(fp: String): Boolean {
        if (!fp.startsWith("sha256:")) return false
        val hex = fp.removePrefix("sha256:")
        return hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    fun fingerprintToHex(fp: String): String? {
        if (!isValidFingerprint(fp)) return null
        return fp.removePrefix("sha256:").lowercase()
    }

    fun formatFingerprint(hex: String): String = "sha256:${hex.lowercase()}"
}