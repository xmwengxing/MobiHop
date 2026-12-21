package com.mobihop.android.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

@Serializable
data class NativeVersion(
    val version: String,
    val abi: String,
    val os: String,
)

@Serializable
data class NativeEndpoint(
    val handle: Long,
    @SerialName("node_id") val nodeId: String,
    @SerialName("api_addr") val apiAddr: String,
    @SerialName("udp_addr") val udpAddr: String? = null,
    val token: String,
    @SerialName("tun_attached") val tunAttached: Boolean = false,
) {
    val baseUrl: String
        get() = "http://$apiAddr"
}

@Serializable
data class PlatformInterfaceFact(
    val name: String,
    val up: Boolean = true,
    val addresses: List<String> = emptyList(),
)

@Serializable
data class PlatformFactsPayload(
    val interfaces: List<PlatformInterfaceFact> = emptyList(),
) {
    fun toJsonString(): String = json.encodeToString(this)

    companion object {
        private val json = Json { encodeDefaults = true }
    }
}

@Serializable
data class NativePlatformUpdate(
    val interfaces: Int = 0,
    val subnets: Int = 0,
)

/**
 * `libmhop_android.so` 的薄 JNI 绑定与类型安全封装。
 *
 * 注意：包名与类名 (`com.mobihop.android.core.NativeCore`) 以及 `native*` 方法签名
 * 必须与 `crates/mhop-android/src/lib.rs` 的 `Java_com_mobihop_android_core_NativeCore_*`
 * 保持逐字一致。
 */
object NativeCore {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    var loadError: String? = null
        private set

    init {
        ensureLoaded()
    }

    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return try {
            System.loadLibrary("mhop_android")
            loaded = true
            loadError = null
            true
        } catch (t: Throwable) {
            loadError = t.message ?: t::class.java.simpleName
            false
        }
    }

    fun version(): Result<NativeVersion> = callNative {
        parseVersion(nativeVersion())
    }

    fun startNode(
        dataDir: String,
        legacyDir: String? = null,
        facts: PlatformFactsPayload? = null,
        vpnService: Any? = null,
    ): Result<NativeEndpoint> = callNative {
        val raw = nativeStartNode(dataDir, legacyDir, facts?.toJsonString(), vpnService)
        parseEndpoint(raw)
    }

    fun controlEndpoint(handle: Long): Result<NativeEndpoint> = callNative {
        parseEndpoint(nativeControlEndpoint(handle))
    }

    fun attachTun(
        handle: Long,
        fd: Int,
        name: String? = "tun0",
        mtu: Int = 1384,
    ): Result<Unit> = callNative {
        parseOk(nativeAttachTun(handle, fd, name, mtu))
        Unit
    }

    fun detachTun(handle: Long): Result<Unit> = callNative {
        parseOk(nativeDetachTun(handle))
        Unit
    }

    fun updatePlatformFacts(
        handle: Long,
        facts: PlatformFactsPayload,
    ): Result<NativePlatformUpdate> = callNative {
        parsePlatformUpdate(nativeUpdatePlatformFacts(handle, facts.toJsonString()))
    }

    fun stopNode(handle: Long): Result<Unit> = callNative {
        parseOk(nativeStopNode(handle))
        Unit
    }

    private inline fun <T> callNative(block: () -> T): Result<T> {
        if (!ensureLoaded()) {
            return Result.failure(IllegalStateException("原生库加载失败：${loadError ?: "未知原因"}"))
        }
        return runCatching { block() }
    }

    internal fun parseOk(raw: String): JsonObject {
        val obj = json.parseToJsonElement(raw).jsonObject
        val ok = obj["ok"]?.jsonPrimitive?.booleanOrNull == true
        if (!ok) {
            val err = obj["error"]?.jsonPrimitive?.contentOrNull ?: "原生层返回失败"
            throw IllegalStateException(err)
        }
        return obj
    }

    internal fun parseVersion(raw: String): NativeVersion {
        val obj = parseOk(raw)
        return NativeVersion(
            version = obj["version"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            abi = obj["abi"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            os = obj["os"]?.jsonPrimitive?.contentOrNull.orEmpty(),
        )
    }

    internal fun parseEndpoint(raw: String): NativeEndpoint {
        val obj = parseOk(raw)
        val handle = obj["handle"]?.jsonPrimitive?.longOrNull
            ?: throw IllegalStateException("原生返回缺少 handle")
        val nodeId = obj["node_id"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalStateException("原生返回缺少 node_id")
        val apiAddr = obj["api_addr"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalStateException("原生返回缺少 api_addr")
        val token = obj["token"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalStateException("原生返回缺少 token")
        return NativeEndpoint(
            handle = handle,
            nodeId = nodeId,
            apiAddr = apiAddr,
            udpAddr = obj["udp_addr"]?.jsonPrimitive?.contentOrNull,
            token = token,
            tunAttached = obj["tun_attached"]?.jsonPrimitive?.booleanOrNull ?: false,
        )
    }

    internal fun parsePlatformUpdate(raw: String): NativePlatformUpdate {
        val obj = parseOk(raw)
        return NativePlatformUpdate(
            interfaces = obj["interfaces"]?.jsonPrimitive?.intOrNull ?: 0,
            subnets = obj["subnets"]?.jsonPrimitive?.intOrNull ?: 0,
        )
    }

    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeStartNode(
        dataDir: String,
        legacyDir: String?,
        factsJson: String?,
        vpnService: Any?,
    ): String

    @JvmStatic
    external fun nativeControlEndpoint(handle: Long): String

    @JvmStatic
    external fun nativeAttachTun(
        handle: Long,
        fd: Int,
        name: String?,
        mtu: Int,
    ): String

    @JvmStatic
    external fun nativeDetachTun(handle: Long): String

    @JvmStatic
    external fun nativeUpdatePlatformFacts(
        handle: Long,
        factsJson: String,
    ): String

    @JvmStatic
    external fun nativeStopNode(handle: Long): String
}
