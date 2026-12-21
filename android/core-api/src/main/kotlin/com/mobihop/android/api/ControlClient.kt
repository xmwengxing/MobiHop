package com.mobihop.android.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

/** 对路径段做 UTF-8 百分号编码（RFC 3986 unreserved 字符原样保留），避免档案 id 中的 `/`、`?` 破坏路由。 */
internal fun encodePathSegment(raw: String): String {
    val hex = "0123456789ABCDEF"
    val out = StringBuilder(raw.length)
    for (byte in raw.toByteArray(Charsets.UTF_8)) {
        val value = byte.toInt() and 0xff
        val ch = value.toChar()
        if (ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' || ch == '.' || ch == '_' || ch == '~') {
            out.append(ch)
        } else {
            out.append('%').append(hex[value shr 4]).append(hex[value and 0x0f])
        }
    }
    return out.toString()
}

/**
 * 与嵌入式 `mhop-rpc` 回环控制面通信的客户端。
 *
 * 所有请求统一携带 `Authorization: Bearer <token>`，并与桌面/WebUI 共享同一组 REST 契约。
 */
class ControlClient(
    private val baseUrl: String,
    private val token: String,
    private val httpClient: OkHttpClient = defaultHttpClient(),
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    suspend fun getStatus(): StatusSnapshot = get("/api/v1/status") {
        json.decodeFromString<StatusSnapshot>(it)
    }

    suspend fun getPeers(): List<PeerInfo> = get("/api/v1/peers") {
        json.decodeFromString<PeersResponse>(it).peers
    }

    suspend fun getRoutes(): List<RouteEntry> = get("/api/v1/routes") {
        json.decodeFromString<RoutesResponse>(it).routes
    }

    suspend fun getEvents(limit: Int = 100): EventsResponse =
        get("/api/v1/events?limit=$limit") {
            json.decodeFromString<EventsResponse>(it)
        }

    suspend fun getConfig(): NodeConfigSnapshot = get("/api/v1/node/config") {
        json.decodeFromString<NodeConfigSnapshot>(it)
    }

    suspend fun getRuntime(): NodeRuntimeStatus = get("/api/v1/node/runtime") {
        json.decodeFromString<NodeRuntimeStatus>(it)
    }

    suspend fun postRuntime(action: String): NodeRuntimeStatus =
        postJson("/api/v1/node/runtime", NodeRuntimeRequest(action = action, confirm = true)) {
            json.decodeFromString<NodeRuntimeStatus>(it)
        }

    suspend fun getProfiles(): NetworkProfileCatalog = get("/api/v1/node/profiles") {
        json.decodeFromString<NetworkProfileCatalog>(it)
    }

    suspend fun createProfile(request: NetworkProfileCreateRequest): NetworkProfile =
        postJson("/api/v1/node/profiles", request.copy(confirm = true)) {
            json.decodeFromString<NetworkProfile>(it)
        }

    suspend fun activateProfile(
        id: String,
        expectedRevision: String? = null,
    ): NetworkProfileActivateResult =
        postJson(
            "/api/v1/node/profiles/${encodePathSegment(id)}/activate",
            NetworkProfileActivateRequest(confirm = true, expectedRevision = expectedRevision),
        ) {
            json.decodeFromString<NetworkProfileActivateResult>(it)
        }

    suspend fun deleteProfile(id: String) {
        executeRequest(
            requestBuilder("/api/v1/node/profiles/${encodePathSegment(id)}")
                .delete()
                .build(),
        ) { }
    }

    suspend fun joinNetwork(request: NodeJoinRequest): NodeJoinResult =
        postJson("/api/v1/node/join", request.copy(confirm = true)) {
            json.decodeFromString<NodeJoinResult>(it)
        }

    suspend fun getLatestDoctor(): DoctorReport? = withContext(Dispatchers.IO) {
        val req = requestBuilder("/api/v1/doctor/latest").get().build()
        httpClient.newCall(req).execute().use { resp ->
            if (resp.code == 404) return@use null
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw parseApiError(resp.code, raw)
            }
            if (raw.isBlank() || raw.trim() == "null") null else json.decodeFromString<DoctorReport>(raw)
        }
    }

    suspend fun runDoctor(): DoctorReport =
        postJson("/api/v1/doctor/run", emptyMap<String, String>()) {
            json.decodeFromString<DoctorReport>(it)
        }

    suspend fun exportDiagnostics(): DiagBundleResult = withContext(Dispatchers.IO) {
        val body = "{}".toRequestBody(JSON_MEDIA)
        val req = requestBuilder("/api/v1/diag/export").post(body).build()
        httpClient.newCall(req).execute().use { resp ->
            val bytes = resp.body?.bytes() ?: ByteArray(0)
            if (!resp.isSuccessful) {
                throw parseApiError(resp.code, bytes.decodeToString())
            }
            val disposition = resp.header("Content-Disposition").orEmpty()
            val fileName = Regex("filename=\"?([^\";]+)\"?")
                .find(disposition)
                ?.groupValues
                ?.getOrNull(1)
                ?: "mobihop-diag.tar"
            DiagBundleResult(fileName = fileName, bytes = bytes)
        }
    }

    suspend fun getCapabilities(): CapabilitySnapshot = get("/api/v1/capabilities") {
        json.decodeFromString<CapabilitySnapshot>(it)
    }

    suspend fun postStunProbe(): StunProbeSnapshot =
        postJson("/api/v1/stun/probe", emptyMap<String, String>()) {
            json.decodeFromString<StunProbeSnapshot>(it)
        }

    private suspend inline fun <T> get(
        path: String,
        crossinline decode: (String) -> T,
    ): T = executeRequest(requestBuilder(path).get().build(), decode)

    private suspend inline fun <reified Req, T> postJson(
        path: String,
        payload: Req,
        crossinline decode: (String) -> T,
    ): T {
        val encoded = json.encodeToString(payload).toRequestBody(JSON_MEDIA)
        return executeRequest(requestBuilder(path).post(encoded).build(), decode)
    }

    private suspend inline fun <T> executeRequest(
        request: Request,
        crossinline decode: (String) -> T,
    ): T = withContext(Dispatchers.IO) {
        try {
            httpClient.newCall(request).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw parseApiError(resp.code, raw)
                }
                decode(raw)
            }
        } catch (e: ControlApiException) {
            throw e
        } catch (e: IOException) {
            throw ControlApiException(0, "network_error", e.message ?: "无法连接本地控制服务")
        }
    }

    private fun requestBuilder(path: String): Request.Builder {
        val normalizedBase = baseUrl.trimEnd('/')
        val normalizedPath = if (path.startsWith('/')) path else "/$path"
        return Request.Builder()
            .url("$normalizedBase$normalizedPath")
            .header("Authorization", "Bearer $token")
    }

    private fun parseApiError(code: Int, raw: String): ControlApiException {
        val body = runCatching { json.decodeFromString<ApiErrorBody>(raw) }.getOrNull()
        val msg = body?.message?.takeIf { it.isNotBlank() }
            ?: raw.takeIf { it.isNotBlank() }
            ?: "HTTP $code"
        return ControlApiException(
            statusCode = code,
            errorCode = body?.code ?: "http_$code",
            message = msg,
        )
    }

    companion object {
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

        // OkHttpClient 应全局复用（共享连接池/调度器/线程）；每次操作新建客户端会累积空闲线程与连接池。
        private val sharedHttpClient: OkHttpClient by lazy {
            OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)
                .build()
        }

        fun defaultHttpClient(): OkHttpClient = sharedHttpClient
    }
}
