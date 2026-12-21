package com.mobihop.android.ui

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.PowerManager
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mobihop.android.api.ControlClient
import com.mobihop.android.api.DiagBundleResult
import com.mobihop.android.api.DoctorReport
import com.mobihop.android.api.EventEntry
import com.mobihop.android.api.NetworkProfile
import com.mobihop.android.api.NetworkProfileCatalog
import com.mobihop.android.api.NetworkProfileCreateRequest
import com.mobihop.android.api.NetworkSpec
import com.mobihop.android.api.NodeConfigSnapshot
import com.mobihop.android.api.NodeJoinRequest
import com.mobihop.android.api.NodeJoinResult
import com.mobihop.android.api.NodeLifecyclePhase
import com.mobihop.android.api.NodeLifecycleReducer
import com.mobihop.android.api.NodeRuntimeStatus
import com.mobihop.android.api.NodeStateInput
import com.mobihop.android.api.PeerInfo
import com.mobihop.android.api.RouteEntry
import com.mobihop.android.api.StatusSnapshot
import com.mobihop.android.core.NativeCore
import com.mobihop.android.core.NativeEndpoint
import com.mobihop.android.core.NativeVersion
import com.mobihop.android.vpn.NodeVpnService
import com.mobihop.android.vpn.ServiceRuntimeSnapshot
import com.mobihop.android.vpn.SplitTunnelStore
import com.mobihop.android.vpn.TunRoutingPlan
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** 诊断包文件名清洗：阻止路径分隔/`..`/隐藏文件，异常输入回退到固定文件名。 */
internal fun sanitizeDiagnosticsFileName(raw: String): String {
    val baseName = raw.trim().substringAfterLast('/').substringAfterLast('\\')
    val cleaned = baseName
        .replace(Regex("[^a-zA-Z0-9._-]"), "_")
        .trimStart('.')
        .take(128)
    return if (cleaned.isEmpty() || cleaned.all { it == '.' || it == '_' }) {
        "mobihop-diag.tar"
    } else {
        cleaned
    }
}

data class NodeUiState(
    val nativeVersion: NativeVersion? = null,
    val nativeLoadError: String? = null,
    val serviceBound: Boolean = false,
    val serviceSnapshot: ServiceRuntimeSnapshot = ServiceRuntimeSnapshot(),
    val status: StatusSnapshot? = null,
    val peers: List<PeerInfo> = emptyList(),
    val routes: List<RouteEntry> = emptyList(),
    val events: List<EventEntry> = emptyList(),
    val config: NodeConfigSnapshot? = null,
    val runtime: NodeRuntimeStatus? = null,
    val catalog: NetworkProfileCatalog? = null,
    val doctor: DoctorReport? = null,
    val busyAction: Boolean = false,
    val actionError: String? = null,
    val actionBanner: String? = null,
    val pendingDeepLink: String? = null,
    val lastCreatedSpec: NetworkSpec? = null,
    val disallowedPackages: Set<String> = emptySet(),
    val isIgnoringBatteryOptimizations: Boolean? = null,
) {
    val endpoint: NativeEndpoint?
        get() = serviceSnapshot.endpoint

    val phase: NodeLifecyclePhase
        get() = NodeLifecycleReducer.derive(
            NodeStateInput(
                serviceRunning = serviceSnapshot.foregroundActive || serviceSnapshot.tunAttached,
                starting = serviceSnapshot.starting,
                tunAttached = serviceSnapshot.tunAttached,
                lastError = serviceSnapshot.lastError ?: nativeLoadError,
                config = config,
                runtime = runtime,
                status = status,
                catalog = catalog,
            ),
        )

    val activeNetworkName: String?
        get() = config?.networkName?.takeIf { it.isNotBlank() }
            ?: status?.networkName?.takeIf { it.isNotBlank() }

    val nextActionHint: String
        get() = NodeLifecycleReducer.nextActionHint(phase, activeNetworkName)

    fun buildDiagnosticsText(): String = buildString {
        appendLine("phase=$phase")
        appendLine("nodeId=${endpoint?.nodeId ?: status?.nodeId ?: "-"}")
        appendLine("network=${activeNetworkName ?: "-"}")
        appendLine("apiAddr=${endpoint?.apiAddr ?: "-"}")
        appendLine("udpAddr=${endpoint?.udpAddr ?: "-"}")
        appendLine("tunAttached=${serviceSnapshot.tunAttached}")
        appendLine("activeCidr=${serviceSnapshot.activeCidr ?: config?.virtualIpv4 ?: "-"}")
        appendLine("runtime=${runtime?.state ?: "-"} enabled=${runtime?.enabled ?: false}")
        appendLine("pathTier=${status?.pathTier ?: "-"} links=${status?.linkCount ?: 0}")
        if (!serviceSnapshot.lastError.isNullOrBlank()) {
            appendLine("serviceError=${serviceSnapshot.lastError}")
        }
    }.trim()
}

class NodeController(application: Application) : AndroidViewModel(application) {
    private val _uiState = MutableStateFlow(NodeUiState())
    val uiState: StateFlow<NodeUiState> = _uiState.asStateFlow()

    private var service: NodeVpnService? = null
    private var bound = false
    private var serviceSnapshotJob: Job? = null
    private var pollJob: Job? = null
    private val splitTunnelStore = SplitTunnelStore(application)

    @Volatile
    private var cachedEndpointKey: String? = null

    @Volatile
    private var cachedClient: ControlClient? = null

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val local = binder as? NodeVpnService.LocalBinder ?: return
            val vpnService = local.service()
            service = vpnService
            vpnService.requestStartControlOnly()
            _uiState.update { it.copy(serviceBound = true) }

            serviceSnapshotJob?.cancel()
            serviceSnapshotJob = viewModelScope.launch {
                var lastApiAddr: String? = null
                vpnService.snapshot.collect { snap ->
                    _uiState.update { it.copy(serviceSnapshot = snap) }
                    if (snap.endpoint != null) {
                        ensurePolling()
                        if (snap.endpoint.apiAddr != lastApiAddr) {
                            lastApiAddr = snap.endpoint.apiAddr
                            // 不阻塞 snapshot 收集：网络刷新较慢时仍要及时反映服务启动/停止状态。
                            viewModelScope.launch { refreshOnce(includeSlow = true) }
                        }
                    } else {
                        lastApiAddr = null
                    }
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            serviceSnapshotJob?.cancel()
            pollJob?.cancel()
            pollJob = null
            _uiState.update {
                it.copy(
                    serviceBound = false,
                    serviceSnapshot = ServiceRuntimeSnapshot(lastError = "VPN 服务连接已断开，请重试"),
                )
            }
        }
    }

    init {
        val verResult = NativeCore.version()
        _uiState.update {
            it.copy(
                nativeVersion = verResult.getOrNull(),
                nativeLoadError = if (verResult.isFailure) {
                    NativeCore.loadError ?: verResult.exceptionOrNull()?.message
                } else {
                    null
                },
                disallowedPackages = splitTunnelStore.getDisallowedPackages(),
                isIgnoringBatteryOptimizations = readIgnoringBatteryOptimizations(),
            )
        }
        bindNodeService()
    }

    private fun readIgnoringBatteryOptimizations(): Boolean? {
        val ctx = getApplication<Application>()
        val pm = ctx.getSystemService(PowerManager::class.java) ?: return null
        return runCatching { pm.isIgnoringBatteryOptimizations(ctx.packageName) }.getOrNull()
    }

    fun refreshBatteryOptimizationState() {
        val ignoring = readIgnoringBatteryOptimizations()
        _uiState.update { it.copy(isIgnoringBatteryOptimizations = ignoring) }
    }

    fun toggleDisallowedPackage(packageName: String) {
        val updated = splitTunnelStore.togglePackage(packageName)
        _uiState.update { it.copy(disallowedPackages = updated) }
        val snap = _uiState.value
        val cfg = snap.config
        if (snap.serviceSnapshot.tunAttached && cfg != null) {
            val plan = TunRoutingPlan.build(cfg, snap.routes, updated)
            service?.requestRebuildTunIfSignatureChanged(plan.signature)
        }
    }

    private fun bindNodeService() {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, NodeVpnService::class.java)
        bound = ctx.bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    private fun ensurePolling() {
        if (pollJob?.isActive == true) return
        pollJob = viewModelScope.launch {
            var tick = 0
            while (isActive) {
                // 档案/路由/事件等慢资源每 3 个周期（6 秒）刷新一次，状态/对端/配置/运行时保持 2 秒。
                refreshOnce(includeSlow = tick % 3 == 0)
                tick++
                delay(2_000L)
            }
        }
    }

    fun refreshNow() {
        viewModelScope.launch {
            refreshOnce(includeSlow = true)
        }
    }

    private suspend fun refreshOnce(includeSlow: Boolean) {
        val client = currentClient() ?: return
        val statusRes = runCatching { client.getStatus() }
        val peersRes = runCatching { client.getPeers() }
        val configRes = runCatching { client.getConfig() }
        val runtimeRes = runCatching { client.getRuntime() }
        val catalogRes = if (includeSlow) runCatching { client.getProfiles() } else null
        val routesRes = if (includeSlow) runCatching { client.getRoutes() } else null
        val eventsRes = if (includeSlow) runCatching { client.getEvents(100) } else null

        val updatedSnapshotRoutes = routesRes?.getOrNull() ?: _uiState.value.routes
        val updatedConfig = configRes.getOrNull() ?: _uiState.value.config
        val disallowed = splitTunnelStore.getDisallowedPackages()
        val batteryIgnoring = readIgnoringBatteryOptimizations()

        _uiState.update { prev ->
            prev.copy(
                status = statusRes.getOrNull() ?: prev.status,
                peers = peersRes.getOrNull() ?: prev.peers,
                config = configRes.getOrNull() ?: prev.config,
                runtime = runtimeRes.getOrNull() ?: prev.runtime,
                catalog = catalogRes?.getOrNull() ?: prev.catalog,
                routes = routesRes?.getOrNull() ?: prev.routes,
                events = eventsRes?.getOrNull()?.events ?: prev.events,
                disallowedPackages = disallowed,
                isIgnoringBatteryOptimizations = batteryIgnoring ?: prev.isIgnoringBatteryOptimizations,
            )
        }

        val serviceSnap = _uiState.value.serviceSnapshot
        if (serviceSnap.tunAttached && updatedConfig != null) {
            val plan = TunRoutingPlan.build(updatedConfig, updatedSnapshotRoutes, disallowed)
            if (serviceSnap.routingSignature != null && serviceSnap.routingSignature != plan.signature) {
                service?.requestRebuildTunIfSignatureChanged(plan.signature)
            }
        }
    }

    fun currentClient(): ControlClient? {
        val ep = _uiState.value.endpoint ?: return null
        val key = "${ep.baseUrl}|${ep.token}"
        val existing = cachedClient
        if (existing != null && cachedEndpointKey == key) {
            return existing
        }
        val created = ControlClient(ep.baseUrl, ep.token)
        cachedEndpointKey = key
        cachedClient = created
        return created
    }

    fun startTunAfterVpnPermission() {
        service?.clearError()
        _uiState.update { it.copy(actionError = null) }
        val ctx = getApplication<Application>()
        ContextCompat.startForegroundService(ctx, NodeVpnService.startTunIntent(ctx))
    }

    fun stopTun() {
        _uiState.update { it.copy(actionError = null) }
        val svc = service
        if (svc != null) {
            svc.requestStopTun()
        } else {
            val ctx = getApplication<Application>()
            ctx.startService(NodeVpnService.stopTunIntent(ctx))
        }
    }

    fun createNetwork(spec: NetworkSpec, displayName: String? = null, onSuccess: (NetworkProfile) -> Unit = {}) {
        viewModelScope.launch {
            val client = currentClient()
            if (client == null) {
                _uiState.update { it.copy(actionError = "节点控制服务尚未就绪，请稍候重试") }
                return@launch
            }
            _uiState.update { it.copy(busyAction = true, actionError = null, actionBanner = null) }
            val result = runCatching {
                val created = client.createProfile(
                    NetworkProfileCreateRequest(
                        name = displayName?.takeIf { it.isNotBlank() } ?: spec.networkName,
                        scenario = "default",
                        icon = "phone",
                        networkName = spec.networkName,
                        psk = spec.psk,
                        virtualIpv4 = spec.virtualIpv4Cidr,
                        listenPort = spec.listenPort,
                        confirm = true,
                    ),
                )
                val activated = client.activateProfile(created.id)
                created to activated.apply.requiresRestart
            }
            result.onSuccess { (profile, requiresRestart) ->
                val wasTunAttached = _uiState.value.serviceSnapshot.tunAttached
                if (requiresRestart) {
                    service?.requestRestartNode(reattachTun = wasTunAttached)
                } else if (wasTunAttached) {
                    service?.requestRebuildTun()
                } else {
                    refreshOnce(includeSlow = true)
                }
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionBanner = "已创建并激活网络「${profile.networkName}」",
                        lastCreatedSpec = spec,
                    )
                }
                onSuccess(profile)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionError = err.message ?: "创建网络失败",
                    )
                }
            }
        }
    }

    fun joinNetwork(link: String, virtualIpv4: String? = null, onSuccess: (NodeJoinResult) -> Unit = {}) {
        viewModelScope.launch {
            val client = currentClient()
            if (client == null) {
                _uiState.update { it.copy(actionError = "节点控制服务尚未就绪，请稍候重试") }
                return@launch
            }
            _uiState.update { it.copy(busyAction = true, actionError = null, actionBanner = null) }
            val result = runCatching {
                client.joinNetwork(
                    NodeJoinRequest(
                        link = link.trim(),
                        confirm = true,
                        virtualIpv4 = virtualIpv4?.takeIf { it.isNotBlank() },
                    ),
                )
            }
            result.onSuccess { joined ->
                val wasTunAttached = _uiState.value.serviceSnapshot.tunAttached
                if (joined.apply.requiresRestart) {
                    service?.requestRestartNode(reattachTun = wasTunAttached)
                } else if (wasTunAttached) {
                    service?.requestRebuildTun()
                } else {
                    refreshOnce(includeSlow = true)
                }
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionBanner = "已加入网络「${joined.networkName}」",
                        pendingDeepLink = null,
                    )
                }
                onSuccess(joined)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionError = err.message ?: "加入网络失败",
                    )
                }
            }
        }
    }

    fun activateProfile(profile: NetworkProfile) {
        viewModelScope.launch {
            val client = currentClient() ?: return@launch
            _uiState.update { it.copy(busyAction = true, actionError = null, actionBanner = null) }
            val result = runCatching {
                client.activateProfile(profile.id, _uiState.value.config?.revision)
            }
            result.onSuccess { res ->
                val wasTunAttached = _uiState.value.serviceSnapshot.tunAttached
                if (res.apply.requiresRestart) {
                    service?.requestRestartNode(reattachTun = wasTunAttached)
                } else if (wasTunAttached) {
                    service?.requestRebuildTun()
                } else {
                    refreshOnce(includeSlow = true)
                }
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionBanner = res.apply.note.ifBlank { "已切换至「${profile.name}」" },
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busyAction = false,
                        actionError = err.message ?: "切换网络档案失败",
                    )
                }
            }
        }
    }

    fun deleteProfile(profile: NetworkProfile) {
        viewModelScope.launch {
            val client = currentClient() ?: return@launch
            _uiState.update { it.copy(busyAction = true, actionError = null) }
            runCatching { client.deleteProfile(profile.id) }
                .onSuccess {
                    refreshOnce(includeSlow = true)
                    _uiState.update {
                        it.copy(busyAction = false, actionBanner = "已删除档案「${profile.name}」")
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(busyAction = false, actionError = err.message ?: "删除档案失败")
                    }
                }
        }
    }

    fun runDoctor() {
        viewModelScope.launch {
            val client = currentClient() ?: return@launch
            _uiState.update { it.copy(busyAction = true, actionError = null) }
            runCatching { client.runDoctor() }
                .onSuccess { report ->
                    _uiState.update { it.copy(busyAction = false, doctor = report) }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(busyAction = false, actionError = err.message ?: "执行体检失败")
                    }
                }
        }
    }

    fun loadLatestDoctor() {
        viewModelScope.launch {
            val client = currentClient() ?: return@launch
            runCatching { client.getLatestDoctor() }
                .onSuccess { report ->
                    if (report != null) {
                        _uiState.update { it.copy(doctor = report) }
                    }
                }
        }
    }

    suspend fun exportDiagnostics(): Result<DiagBundleResult> {
        val client = currentClient()
            ?: return Result.failure(IllegalStateException("控制面尚未就绪"))
        return runCatching { client.exportDiagnostics() }
    }

    suspend fun exportDiagnosticsFile(): Result<java.io.File> {
        val bundle = exportDiagnostics().getOrElse { return Result.failure(it) }
        return runCatching {
            val dir = java.io.File(getApplication<Application>().cacheDir, "diag").apply { mkdirs() }
            val file = java.io.File(dir, sanitizeDiagnosticsFileName(bundle.fileName))
            file.writeBytes(bundle.bytes)
            file
        }
    }

    fun setPendingDeepLink(uri: String?) {
        val trimmed = uri?.trim().orEmpty()
        if (trimmed.startsWith("mobihop://join/")) {
            _uiState.update { it.copy(pendingDeepLink = trimmed) }
        }
    }

    fun clearPendingDeepLink() {
        _uiState.update { it.copy(pendingDeepLink = null) }
    }

    fun showBanner(message: String) {
        _uiState.update { it.copy(actionBanner = message, actionError = null) }
    }

    fun showError(message: String) {
        _uiState.update { it.copy(actionError = message) }
    }

    fun clearActionMessages() {
        service?.clearError()
        _uiState.update { it.copy(actionError = null, actionBanner = null) }
    }

    override fun onCleared() {
        pollJob?.cancel()
        serviceSnapshotJob?.cancel()
        if (bound) {
            runCatching { getApplication<Application>().unbindService(connection) }
            bound = false
        }
        super.onCleared()
    }
}
