package com.mobihop.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import com.mobihop.android.MainActivity
import com.mobihop.android.R
import com.mobihop.android.api.ControlClient
import com.mobihop.android.core.NativeCore
import com.mobihop.android.core.NativeEndpoint
import com.mobihop.android.core.PlatformFactsPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

data class ServiceRuntimeSnapshot(
    val endpoint: NativeEndpoint? = null,
    val tunAttached: Boolean = false,
    val starting: Boolean = false,
    val foregroundActive: Boolean = false,
    val lastError: String? = null,
    val activeCidr: String? = null,
    val activeMtu: Int = DEFAULT_MTU,
    val routingSignature: String? = null,
    val exitNodeActive: Boolean = false,
) {
    companion object {
        const val DEFAULT_MTU = 1384
    }
}

/**
 * 托管 MobiHop 原生节点与 Android `VpnService` 数据面。
 *
 * 两段式生命周期：
 * 1. Activity 绑定后即启动 `mobihop-node`（无 TUN，控制 API 监听 `127.0.0.1:<随机>`），
 *    以便在未授 VPN 权限前就能管理档案/入网/查看状态；
 * 2. 收到 `ACTION_START_TUN`（或系统 Always-On VPN 拉起）时转入前台服务，读取
 *    `/api/v1/node/config` 建立 TUN，再调用 `nativeAttachTun` 并启用数据面。
 */
class NodeVpnService : VpnService() {
    inner class LocalBinder : Binder() {
        fun service(): NodeVpnService = this@NodeVpnService
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()

    private val _snapshot = MutableStateFlow(ServiceRuntimeSnapshot())
    val snapshot: StateFlow<ServiceRuntimeSnapshot> = _snapshot.asStateFlow()

    @Volatile
    private var connectivityManager: ConnectivityManager? = null

    @Volatile
    private var lastFactsPayload: PlatformFactsPayload? = null

    @Volatile
    private var lastStunTriggerMs: Long = 0L

    private var networkChangeJob: Job? = null

    private val splitTunnelStore by lazy { SplitTunnelStore(applicationContext) }

    private var networkCallbackRegistered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            handlePhysicalNetworkEvent("onAvailable")
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            handlePhysicalNetworkEvent("onLinkPropertiesChanged")
        }

        override fun onLost(network: Network) {
            handlePhysicalNetworkEvent("onLost")
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        ensureNotificationChannel()
        registerNetworkCallback()
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent?.action == SERVICE_INTERFACE) {
            return super.onBind(intent)
        }
        serviceScope.launch {
            opMutex.withLock {
                ensureControlNodeLocked(pauseDataPlaneIfNoTun = true)
            }
        }
        return binder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        when (action) {
            ACTION_STOP_TUN -> {
                serviceScope.launch {
                    opMutex.withLock {
                        stopTunLocked(reason = null, stopService = true)
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_REBUILD_TUN -> {
                serviceScope.launch {
                    opMutex.withLock {
                        if (_snapshot.value.tunAttached || _snapshot.value.foregroundActive) {
                            startTunLocked()
                        }
                    }
                }
                return START_STICKY
            }

            ACTION_START_TUN,
            SERVICE_INTERFACE,
            null -> {
                enterForeground(getString(R.string.vpn_notif_title), "正在初始化虚拟网卡…")
                serviceScope.launch {
                    opMutex.withLock {
                        startTunLocked()
                    }
                }
                return START_STICKY
            }

            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "系统撤销了 VPN 权限，停止数据面")
        serviceScope.launch {
            opMutex.withLock {
                stopTunLocked(
                    reason = "VPN 权限已被系统撤销（可能其它 VPN 应用接管）",
                    stopService = true,
                )
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        networkChangeJob?.cancel()
        // 先取消挂起协程，避免后台任务在销毁过程中同时操作 NativeCore 句柄。
        serviceScope.cancel()
        val handle = _snapshot.value.endpoint?.handle
        if (handle != null && handle > 0) {
            NativeCore.detachTun(handle)
            NativeCore.stopNode(handle)
        }
        _snapshot.value = ServiceRuntimeSnapshot()
        super.onDestroy()
    }

    fun clearError() {
        _snapshot.value = _snapshot.value.copy(lastError = null)
    }

    fun requestStartControlOnly() {
        serviceScope.launch {
            opMutex.withLock {
                ensureControlNodeLocked(pauseDataPlaneIfNoTun = true)
            }
        }
    }

    fun requestStopTun() {
        serviceScope.launch {
            opMutex.withLock {
                stopTunLocked(reason = null, stopService = true)
            }
        }
    }

    fun requestRebuildTun() {
        serviceScope.launch {
            opMutex.withLock {
                if (_snapshot.value.tunAttached || _snapshot.value.foregroundActive) {
                    startTunLocked()
                }
            }
        }
    }

    /**
     * 当路由表、DNS、出口节点或按应用分流配置变化时重建 TUN：
     * `Builder.establish()` 由系统原子替换旧接口，随后 `nativeAttachTun` 把
     * `SwappableTun` 指向新 fd，旧 fd 在替换时自动关闭。
     */
    fun requestRebuildTunIfSignatureChanged(targetSignature: String) {
        serviceScope.launch {
            opMutex.withLock {
                val snap = _snapshot.value
                if ((snap.tunAttached || snap.foregroundActive) && snap.routingSignature != targetSignature) {
                    Log.i(TAG, "检测到路由/DNS/分流配置变化，动态重建 TUN")
                    startTunLocked()
                }
            }
        }
    }

    /**
     * 切换网络、虚拟 IP 或监听端口等需重启项时，完整重启托管节点并按需重挂 TUN。
     */
    fun requestRestartNode(reattachTun: Boolean) {
        serviceScope.launch {
            opMutex.withLock {
                restartNodeLocked(reattachTun)
            }
        }
    }

    private suspend fun restartNodeLocked(reattachTun: Boolean) {
        val shouldAttach = reattachTun || _snapshot.value.tunAttached || _snapshot.value.foregroundActive
        val endpoint = _snapshot.value.endpoint
        if (endpoint != null && endpoint.handle > 0) {
            runCatching {
                ControlClient(endpoint.baseUrl, endpoint.token).postRuntime("stop")
            }
            NativeCore.detachTun(endpoint.handle)
            NativeCore.stopNode(endpoint.handle)
        }
        // 新节点启动时会重新采集平台事实；清空旧指纹，避免把启动后的首次回调误判为切网。
        lastFactsPayload = null
        _snapshot.value = _snapshot.value.copy(
            endpoint = null,
            tunAttached = false,
            starting = shouldAttach,
            activeCidr = null,
        )
        if (shouldAttach) {
            startTunLocked()
        } else {
            ensureControlNodeLocked(pauseDataPlaneIfNoTun = true)
        }
    }

    private suspend fun ensureControlNodeLocked(pauseDataPlaneIfNoTun: Boolean): NativeEndpoint? {
        _snapshot.value.endpoint?.let { existing ->
            if (lastFactsPayload == null) {
                lastFactsPayload = PlatformFactsCollector.collect(connectivityManager)
            }
            return existing
        }

        val dataDir = File(filesDir, "node").apply { mkdirs() }
        runCatching {
            BundledPlugins.materialize(applicationContext, File(dataDir, "bundled-plugins"))
        }.onFailure { Log.w(TAG, "释放内置声明式插件失败（不阻断节点启动）: ${it.message}") }
        val legacyDir = File(filesDir, "core")
        val facts = PlatformFactsCollector.collect(connectivityManager)
        lastFactsPayload = facts

        val started = NativeCore.startNode(
            dataDir = dataDir.absolutePath,
            legacyDir = if (legacyDir.exists()) legacyDir.absolutePath else null,
            facts = facts,
            vpnService = this,
        )
        val endpoint = started.getOrElse { err ->
            Log.e(TAG, "原生节点启动失败: ${err.message}")
            _snapshot.value = _snapshot.value.copy(
                starting = false,
                lastError = err.message ?: "原生节点启动失败",
            )
            return null
        }

        _snapshot.value = _snapshot.value.copy(
            endpoint = endpoint,
            tunAttached = endpoint.tunAttached,
            lastError = null,
        )

        if (pauseDataPlaneIfNoTun && !endpoint.tunAttached) {
            runCatching {
                ControlClient(endpoint.baseUrl, endpoint.token).postRuntime("stop")
            }.onFailure {
                Log.w(TAG, "初始暂停数据面失败（未阻塞控制面）: ${it.message}")
            }
        }
        return endpoint
    }

    private suspend fun startTunLocked() {
        _snapshot.value = _snapshot.value.copy(starting = true, lastError = null)
        enterForeground(getString(R.string.vpn_notif_title), "正在启动原生节点…")

        val endpoint = ensureControlNodeLocked(pauseDataPlaneIfNoTun = false)
        if (endpoint == null) {
            _snapshot.value = _snapshot.value.copy(starting = false)
            stopForegroundCompat()
            stopSelf()
            return
        }

        val client = ControlClient(endpoint.baseUrl, endpoint.token)
        val config = runCatching { client.getConfig() }.getOrElse { err ->
            Log.e(TAG, "读取节点配置失败: ${err.message}")
            abortTunStartLocked(endpoint, "读取节点配置失败：${err.message}")
            return
        }

        if (config.networkName.isBlank() || !config.pskConfigured) {
            abortTunStartLocked(endpoint, "尚未创建或加入网络，无法启动虚拟网卡")
            return
        }

        val routes = runCatching { client.getRoutes() }.getOrDefault(emptyList())
        val disallowedApps = splitTunnelStore.getDisallowedPackages()
        val plan = TunRoutingPlan.build(config, routes, disallowedApps)
        val mtu = plan.mtu
        val primaryCidr = "${plan.primaryIpv4}/${plan.primaryIpv4Prefix}"

        val builder = Builder()
            .setSession("MobiHop · ${config.networkName}")
            .setMtu(mtu)
            .allowFamily(OsConstants.AF_INET6)
            .setBlocking(false)

        runCatching { builder.addAddress(plan.primaryIpv4, plan.primaryIpv4Prefix) }.onFailure { err ->
            Log.e(TAG, "添加主虚拟 IPv4 地址失败: ${err.message}")
            abortTunStartLocked(endpoint, "虚拟 IPv4 地址无效：${err.message}")
            return
        }

        for (r in plan.ipv4Routes) {
            runCatching { builder.addRoute(r.address, r.prefix) }
                .onFailure { Log.w(TAG, "忽略无效 IPv4 路由 ${r.address}/${r.prefix}: ${it.message}") }
        }

        if (plan.primaryIpv6 != null && plan.primaryIpv6Prefix != null) {
            runCatching {
                builder.addAddress(plan.primaryIpv6, plan.primaryIpv6Prefix)
            }.onFailure {
                Log.w(TAG, "忽略无效 IPv6 地址 ${plan.primaryIpv6}: ${it.message}")
            }
        }

        for (r in plan.ipv6Routes) {
            runCatching { builder.addRoute(r.address, r.prefix) }
                .onFailure { Log.w(TAG, "忽略无效 IPv6 路由 ${r.address}/${r.prefix}: ${it.message}") }
        }

        for (dns in plan.dnsServers) {
            runCatching { builder.addDnsServer(dns) }
                .onFailure { Log.w(TAG, "忽略无效 DNS $dns: ${it.message}") }
        }

        for (pkg in plan.disallowedPackages) {
            if (pkg == packageName) continue
            runCatching { builder.addDisallowedApplication(pkg) }
                .onFailure { Log.w(TAG, "跳过分流应用 $pkg: ${it.message}") }
        }

        // 系统始终保持单一活跃 VPN：establish() 成功后新 TUN 立即替换旧接口，
        // 随后 attachTun 让 SwappableTun 接管新 fd 并自动关闭旧 fd。
        val newPfd = runCatching { builder.establish() }.getOrElse { err ->
            Log.e(TAG, "建立 VpnService TUN 失败: ${err.message}")
            abortTunStartLocked(endpoint, "建立虚拟网卡失败：${err.message}")
            return
        }

        if (newPfd == null) {
            abortTunStartLocked(endpoint, "未获得系统 VPN 授权，请点击授权后重试")
            return
        }

        val detachedFd = newPfd.detachFd()
        val attachResult = NativeCore.attachTun(endpoint.handle, detachedFd, "tun0", mtu)
        if (attachResult.isFailure) {
            // `nativeAttachTun` 失败路径已在 Rust 侧保证关闭 detachedFd；此处不再重复关闭。
            val msg = attachResult.exceptionOrNull()?.message ?: "挂载 TUN 失败"
            Log.e(TAG, msg)
            abortTunStartLocked(endpoint, msg)
            return
        }

        val runtimeRes = runCatching { client.postRuntime("start") }
        if (runtimeRes.isFailure) {
            val msg = runtimeRes.exceptionOrNull()?.message ?: "开启节点数据面失败"
            abortTunStartLocked(endpoint, msg)
            return
        }

        enterForeground(
            title = "MobiHop · ${config.networkName}",
            text = if (plan.exitNodeActive) {
                "虚拟 IP $primaryCidr · 出口全局路由 · MTU $mtu"
            } else {
                "虚拟 IP $primaryCidr · MTU $mtu"
            },
        )
        _snapshot.value = _snapshot.value.copy(
            endpoint = endpoint.copy(tunAttached = true),
            tunAttached = true,
            starting = false,
            foregroundActive = true,
            lastError = null,
            activeCidr = primaryCidr,
            activeMtu = mtu,
            routingSignature = plan.signature,
            exitNodeActive = plan.exitNodeActive,
        )
    }

    /**
     * 启动/重建 TUN 失败时的统一收尾：摘掉（可能是旧的）TUN、暂停数据面、
     * 退出前台并让快照与真实状态一致，避免留下「前台已停但 tunAttached 仍为 true」的假状态。
     */
    private suspend fun abortTunStartLocked(endpoint: NativeEndpoint, message: String) {
        NativeCore.detachTun(endpoint.handle)
        runCatching { ControlClient(endpoint.baseUrl, endpoint.token).postRuntime("stop") }
        stopForegroundCompat()
        _snapshot.value = _snapshot.value.copy(
            endpoint = endpoint.copy(tunAttached = false),
            tunAttached = false,
            starting = false,
            foregroundActive = false,
            lastError = message,
            activeCidr = null,
            routingSignature = null,
            exitNodeActive = false,
        )
        stopSelf()
    }

    private suspend fun stopTunLocked(reason: String?, stopService: Boolean) {
        val current = _snapshot.value
        val endpoint = current.endpoint
        if (endpoint != null) {
            runCatching {
                ControlClient(endpoint.baseUrl, endpoint.token).postRuntime("stop")
            }
            NativeCore.detachTun(endpoint.handle)
        }

        _snapshot.value = current.copy(
            endpoint = endpoint?.copy(tunAttached = false),
            tunAttached = false,
            starting = false,
            foregroundActive = false,
            lastError = reason,
            activeCidr = null,
            routingSignature = null,
            exitNodeActive = false,
        )
        stopForegroundCompat()
        if (stopService) {
            stopSelf()
        }
    }

    /**
     * 物理网络回调（Wi-Fi/蜂窝切换、地址变化）先做防抖，再在操作锁内统一处理：
     * - 更新平台事实（供原生节点判断本机网段/地址冲突）；
     * - TUN 已挂载且接口地址发生变化时，重启托管节点并重挂 TUN，确保底层 UDP/WSS
     *   连接与保护套接字绑定到新的默认网络，随后由新节点重新做 STUN 探测；
     * - 仅回调但地址未变时，节流触发 STUN 重探测刷新反射候选。
     */
    private fun handlePhysicalNetworkEvent(reason: String) {
        Log.d(TAG, "物理网络事件: $reason")
        networkChangeJob?.cancel()
        networkChangeJob = serviceScope.launch {
            delay(NetworkChangePolicy.EVENT_DEBOUNCE_MS)
            opMutex.withLock {
                processPhysicalNetworkChangeLocked()
            }
        }
    }

    private suspend fun processPhysicalNetworkChangeLocked() {
        val snap = _snapshot.value
        val ep = snap.endpoint ?: return
        if (ep.handle <= 0) return

        val facts = PlatformFactsCollector.collect(connectivityManager)
        val changed = facts != lastFactsPayload
        lastFactsPayload = facts
        NativeCore.updatePlatformFacts(ep.handle, facts)

        if (NetworkChangePolicy.shouldReconnect(
                tunAttached = snap.tunAttached,
                starting = snap.starting,
                factsChanged = changed,
            )
        ) {
            Log.i(TAG, "物理网络接口/地址变化，重启节点数据面并重建 TUN")
            restartNodeLocked(reattachTun = true)
            return
        }

        if (!changed && NetworkChangePolicy.shouldTriggerStunProbe(
                tunAttached = snap.tunAttached,
                elapsedMs = System.currentTimeMillis() - lastStunTriggerMs,
            )
        ) {
            lastStunTriggerMs = System.currentTimeMillis()
            Log.i(TAG, "物理网络回调但接口地址未变，触发 STUN 重探测以刷新反射候选")
            runCatching {
                ControlClient(ep.baseUrl, ep.token).postStunProbe()
            }.onFailure { err ->
                Log.d(TAG, "切换网络后触发 STUN 重探测跳过或失败: ${err.message}")
            }
        }
    }

    private fun registerNetworkCallback() {
        val cm = connectivityManager ?: return
        if (networkCallbackRegistered) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(request, networkCallback)
            networkCallbackRegistered = true
        }.onFailure {
            Log.w(TAG, "注册 NetworkCallback 失败: ${it.message}")
        }
    }

    private fun unregisterNetworkCallback() {
        val cm = connectivityManager ?: return
        if (!networkCallbackRegistered) return
        runCatching { cm.unregisterNetworkCallback(networkCallback) }
        networkCallbackRegistered = false
    }

    private fun enterForeground(title: String, text: String) {
        val notification = buildNotification(title, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        _snapshot.value = _snapshot.value.copy(foregroundActive = true)
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        _snapshot.value = _snapshot.value.copy(foregroundActive = false)
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPending = PendingIntent.getActivity(
            this,
            1,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, NodeVpnService::class.java).setAction(ACTION_STOP_TUN)
        val stopPending = PendingIntent.getService(
            this,
            2,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentPending)
            .addAction(0, "停止节点", stopPending)
            .build()
    }

    companion object {
        private const val TAG = "MobiHopVpn"
        private const val CHANNEL_ID = "mobihop_mesh"
        private const val NOTIFICATION_ID = 1001

        const val ACTION_START_TUN = "com.mobihop.android.action.START_TUN"
        const val ACTION_STOP_TUN = "com.mobihop.android.action.STOP_TUN"
        const val ACTION_REBUILD_TUN = "com.mobihop.android.action.REBUILD_TUN"

        fun startTunIntent(context: Context): Intent =
            Intent(context, NodeVpnService::class.java).setAction(ACTION_START_TUN)

        fun stopTunIntent(context: Context): Intent =
            Intent(context, NodeVpnService::class.java).setAction(ACTION_STOP_TUN)

        internal fun parseCidr(cidr: String, defaultPrefix: Int = 24): Pair<String, Int> {
            val trimmed = cidr.trim()
            val idx = trimmed.indexOf('/')
            if (idx <= 0 || idx != trimmed.lastIndexOf('/')) return trimmed to defaultPrefix
            val addr = trimmed.substring(0, idx).trim()
            val prefix = trimmed.substring(idx + 1).trim().toIntOrNull() ?: defaultPrefix
            return addr to prefix
        }

        internal fun routeBase(ipv4: String, prefix: Int): String {
            val addr = parseIpv4Literal(ipv4) ?: return ipv4
            return maskIpv4(addr, prefix)
        }

        internal fun routeBaseV6(ipv6: String, prefix: Int): String {
            val addr = parseIpv6Literal(ipv6) ?: return ipv6
            return maskIpv6(addr, prefix)
        }
    }
}
