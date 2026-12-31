package com.mobihop.android

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.FolderCopy
import androidx.compose.material.icons.outlined.HealthAndSafety
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Timeline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mobihop.android.remotedesktop.session.RemoteDesktopActivity
import com.mobihop.android.ui.NodeController
import com.mobihop.android.ui.components.CreateNetworkDialog
import com.mobihop.android.ui.components.JoinNetworkDialog
import com.mobihop.android.ui.components.QrScannerDialog
import com.mobihop.android.ui.screens.ActivityScreen
import com.mobihop.android.ui.screens.DoctorScreen
import com.mobihop.android.ui.screens.FullConsoleScreen
import com.mobihop.android.ui.screens.OverviewScreen
import com.mobihop.android.ui.screens.PeersScreen
import com.mobihop.android.ui.screens.ProfilesScreen
import com.mobihop.android.ui.theme.MobiHopTheme
import kotlinx.coroutines.launch

private enum class MainTab(val label: String, val icon: ImageVector) {
    Overview("概览", Icons.Outlined.Dashboard),
    Peers("对端", Icons.Outlined.Devices),
    Profiles("档案", Icons.Outlined.FolderCopy),
    Activity("动态", Icons.Outlined.Timeline),
    Doctor("体检", Icons.Outlined.HealthAndSafety),
}

class MainActivity : ComponentActivity() {
    private val controller: NodeController by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleJoinIntent(intent)
        setContent {
            MobiHopTheme {
                MobiHopApp(controller)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleJoinIntent(intent)
    }

    private fun handleJoinIntent(intent: Intent?) {
        val data = intent?.dataString ?: return
        controller.setPendingDeepLink(data)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MobiHopApp(controller: NodeController) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by controller.uiState.collectAsStateWithLifecycle()

    var currentTab by remember { mutableStateOf(MainTab.Overview) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var showJoinDialog by remember { mutableStateOf(false) }
    var joinInitialLink by remember { mutableStateOf("") }
    var showQrScanner by remember { mutableStateOf(false) }
    var showFullConsole by remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var exportingDiagnostics by remember { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            controller.startTunAfterVpnPermission()
        }
    }

    val batteryLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) {
        controller.refreshBatteryOptimizationState()
    }

    val requestBatteryOptimization = {
        val pkgUri = Uri.parse("package:${context.packageName}")
        val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, pkgUri)
        val launched = runCatching {
            batteryLauncher.launch(directIntent)
            true
        }.getOrDefault(false)
        if (!launched) {
            runCatching {
                batteryLauncher.launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }
        Unit
    }

    val notificationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { _ -> }

    val openVpnSettings = {
        val launched = runCatching {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            true
        }.getOrDefault(false)
        if (!launched) {
            runCatching { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                .onFailure { controller.showError("无法打开系统 VPN 设置：${it.message ?: "未知错误"}") }
        }
        Unit
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    LaunchedEffect(state.endpoint?.handle) {
        if (state.endpoint != null && state.doctor == null) {
            controller.loadLatestDoctor()
        }
    }

    LaunchedEffect(state.pendingDeepLink) {
        val deep = state.pendingDeepLink
        if (!deep.isNullOrBlank()) {
            joinInitialLink = deep
            showJoinDialog = true
            controller.clearPendingDeepLink()
        }
    }

    LaunchedEffect(state.actionError, state.actionBanner) {
        val message = state.actionError ?: state.actionBanner
        if (!message.isNullOrBlank()) {
            snackbarHostState.showSnackbar(message)
        }
    }

    val triggerStart = {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            controller.startTunAfterVpnPermission()
        }
    }

    val endpoint = state.endpoint
    if (showFullConsole && endpoint != null) {
        FullConsoleScreen(
            baseUrl = endpoint.baseUrl,
            token = endpoint.token,
            disallowedPackages = state.disallowedPackages,
            onToggleDisallowedPackage = { controller.toggleDisallowedPackage(it) },
            onClose = {
                showFullConsole = false
                controller.refreshNow()
            },
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("MobiHop", fontWeight = FontWeight.SemiBold)
                        Text(
                            text = (state.activeNetworkName ?: "未入网") + " · " + when (state.phase.name) {
                                "Running" -> "运行中"
                                "Starting" -> "启动中"
                                "WaitingApproval" -> "等待批准"
                                "JoinedIdle" -> "待机"
                                "Error" -> "异常"
                                else -> "未入网"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { controller.refreshNow() }) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "刷新状态")
                    }
                    IconButton(
                        onClick = {
                            context.startActivity(
                                RemoteDesktopActivity.createIntent(context, state.peers),
                            )
                        },
                    ) {
                        Icon(Icons.Outlined.Computer, contentDescription = "远程桌面")
                    }
                    if (state.endpoint != null) {
                        IconButton(onClick = { showFullConsole = true }) {
                            Icon(Icons.Outlined.OpenInBrowser, contentDescription = "打开完整控制台")
                        }
                    }
                    IconButton(onClick = { showAbout = true }) {
                        Icon(Icons.Outlined.Info, contentDescription = "关于与平台能力")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                MainTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (currentTab) {
                MainTab.Overview -> OverviewScreen(
                    state = state,
                    lastCreatedSpec = state.lastCreatedSpec,
                    onStartNode = triggerStart,
                    onStopNode = { controller.stopTun() },
                    onOpenCreate = { showCreateDialog = true },
                    onOpenJoin = {
                        joinInitialLink = ""
                        showJoinDialog = true
                    },
                    onOpenFullConsole = { showFullConsole = true },
                    onClearMessages = { controller.clearActionMessages() },
                    onCopiedNotice = { msg -> controller.showBanner(msg) },
                    onRequestBatteryOptimization = requestBatteryOptimization,
                )

                MainTab.Peers -> PeersScreen(
                    state = state,
                    onCopiedNotice = { msg -> controller.showBanner(msg) },
                    onOpenRemoteDesktop = { peer ->
                        context.startActivity(
                            RemoteDesktopActivity.createIntent(
                                context = context,
                                peers = state.peers,
                                targetHost = peer.virtualIpv4,
                            ),
                        )
                    },
                )

                MainTab.Profiles -> ProfilesScreen(
                    state = state,
                    onActivateProfile = { controller.activateProfile(it) },
                    onDeleteProfile = { controller.deleteProfile(it) },
                    onOpenCreate = { showCreateDialog = true },
                    onOpenJoin = {
                        joinInitialLink = ""
                        showJoinDialog = true
                    },
                )

                MainTab.Activity -> ActivityScreen(
                    state = state,
                    onOpenFullConsole = { showFullConsole = true },
                    onRefresh = { controller.refreshNow() },
                )

                MainTab.Doctor -> DoctorScreen(
                    state = state,
                    exporting = exportingDiagnostics,
                    onRunDoctor = { controller.runDoctor() },
                    onExportDiagnostics = {
                        if (!exportingDiagnostics) {
                            exportingDiagnostics = true
                            scope.launch {
                                try {
                                    controller.exportDiagnosticsFile()
                                        .onSuccess { file ->
                                            runCatching {
                                                val uri = FileProvider.getUriForFile(
                                                    context,
                                                    "${context.packageName}.fileprovider",
                                                    file,
                                                )
                                                val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                                    type = "application/x-tar"
                                                    putExtra(Intent.EXTRA_STREAM, uri)
                                                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                                }
                                                context.startActivity(Intent.createChooser(shareIntent, "分享 MobiHop 诊断包"))
                                            }.onFailure { err ->
                                                controller.showError("分享诊断包失败：${err.message ?: "无法启动分享"}")
                                            }
                                        }
                                        .onFailure { err ->
                                            controller.showError(err.message ?: "导出诊断包失败")
                                        }
                                } finally {
                                    exportingDiagnostics = false
                                }
                            }
                        }
                    },
                    onRequestBatteryOptimization = requestBatteryOptimization,
                    onOpenVpnSettings = openVpnSettings,
                )
            }
        }
    }

    if (showCreateDialog) {
        CreateNetworkDialog(
            suggestedVirtualIpv4 = state.catalog?.suggestedVirtualIpv4,
            busy = state.busyAction,
            serverError = state.actionError,
            onClearServerError = { controller.clearActionMessages() },
            onDismiss = {
                controller.clearActionMessages()
                showCreateDialog = false
            },
            onConfirm = { spec ->
                controller.createNetwork(spec) {
                    showCreateDialog = false
                }
            },
        )
    }

    if (showJoinDialog) {
        JoinNetworkDialog(
            initialLink = joinInitialLink,
            busy = state.busyAction,
            serverError = state.actionError,
            onClearServerError = { controller.clearActionMessages() },
            onDismiss = {
                controller.clearActionMessages()
                showJoinDialog = false
            },
            onOpenScanner = { showQrScanner = true },
            onConfirm = { link, overrideCidr ->
                controller.joinNetwork(link, overrideCidr) {
                    showJoinDialog = false
                }
            },
        )
    }

    if (showQrScanner) {
        QrScannerDialog(
            onDismiss = { showQrScanner = false },
            onScanned = { uri ->
                joinInitialLink = uri
                showQrScanner = false
                showJoinDialog = true
            },
        )
    }

    if (showAbout) {
        AlertDialog(
            onDismissRequest = { showAbout = false },
            title = { Text("关于 MobiHop") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("应用版本：${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                    Text(
                        text = "原生核心：${state.nativeVersion?.let { "${it.version} (${it.abi}/${it.os})" } ?: "未加载"}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Android 端提供三类动作（创建网络 / 加入网络 / 启动停止节点）与 5 个查看页签（概览、对端、档案、动态、体检）。",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "平台能力说明：\n" +
                            "• 组网数据面由前台 VpnService 托管，支持 Always-on VPN、后台保活通知与按应用分流；可在体检页打开系统 VPN 设置。\n" +
                            "• 支持 Declarative 轻插件（完整控制台插件中心内置 Android 声明式示例插件，可体验列表/详情/启停/配置/沙箱面板）；不托管本机 CLI 智能体宿主、WASM 与 Native Companion 插件运行时，相关能力通过已连接桌面节点在完整控制台使用。\n" +
                            "• 不支持多实例、桌面系统服务项、kernel-nat（Linux nftables）与本机出口能力（direct/proxy）；不支持远程开机被控端（WoL 仅 Windows）。\n" +
                            "• 子网网关使用 user-nat（IPv4）；远端出口节点、ACL、传输策略等专业配置统一在完整控制台修改。\n" +
                            "• 远程桌面由顶栏入口与对端卡片提供，Android 仅作为主控端（查看器）连接桌面 Host；文件传输暂无 Android 原生适配（官方文件传输插件为 Native Companion，无法在 Android 启用），列为后续项，不伪造本机能力。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (state.endpoint != null) {
                        TextButton(onClick = {
                            showAbout = false
                            showFullConsole = true
                        }) {
                            Text("打开完整控制台")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAbout = false }) {
                    Text("关闭")
                }
            },
        )
    }
}
