package com.mobihop.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.api.NetworkSpec
import com.mobihop.android.api.NodeLifecyclePhase
import com.mobihop.android.ui.NodeUiState
import com.mobihop.android.ui.components.InfoRow
import com.mobihop.android.ui.components.StatusPill
import com.mobihop.android.ui.components.TopologyMiniCanvas

/**
 * 手机端「概览」首屏（精简优先，不提供专业配置入口）：
 * 仅提供三类主动作（创建网络 / 加入网络 / 启动停止节点）与只读查看型概览及 mini 拓扑；
 * 无「邀请设备」，专业设置统一通过「打开完整控制台」进入 WebUI。
 */
@Composable
fun OverviewScreen(
    state: NodeUiState,
    lastCreatedSpec: NetworkSpec?,
    onStartNode: () -> Unit,
    onStopNode: () -> Unit,
    onOpenCreate: () -> Unit,
    onOpenJoin: () -> Unit,
    onOpenFullConsole: () -> Unit,
    onClearMessages: () -> Unit,
    onCopiedNotice: (String) -> Unit,
    onRequestBatteryOptimization: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var batteryPromptDismissed by remember { mutableStateOf(false) }
    val isRunningOrWaiting = state.phase == NodeLifecyclePhase.Running ||
        state.phase == NodeLifecyclePhase.Starting ||
        state.phase == NodeLifecyclePhase.WaitingApproval
    val nodeId = state.endpoint?.nodeId ?: state.status?.nodeId ?: "-"
    val virtualIp = state.config?.virtualIpv4 ?: "-"
    // 本地节点可能出现在后端 peer 快照中（带本机别名）；拓扑与计数仅统计远端对端，避免重复渲染。
    val remotePeers = state.peers.filterNot { it.nodeId == nodeId }
    val onlinePeers = remotePeers.count { it.up }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 状态 + 三类动作主卡
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = phaseTitle(state.phase),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        state.activeNetworkName?.let { name ->
                            Text(
                                text = "网络 $name",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    PhasePill(state)
                }

                Text(
                    text = state.nextActionHint,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                // 状态摘要三联：在线对端 / 路径层级 / TUN 状态
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    StatTile(
                        label = "在线对端",
                        value = onlinePeers.toString(),
                        modifier = Modifier.weight(1f),
                    )
                    StatTile(
                        label = "路径层级",
                        value = pathTierLabel(state.status?.pathTier),
                        modifier = Modifier.weight(1f),
                    )
                    StatTile(
                        label = "虚拟网卡",
                        value = if (state.serviceSnapshot.tunAttached) "已挂载" else "待机",
                        modifier = Modifier.weight(1f),
                    )
                }

                // 动作 1：启动 / 停止节点
                Button(
                    onClick = { if (isRunningOrWaiting) onStopNode() else onStartNode() },
                    enabled = !state.busyAction &&
                        state.phase != NodeLifecyclePhase.NotJoined &&
                        state.phase != NodeLifecyclePhase.Starting,
                    colors = if (isRunningOrWaiting) {
                        ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    } else {
                        ButtonDefaults.buttonColors()
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                ) {
                    Icon(
                        if (isRunningOrWaiting) Icons.Outlined.Stop else Icons.Outlined.PlayArrow,
                        contentDescription = null,
                    )
                    Text(if (isRunningOrWaiting) " 停止节点" else " 启动节点")
                }

                // 动作 2 & 3：创建网络 / 加入网络
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    FilledTonalButton(
                        onClick = onOpenCreate,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.AddCircleOutline, contentDescription = null)
                        Text(" 创建网络")
                    }
                    OutlinedButton(
                        onClick = onOpenJoin,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                        Text(" 加入网络")
                    }
                }
            }
        }

        // 错误或成功提示横幅
        val errMsg = state.actionError ?: state.serviceSnapshot.lastError ?: state.nativeLoadError
        if (!errMsg.isNullOrBlank()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(
                        text = errMsg,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(6.dp))
                    TextButton(onClick = onClearMessages) {
                        Text("清除提示")
                    }
                }
            }
        } else if (!state.actionBanner.isNullOrBlank()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = state.actionBanner,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onClearMessages) {
                        Text("知道了")
                    }
                }
            }
        }

        if (state.isIgnoringBatteryOptimizations == false && !batteryPromptDismissed) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "后台保活建议（Doze / 电池优化）",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                    Text(
                        text = "当前未忽略电池优化，锁屏或切后台时系统可能休眠隧道连接；建议设为「无限制/允许后台」。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = onRequestBatteryOptimization) {
                            Text("允许后台保活")
                        }
                        TextButton(onClick = { batteryPromptDismissed = true }) {
                            Text("暂不提示")
                        }
                    }
                }
            }
        }

        // 手机端 M0 例外：新建网络后展示对端接入四项摘要，便于抄到桌面加入
        if (lastCreatedSpec != null && lastCreatedSpec.networkName == state.activeNetworkName) {
            Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("对端接入信息（给桌面端手动加入）", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "网络名：${lastCreatedSpec.networkName}\n" +
                            "入网凭据：${lastCreatedSpec.psk}\n" +
                            "UDP 端口：${lastCreatedSpec.listenPort}\n" +
                            "手机虚拟 IP：${lastCreatedSpec.virtualIpv4Cidr}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                    TextButton(
                        onClick = {
                            val copyBody = buildString {
                                appendLine("network_name=${lastCreatedSpec.networkName}")
                                appendLine("psk=${lastCreatedSpec.psk}")
                                appendLine("port=${lastCreatedSpec.listenPort}")
                                appendLine("peer_virtual_ipv4=${lastCreatedSpec.virtualIpv4Cidr}")
                                append("node_id=${state.endpoint?.nodeId ?: state.status?.nodeId ?: ""}")
                            }
                            clipboard.setText(AnnotatedString(copyBody))
                            onCopiedNotice("已复制四项接入参数")
                        },
                    ) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = null)
                        Text(" 复制四项接入参数")
                    }
                }
            }
        }

        // 只读 mini Canvas 拓扑
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("实时拓扑（只读）", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "拖动/缩放查看链路",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                TopologyMiniCanvas(
                    localNodeId = state.endpoint?.nodeId ?: state.status?.nodeId ?: "",
                    networkName = state.activeNetworkName,
                    peers = remotePeers,
                    status = state.status,
                )
            }
        }

        // 关键状态摘要 + 完整控制台直达
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text("当前网络摘要", style = MaterialTheme.typography.titleSmall)
                InfoRow(
                    label = "节点 ID",
                    value = nodeId,
                    onCopy = {
                        clipboard.setText(AnnotatedString(nodeId))
                        onCopiedNotice("已复制节点 ID")
                    },
                )
                InfoRow(label = "当前网络", value = state.activeNetworkName ?: "未入网")
                InfoRow(
                    label = "虚拟 IP",
                    value = virtualIp,
                    onCopy = if (virtualIp != "-") {
                        {
                            clipboard.setText(AnnotatedString(virtualIp))
                            onCopiedNotice("已复制虚拟 IP")
                        }
                    } else {
                        null
                    },
                )
                InfoRow(label = "监听地址", value = state.config?.listen ?: state.endpoint?.udpAddr ?: "-")
                InfoRow(label = "MTU", value = (state.config?.mtu ?: 1384).toString())
                InfoRow(label = "在线对端 / 链路", value = "$onlinePeers / ${state.status?.linkCount ?: 0}")
                InfoRow(label = "路径层级", value = pathTierLabel(state.status?.pathTier))
                InfoRow(label = "边缘房间", value = formatEdgeState(state))
                if (state.serviceSnapshot.exitNodeActive || !state.config?.exitNode.isNullOrBlank()) {
                    InfoRow(
                        "出口节点",
                        state.config?.exitNode?.let { "${it.take(8)}…（全局）" } ?: "已启用",
                    )
                }
                if (state.disallowedPackages.isNotEmpty()) {
                    InfoRow("按应用绕过", "${state.disallowedPackages.size} 个应用直连")
                }
                Spacer(Modifier.height(4.dp))
                OutlinedButton(
                    onClick = onOpenFullConsole,
                    enabled = state.endpoint != null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Outlined.OpenInBrowser, contentDescription = null)
                    Text(" 打开完整控制台（接入方式 / ACL / 高级设置）")
                }
            }
        }
    }
}

@Composable
private fun PhasePill(state: NodeUiState) {
    val (text, container, content) = when (state.phase) {
        NodeLifecyclePhase.Running -> Triple(
            "运行中",
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.onPrimaryContainer,
        )
        NodeLifecyclePhase.Starting, NodeLifecyclePhase.WaitingApproval -> Triple(
            if (state.phase == NodeLifecyclePhase.Starting) "启动中" else "等待批准",
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
        )
        NodeLifecyclePhase.Error -> Triple(
            "异常",
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
        NodeLifecyclePhase.NotJoined -> Triple(
            "未入网",
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
        NodeLifecyclePhase.JoinedIdle -> Triple(
            if (state.serviceSnapshot.tunAttached) "TUN 已挂载" else "待机",
            MaterialTheme.colorScheme.secondaryContainer,
            MaterialTheme.colorScheme.onSecondaryContainer,
        )
    }
    StatusPill(text, container, content)
}

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        }
    }
}

private fun pathTierLabel(raw: String?): String = when (raw?.lowercase()) {
    "direct" -> "直连"
    "relay" -> "中继"
    "peer-relay" -> "对等跳转"
    null, "", "unknown" -> "未知"
    else -> raw
}

private fun formatEdgeState(state: NodeUiState): String {
    val edge = state.status?.edgeRoom ?: return "未配置"
    if (!edge.configured) return "未配置"
    return if (edge.connected) "已连接（${edge.peers} 对端）" else edge.lastError ?: "连接中"
}

private fun phaseTitle(phase: NodeLifecyclePhase): String = when (phase) {
    NodeLifecyclePhase.NotJoined -> "未入网"
    NodeLifecyclePhase.JoinedIdle -> "已入网 · 待机"
    NodeLifecyclePhase.Starting -> "正在启动"
    NodeLifecyclePhase.WaitingApproval -> "等待准入批准"
    NodeLifecyclePhase.Running -> "节点运行中"
    NodeLifecyclePhase.Error -> "运行异常"
}
