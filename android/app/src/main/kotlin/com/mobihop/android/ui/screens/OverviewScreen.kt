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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 状态 + 三类动作主卡
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = phaseTitle(state.phase),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    AssistChip(
                        onClick = {},
                        label = {
                            Text(if (state.serviceSnapshot.tunAttached) "TUN 已挂载" else "TUN 待机")
                        },
                    )
                }

                Text(
                    text = state.nextActionHint,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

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
                    modifier = Modifier.fillMaxWidth(),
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
            Card(modifier = Modifier.fillMaxWidth()) {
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
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("实时拓扑（只读）", style = MaterialTheme.typography.titleSmall)
                TopologyMiniCanvas(
                    localNodeId = state.endpoint?.nodeId ?: state.status?.nodeId ?: "",
                    networkName = state.activeNetworkName,
                    peers = state.peers,
                    status = state.status,
                )
            }
        }

        // 关键状态摘要 + 完整控制台直达
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("当前网络摘要", style = MaterialTheme.typography.titleSmall)
                SummaryRow("节点 ID", state.endpoint?.nodeId ?: state.status?.nodeId ?: "-")
                SummaryRow("当前网络", state.activeNetworkName ?: "未入网")
                SummaryRow("虚拟 IP", state.config?.virtualIpv4 ?: "-")
                SummaryRow("监听地址", state.config?.listen ?: state.endpoint?.udpAddr ?: "-")
                SummaryRow("在线对端 / 链路", "${state.peers.count { it.up }} / ${state.status?.linkCount ?: 0}")
                SummaryRow("路径层级", state.status?.pathTier ?: "-")
                SummaryRow("边缘房间", formatEdgeState(state))
                if (state.serviceSnapshot.exitNodeActive || !state.config?.exitNode.isNullOrBlank()) {
                    SummaryRow(
                        "出口节点",
                        state.config?.exitNode?.let { "${it.take(8)}…（全局）" } ?: "已启用",
                    )
                }
                if (state.disallowedPackages.isNotEmpty()) {
                    SummaryRow("按应用绕过", "${state.disallowedPackages.size} 个应用直连")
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
private fun SummaryRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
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
