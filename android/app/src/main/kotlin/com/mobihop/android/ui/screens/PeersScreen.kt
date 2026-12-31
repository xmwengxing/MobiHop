package com.mobihop.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import com.mobihop.android.api.PeerInfo
import com.mobihop.android.ui.NodeUiState
import com.mobihop.android.ui.PeerFilter
import com.mobihop.android.ui.components.EmptyStateCard
import com.mobihop.android.ui.components.InfoRow
import com.mobihop.android.ui.components.StatusPill
import com.mobihop.android.ui.filterPeers
import com.mobihop.android.ui.isLocalPeer
import com.mobihop.android.ui.peerPathLabel
import com.mobihop.android.ui.peerPathTier
import kotlin.math.roundToInt

@Composable
fun PeersScreen(
    state: NodeUiState,
    onCopiedNotice: (String) -> Unit,
    onOpenRemoteDesktop: (PeerInfo) -> Unit,
) {
    var filter by remember { mutableStateOf(PeerFilter.All) }
    var query by remember { mutableStateOf("") }
    val localNodeId = state.status?.nodeId ?: state.endpoint?.nodeId
    // 列表只展示网络中的其他对端；本机身份在概览摘要中展示。
    val remotePeers = state.peers.filterNot { isLocalPeer(it, localNodeId) }
    val filtered = filterPeers(remotePeers, localNodeId, filter, query)
    val onlineCount = remotePeers.count { it.up }
    val directCount = remotePeers.count { it.up && peerPathTier(it) == "direct" }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // STUN 与引导节点链路摘要
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("链路探测与 NAT 画像", style = MaterialTheme.typography.titleSmall)
                val stun = state.status?.stunProbe
                Text(
                    text = if (stun == null) {
                        "STUN 探测：尚未触发或未运行"
                    } else {
                        "状态 ${stun.state} · NAT ${stun.natType ?: "未知"} · 映射 ${stun.mapped ?: "无"}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
                val hs = state.status?.handshake
                if (hs != null) {
                    Text(
                        text = "握手成功 ${hs.ok} · 被拒 ${hs.rejected} · 超时 ${hs.timeouts} · PQ ${hs.pqOk}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                val seeds = state.status?.bootstrapPeers.orEmpty()
                if (seeds.isNotEmpty()) {
                    seeds.forEach { seed ->
                        Text(
                            text = "Seed ${seed.addr} (${seed.nodeId.take(8)}): ${if (seed.connected) "已连通" else "未连接"}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }

        // 对端概览 + 筛选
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
                    Text("网络对端", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "在线 $onlineCount · 直连 $directCount · 共 ${remotePeers.size}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    PeerFilter.entries.forEach { item ->
                        FilterChip(
                            selected = filter == item,
                            onClick = { filter = item },
                            label = { Text(item.label) },
                        )
                    }
                }
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("搜索别名 / 主机名 / 虚拟 IP") },
                )
            }
        }

        if (remotePeers.isEmpty()) {
            EmptyStateCard(
                title = "暂无其他对端",
                description = "节点启动并连通引导节点、自建中继或边缘房间后，对端会显示在这里。",
            )
        } else if (filtered.isEmpty()) {
            EmptyStateCard(
                title = "没有符合筛选条件的对端",
                description = "可尝试切换筛选或清空搜索关键词。",
            )
        } else {
            filtered.forEach { peer ->
                PeerCard(
                    peer = peer,
                    localNodeId = localNodeId,
                    onCopiedNotice = onCopiedNotice,
                    onOpenRemoteDesktop = onOpenRemoteDesktop,
                )
            }
        }
    }
}

@Composable
private fun PeerCard(
    peer: PeerInfo,
    localNodeId: String?,
    onCopiedNotice: (String) -> Unit,
    onOpenRemoteDesktop: (PeerInfo) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var expanded by remember(peer.nodeId) { mutableStateOf(false) }
    val displayName = peer.alias?.takeIf { it.isNotBlank() }
        ?: peer.hostname.takeIf { it.isNotBlank() }
        ?: peer.nodeId.take(10)
    val badge = peerPathLabel(peer, localNodeId)
    val (container, content) = when {
        isLocalPeer(peer, localNodeId) ->
            MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
        !peer.up ->
            MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
        peer.subnetMismatch ->
            MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
        peerPathTier(peer) == "direct" ->
            MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
        else ->
            MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded },
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = displayName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "${peer.nodeId.take(16)}… · ${peer.osArch.ifBlank { "未知平台" }}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                StatusPill(badge, container, content)
            }

            if (peer.subnetMismatch) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "该对端虚拟 IPv4 不在本机 TUN 网段内，控制面可达但 L3 路由不通。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }

            Text(
                text = "虚拟 IP: ${peer.virtualIpv4 ?: "-"} · RTT: ${peer.rttMs?.let { "${it}ms" } ?: "-"} · 丢包: ${
                    peer.lossRate?.let { "${(it * 100).roundToInt()}%" } ?: "-"
                }",
                style = MaterialTheme.typography.bodySmall,
            )
            if (peer.txBps != null || peer.rxBps != null) {
                Text(
                    text = "实时速率: ↑ ${formatBps(peer.txBps ?: 0)} · ↓ ${formatBps(peer.rxBps ?: 0)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (expanded) {
                StatusPill(
                    text = if (peer.agentTools.isNotEmpty()) "智能体工具：${peer.agentTools.joinToString(" / ")}" else "未声明智能体工具",
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                InfoRow("节点 ID", peer.nodeId)
                InfoRow("下一跳", peer.nextHop?.takeIf { it.isNotBlank() } ?: "无（直连或未建立）")
                InfoRow("NAT 类型", peer.natType?.takeIf { it.isNotBlank() } ?: "未知")
                InfoRow("直连模式", peer.directMode?.takeIf { it.isNotBlank() } ?: "无")
                InfoRow("直连出口占比", "${(peer.directEgressRatio * 100).roundToInt()}%")
                InfoRow("网关能力", if (peer.isGateway) "支持出口/子网" else "无")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = { onOpenRemoteDesktop(peer) },
                        enabled = peer.up && !peer.virtualIpv4.isNullOrBlank(),
                    ) {
                        Text("远程桌面")
                    }
                    TextButton(
                        onClick = {
                            val ip = peer.virtualIpv4 ?: return@TextButton
                            clipboard.setText(AnnotatedString(ip))
                            onCopiedNotice("已复制虚拟 IP")
                        },
                        enabled = !peer.virtualIpv4.isNullOrBlank(),
                    ) {
                        Text("复制虚拟 IP")
                    }
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(peer.nodeId))
                            onCopiedNotice("已复制节点 ID")
                        },
                    ) {
                        Text("复制节点 ID")
                    }
                }
            } else {
                Text(
                    text = "点击展开诊断详情与复制操作",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}

private fun formatBps(bps: Long): String = when {
    bps >= 1_000_000 -> String.format(java.util.Locale.US, "%.1f Mbps", bps / 1_000_000.0)
    bps >= 1_000 -> String.format(java.util.Locale.US, "%.1f Kbps", bps / 1_000.0)
    else -> "$bps bps"
}
