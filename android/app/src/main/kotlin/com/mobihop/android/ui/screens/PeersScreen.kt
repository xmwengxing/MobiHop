package com.mobihop.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.api.PeerInfo
import com.mobihop.android.ui.NodeUiState
import kotlin.math.roundToInt

@Composable
fun PeersScreen(state: NodeUiState) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // STUN 与引导节点链路摘要
        Card(modifier = Modifier.fillMaxWidth()) {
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

        if (state.peers.isEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("暂无在线或已知对端", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "节点启动并连通引导节点、自建中继或边缘房间后，对端会显示在这里。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            val localNodeId = state.status?.nodeId ?: state.endpoint?.nodeId
            state.peers.forEach { peer ->
                PeerCard(peer, localNodeId)
            }
        }
    }
}

@Composable
private fun PeerCard(peer: PeerInfo, localNodeId: String?) {
    val displayName = peer.alias?.takeIf { it.isNotBlank() }
        ?: peer.hostname.takeIf { it.isNotBlank() }
        ?: peer.nodeId.take(10)
    val linkBadge = when {
        localNodeId != null && peer.nodeId == localNodeId -> "本机"
        !peer.up -> "离线"
        peer.subnetMismatch -> "网段冲突"
        peer.direct -> "直连 ${peer.directMode ?: ""}".trim()
        peer.pathTier == "peer-relay" -> "对等跳转"
        else -> "中继"
    }

    Card(modifier = Modifier.fillMaxWidth()) {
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
                        text = "${peer.nodeId} · ${peer.osArch}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                AssistChip(onClick = {}, label = { Text(linkBadge) })
            }

            if (peer.subnetMismatch) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                ) {
                    Text(
                        text = "该对端虚拟 IPv4 不在本机 TUN 网段内，控制面可达但 L3 路由不通。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(8.dp),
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
        }
    }
}

private fun formatBps(bps: Long): String = when {
    bps >= 1_000_000 -> String.format(java.util.Locale.US, "%.1f Mbps", bps / 1_000_000.0)
    bps >= 1_000 -> String.format(java.util.Locale.US, "%.1f Kbps", bps / 1_000.0)
    else -> "$bps bps"
}
