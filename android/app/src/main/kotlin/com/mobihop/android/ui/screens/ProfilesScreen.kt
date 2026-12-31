package com.mobihop.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.api.NetworkProfile
import com.mobihop.android.ui.NodeUiState
import com.mobihop.android.ui.components.EmptyStateCard
import com.mobihop.android.ui.components.InfoRow
import com.mobihop.android.ui.components.StatusPill

@Composable
fun ProfilesScreen(
    state: NodeUiState,
    onActivateProfile: (NetworkProfile) -> Unit,
    onDeleteProfile: (NetworkProfile) -> Unit,
    onOpenCreate: () -> Unit,
    onOpenJoin: () -> Unit,
) {
    val catalog = state.catalog
    val profiles = catalog?.profiles.orEmpty()
    var deleteTarget by remember { mutableStateOf<NetworkProfile?>(null) }
    var expandedProfileId by remember { mutableStateOf<String?>(null) }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { Text("删除网络档案") },
            text = {
                Text(
                    "确认删除「${target.name}」？\n" +
                        "将移除本地保存的该网络配置档案（不直接删除本机身份与全局设置）；当前生效档案不可删除。",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        deleteTarget = null
                        onDeleteProfile(target)
                    },
                ) {
                    Text("删除", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) {
                    Text("取消")
                }
            },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("网络配置档案", style = MaterialTheme.typography.titleSmall)
                Text(
                    text = "每个档案保存独立的网络标识、凭据与不重叠的虚拟网段（/16–/30）；" +
                        if (state.serviceSnapshot.tunAttached) "切换档案时将自动重建虚拟网卡。" else "切换后点击启动节点即可接入。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onOpenCreate,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("新建网络")
                    }
                    OutlinedButton(
                        onClick = onOpenJoin,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("加入网络")
                    }
                }
            }
        }

        if (profiles.isEmpty()) {
            EmptyStateCard(
                title = "尚无保存的网络档案",
                description = "通过「新建网络」或「加入网络」创建首个网络后，会在这里统一管理切换。",
            )
        } else {
            profiles.forEach { profile ->
                val expanded = expandedProfileId == profile.id
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { expandedProfileId = if (expanded) null else profile.id },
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
                                    text = profile.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "${profile.networkName} · ${profile.virtualIpv4}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                            if (profile.active) {
                                StatusPill("当前生效")
                            } else if (profile.temporary) {
                                StatusPill(
                                    "临时",
                                    MaterialTheme.colorScheme.tertiaryContainer,
                                    MaterialTheme.colorScheme.onTertiaryContainer,
                                )
                            }
                        }

                        val portText = profile.listenPort?.toString() ?: "自动"
                        Text(
                            text = "Seed ${profile.seedCount} · 中继 ${profile.relayCount} · UDP 端口 $portText" +
                                if (profile.joinedFromInvite) " · 来自邀请" else "",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        if (!profile.conflict.isNullOrBlank()) {
                            Text(
                                text = "网段冲突：${profile.conflict}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }

                        if (expanded) {
                            InfoRow("档案 ID", profile.id.take(16) + "…")
                            InfoRow("虚拟 IP", profile.virtualIpv4)
                            InfoRow("自动分配网段", if (profile.virtualIpv4Auto) "是" else "否")
                            InfoRow("入网凭据", if (profile.pskConfigured) "已配置" else "未配置")
                            InfoRow("场景/图标", "${profile.scenario.ifBlank { "-" }} / ${profile.icon.ifBlank { "-" }}")
                            profile.edgeUrl?.takeIf { it.isNotBlank() }?.let { edge ->
                                InfoRow("边缘房间", edge)
                            }
                            if (profile.seeds.isNotEmpty()) {
                                InfoRow("Seed 列表", profile.seeds.joinToString(", ") { it.addr })
                            }
                            if (profile.relays.isNotEmpty()) {
                                InfoRow("中继列表", profile.relays.joinToString(", ") { it.addr })
                            }
                            if (profile.expiresAtMs != null) {
                                InfoRow("过期时间", "${profile.expiresAtMs}（临时档案）")
                            }
                        } else {
                            Text(
                                text = "点击展开档案详情",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }

                        if (!profile.active) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    onClick = { onActivateProfile(profile) },
                                    enabled = !state.busyAction,
                                ) {
                                    Text(if (state.serviceSnapshot.tunAttached) "切换并重建虚拟网卡" else "切换为此网络")
                                }
                                TextButton(
                                    onClick = { deleteTarget = profile },
                                    enabled = !state.busyAction,
                                ) {
                                    Text("删除", color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 当前运行配置只读摘要（专业编辑统一在完整控制台）
        state.config?.let { cfg ->
            Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("当前运行配置（只读）", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "以下为节点当前生效配置的只读摘要；修改请在完整控制台中操作。",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    InfoRow("网络名", cfg.networkName.ifBlank { "-" })
                    InfoRow("节点别名", cfg.nodeAlias?.ifBlank { "-" } ?: "-")
                    InfoRow("UDP 监听", cfg.listen.ifBlank { "-" })
                    InfoRow("TCP 监听", cfg.tcpListen?.ifBlank { "-" } ?: "未启用")
                    InfoRow("虚拟 IPv4", cfg.virtualIpv4?.takeIf { it.isNotBlank() } ?: "-")
                    InfoRow("MTU", cfg.mtu.toString())
                    InfoRow("统一隧道", if (cfg.unifiedTunnel) "是" else "否")
                    InfoRow("出口节点", cfg.exitNode?.takeIf { it.isNotBlank() } ?: "未配置")
                    InfoRow("边缘房间", cfg.edgeUrl?.takeIf { it.isNotBlank() } ?: "未配置")
                    InfoRow(
                        "控制面",
                        cfg.controlEndpoint?.takeIf { it.isNotBlank() }?.let { endpoint ->
                            if (endpoint.startsWith("http://") || endpoint.startsWith("https://")) {
                                endpoint
                            } else {
                                "已配置（受管端点）"
                            }
                        } ?: "未配置",
                    )
                    if (cfg.dnsUpstreams.isNotEmpty()) {
                        InfoRow("DNS 上游", cfg.dnsUpstreams.joinToString(", "))
                    }
                    val applyText = when {
                        cfg.liveApply?.requiresRestart == true -> "可用（部分字段需重启）"
                        cfg.liveApply?.appliedLive == true -> "可热更新"
                        else -> "需重启"
                    }
                    InfoRow("配置版本", "r${cfg.revision.take(10)}（$applyText）")
                }
            }
        }

        val occupied = catalog?.occupied.orEmpty()
        if (occupied.isNotEmpty()) {
            Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("已占用网段（隔离依据）", style = MaterialTheme.typography.titleSmall)
                    occupied.forEach { item ->
                        Text(
                            text = "${item.cidr} (${item.source}: ${item.label})",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}
