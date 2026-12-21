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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.api.NetworkProfile
import com.mobihop.android.ui.NodeUiState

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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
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
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("尚无保存的网络档案", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "通过「新建网络」或「加入网络」创建首个网络后，会在这里统一管理切换。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            profiles.forEach { profile ->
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
                                AssistChip(onClick = {}, label = { Text("当前生效") })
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
                                    onClick = { onDeleteProfile(profile) },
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

        val occupied = catalog?.occupied.orEmpty()
        if (occupied.isNotEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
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
