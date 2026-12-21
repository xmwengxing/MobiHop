package com.mobihop.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.HealthAndSafety
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.ui.NodeUiState

@Composable
fun DoctorScreen(
    state: NodeUiState,
    onRunDoctor: () -> Unit,
    onExportDiagnostics: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
) {
    val report = state.doctor

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 本机身份与核心版本
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("本机节点身份与核心", style = MaterialTheme.typography.titleSmall)
                Text(
                    text = "NodeId：${state.endpoint?.nodeId ?: state.status?.nodeId ?: "-"}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                )
                val ver = state.nativeVersion
                if (ver != null) {
                    Text(
                        text = "原生核心：${ver.version} (${ver.abi} / ${ver.os})",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Text(
                    text = "本地控制 API：${state.endpoint?.apiAddr ?: "-"}（仅回环 Bearer 鉴权）",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val batteryText = when (state.isIgnoringBatteryOptimizations) {
                        true -> "后台电池优化：已豁免（可稳定保活）"
                        false -> "后台电池优化：受限（建议允许后台运行）"
                        null -> "后台电池优化：未检测"
                    }
                    Text(
                        text = batteryText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    if (state.isIgnoringBatteryOptimizations == false) {
                        androidx.compose.material3.TextButton(onClick = onRequestBatteryOptimization) {
                            Text("去豁免")
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onRunDoctor,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.HealthAndSafety, contentDescription = null)
                        Text(" 一键体检")
                    }
                    OutlinedButton(
                        onClick = onExportDiagnostics,
                        enabled = !state.busyAction && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.Share, contentDescription = null)
                        Text(" 分享诊断包")
                    }
                }
            }
        }

        if (report == null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("尚未运行网络体检", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "点击「一键体检」将由嵌入式节点真实检测身份密钥、TUN、地址冲突、路由、STUN 与安全基线。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "体检评分：${report.score} 分",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        AssistChip(onClick = {}, label = { Text(gradeLabel(report.grade)) })
                    }
                    Text(
                        text = "通过 ${report.summary.ok} · 提示 ${report.summary.info} · 警告 ${report.summary.warning} · 严重 ${report.summary.error}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (report.note.isNotBlank()) {
                        Text(
                            text = report.note,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            report.checks.forEach { chk ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = chk.title,
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = severityLabel(chk.severity),
                                style = MaterialTheme.typography.labelMedium,
                                color = when (chk.severity) {
                                    "error" -> MaterialTheme.colorScheme.error
                                    "warning" -> MaterialTheme.colorScheme.tertiary
                                    else -> MaterialTheme.colorScheme.primary
                                },
                            )
                        }
                        Text(text = chk.summary, style = MaterialTheme.typography.bodySmall)
                        chk.evidence.forEach { ev ->
                            Text(
                                text = "• $ev",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (!chk.suggestion.isNullOrBlank()) {
                            Text(
                                text = "建议：${chk.suggestion}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun gradeLabel(grade: String): String = when (grade) {
    "excellent" -> "优秀"
    "good" -> "良好"
    "fair" -> "一般"
    "poor" -> "较差"
    "critical" -> "危险"
    else -> grade
}

private fun severityLabel(sev: String): String = when (sev) {
    "ok" -> "通过"
    "info" -> "提示"
    "warning" -> "警告"
    "error" -> "严重"
    else -> sev
}
