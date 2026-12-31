package com.mobihop.android.ui.screens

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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.HealthAndSafety
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.ui.NodeUiState
import com.mobihop.android.ui.components.EmptyStateCard
import com.mobihop.android.ui.components.InfoRow
import com.mobihop.android.ui.components.StatusPill
import com.mobihop.android.ui.doctorChecksForDisplay
import com.mobihop.android.ui.doctorGradeLabel
import com.mobihop.android.ui.doctorSeverityLabel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DoctorScreen(
    state: NodeUiState,
    exporting: Boolean = false,
    onRunDoctor: () -> Unit,
    onExportDiagnostics: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onOpenVpnSettings: () -> Unit,
) {
    val report = state.doctor
    var onlyIssues by remember { mutableStateOf(false) }
    val formatter = remember { SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 本机身份与核心版本
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("本机节点身份与核心", style = MaterialTheme.typography.titleSmall)
                InfoRow("NodeId", state.endpoint?.nodeId ?: state.status?.nodeId ?: "-")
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
                        TextButton(onClick = onRequestBatteryOptimization) {
                            Text("去豁免")
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Always-on VPN / 按应用分流：可在系统 VPN 设置中将 MobiHop 设为始终开启；分流入口位于完整控制台顶栏「分流」。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onOpenVpnSettings) {
                        Text("VPN 设置")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onRunDoctor,
                        enabled = !state.busyAction && !exporting && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.HealthAndSafety, contentDescription = null)
                        Text(if (state.busyAction) " 体检中…" else if (report == null) " 一键体检" else " 重新体检")
                    }
                    OutlinedButton(
                        onClick = onExportDiagnostics,
                        enabled = !state.busyAction && !exporting && state.endpoint != null,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.Share, contentDescription = null)
                        Text(if (exporting) " 导出中…" else " 分享诊断包")
                    }
                }
            }
        }

        if (report == null) {
            EmptyStateCard(
                title = "尚未运行网络体检",
                description = "点击「一键体检」将由嵌入式节点真实检测身份密钥、TUN、地址冲突、路由、STUN 与安全基线。",
            )
        } else {
            val (gradeContainer, gradeContent) = when (report.grade.lowercase()) {
                "excellent", "good" ->
                    MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
                "fair" ->
                    MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
                else ->
                    MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
            }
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
                        Text(
                            text = "体检评分：${report.score} 分",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        StatusPill(doctorGradeLabel(report.grade), gradeContainer, gradeContent)
                    }
                    Text(
                        text = "通过 ${report.summary.ok} · 提示 ${report.summary.info} · 警告 ${report.summary.warning} · 严重 ${report.summary.error}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "生成于 ${formatter.format(Date(report.generatedAtMs))} · 耗时 ${report.durationMs}ms · 应用 ${report.appVersion}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (report.note.isNotBlank()) {
                        Text(
                            text = report.note,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilterChip(
                            selected = !onlyIssues,
                            onClick = { onlyIssues = false },
                            label = { Text("全部 ${report.checks.size}") },
                        )
                        FilterChip(
                            selected = onlyIssues,
                            onClick = { onlyIssues = true },
                            label = { Text("仅看需关注 ${report.summary.error + report.summary.warning}") },
                        )
                    }
                }
            }

            val visibleChecks = doctorChecksForDisplay(report.checks, onlyIssues)
            if (visibleChecks.isEmpty()) {
                EmptyStateCard(
                    title = "所有检查项均通过",
                    description = "当前没有警告或严重项，可点击「重新体检」再次复测。",
                )
            } else {
                visibleChecks.forEach { chk ->
                    val sevText = doctorSeverityLabel(chk.severity)
                    val (sevContainer, sevContent) = when (chk.severity.lowercase()) {
                        "error" ->
                            MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
                        "warning" ->
                            MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
                        "ok" ->
                            MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
                        else ->
                            MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
                    }
                    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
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
                                StatusPill(sevText, sevContainer, sevContent)
                            }
                            Text(
                                text = "类别：${chk.category.ifBlank { "general" }} · ID：${chk.id}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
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
                            if (chk.actions.isNotEmpty()) {
                                Text(
                                    text = "可执行操作（高级项请在完整控制台确认执行）：",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                chk.actions.forEach { act ->
                                    Text(
                                        text = "• ${act.label}${if (act.requiresRestart) "（需重启节点）" else ""}" +
                                            if (act.description.isNotBlank()) " — ${act.description}" else "",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
