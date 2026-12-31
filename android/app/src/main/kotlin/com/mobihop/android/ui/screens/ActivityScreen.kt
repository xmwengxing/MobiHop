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
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mobihop.android.ui.EventFilter
import com.mobihop.android.ui.NodeUiState
import com.mobihop.android.ui.components.EmptyStateCard
import com.mobihop.android.ui.components.InfoRow
import com.mobihop.android.ui.components.StatusPill
import com.mobihop.android.ui.filterEvents
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ActivityScreen(
    state: NodeUiState,
    onOpenFullConsole: () -> Unit,
    onRefresh: () -> Unit = {},
) {
    val formatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    var showAllRoutes by remember { mutableStateOf(false) }
    var eventFilter by remember { mutableStateOf(EventFilter.All) }
    var eventQuery by remember { mutableStateOf("") }
    val visibleEvents = filterEvents(state.events.asReversed(), eventFilter, eventQuery)
    val routes = state.routes

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 路由与出口只读卡（写开关收进完整控制台）
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("路由与出口摘要（只读）", style = MaterialTheme.typography.titleSmall)
                    StatusPill(
                        text = "路由 ${routes.size}",
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
                Text(
                    text = "当前出口节点：${state.config?.exitNode?.takeIf { it.isNotBlank() } ?: "未启用（只接管网格网段）"}",
                    style = MaterialTheme.typography.bodySmall,
                )
                if (routes.isEmpty()) {
                    Text(
                        text = "当前无活跃 Mesh 路由条目。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    val shown = if (showAllRoutes) routes else routes.take(12)
                    shown.forEach { r ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${r.prefix} → ${r.nodeId.take(8)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(
                                text = "${r.kind}/${r.source}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (routes.size > 12) {
                        TextButton(onClick = { showAllRoutes = !showAllRoutes }) {
                            Text(if (showAllRoutes) "收起，仅看前 12 条" else "展开全部 ${routes.size} 条路由")
                        }
                    }
                }
                OutlinedButton(
                    onClick = onOpenFullConsole,
                    enabled = state.endpoint != null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("在完整控制台管理路由与出口")
                }
            }
        }

        // 事件时间线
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
                    Text("实时事件时间线", style = MaterialTheme.typography.titleSmall)
                    TextButton(onClick = onRefresh) {
                        Text("刷新")
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    EventFilter.entries.forEach { item ->
                        FilterChip(
                            selected = eventFilter == item,
                            onClick = { eventFilter = item },
                            label = { Text(item.label) },
                        )
                    }
                }
                OutlinedTextField(
                    value = eventQuery,
                    onValueChange = { eventQuery = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("搜索事件关键字 / 对端 / 类型") },
                )
                Text(
                    text = "显示 ${visibleEvents.size} / 共 ${state.events.size} 条（最新在前）",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (state.events.isEmpty()) {
                    EmptyStateCard(
                        title = "暂无事件记录",
                        description = "节点启动、握手、路径切换与准入审批事件会实时出现在这里。",
                    )
                } else if (visibleEvents.isEmpty()) {
                    EmptyStateCard(
                        title = "没有符合筛选条件的事件",
                        description = "可清空搜索关键词或切换事件类型。",
                    )
                } else {
                    visibleEvents.take(60).forEach { ev ->
                        val isError = ev.severity.equals("error", true)
                        val isWarning = ev.severity.equals("warning", true)
                        val container = when {
                            isError -> MaterialTheme.colorScheme.errorContainer
                            isWarning -> MaterialTheme.colorScheme.tertiaryContainer
                            else -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                        }
                        val content = when {
                            isError -> MaterialTheme.colorScheme.onErrorContainer
                            isWarning -> MaterialTheme.colorScheme.onTertiaryContainer
                            else -> MaterialTheme.colorScheme.onSurface
                        }
                        Surface(
                            color = container,
                            contentColor = content,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "[${ev.kind}] ${ev.severity}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = formatter.format(Date(ev.tsMs)),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                Text(
                                    text = ev.message,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (!ev.peer.isNullOrBlank()) {
                                    Text(
                                        text = "对端 ${ev.peer}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                ev.detail?.takeIf { it.isNotBlank() }?.let { detail ->
                                    Text(
                                        text = detail,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 3,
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
