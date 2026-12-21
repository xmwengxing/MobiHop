package com.mobihop.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mobihop.android.api.PeerInfo
import com.mobihop.android.api.StatusSnapshot
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

private enum class MiniLinkKind {
    Direct,
    PeerRelay,
    Relay,
    L3Blocked,
    Down,
}

private fun classifyPeerLink(peer: PeerInfo): MiniLinkKind {
    if (!peer.up) return MiniLinkKind.Down
    if (peer.subnetMismatch) return MiniLinkKind.L3Blocked
    if (peer.direct || peer.pathTier == "direct") return MiniLinkKind.Direct
    if (peer.pathTier == "peer-relay" || !peer.nextHop.isNullOrBlank()) return MiniLinkKind.PeerRelay
    return MiniLinkKind.Relay
}

/**
 * 概览页只读 `mini` Canvas 拓扑（对应桌面快速面板 `TopologyCanvas(mode="mini")`）。
 * 只读展示本机、发现的对端与中继枢纽的真实跳点关系，不提供拖拽或写开关。
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TopologyMiniCanvas(
    localNodeId: String,
    networkName: String?,
    peers: List<PeerInfo>,
    status: StatusSnapshot?,
    modifier: Modifier = Modifier,
) {
    val measurer = rememberTextMeasurer()
    val hasRelay = peers.any { classifyPeerLink(it) == MiniLinkKind.Relay } ||
        !status?.relayName.isNullOrBlank() ||
        status?.edgeRoom?.connected == true

    val bgColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
    val labelColor = MaterialTheme.colorScheme.onSurface
    val metaColor = MaterialTheme.colorScheme.onSurfaceVariant
    val primaryColor = MaterialTheme.colorScheme.primary

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Surface(
            color = bgColor,
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier
                .fillMaxWidth()
                .height(210.dp),
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val w = size.width
                    val h = size.height
                    val center = Offset(w / 2f, h / 2f)
                    val gridStep = 28.dp.toPx()
                    val gridColor = metaColor.copy(alpha = 0.12f)
                    var gx = gridStep
                    while (gx < w) {
                        drawLine(gridColor, Offset(gx, 0f), Offset(gx, h), strokeWidth = 1f)
                        gx += gridStep
                    }
                    var gy = gridStep
                    while (gy < h) {
                        drawLine(gridColor, Offset(0f, gy), Offset(w, gy), strokeWidth = 1f)
                        gy += gridStep
                    }

                    val ringRadius = min(w, h) * 0.34f
                    val peerPositions = HashMap<String, Offset>()
                    val totalNodes = peers.size + if (hasRelay) 1 else 0
                    val startAngle = -PI / 2.0

                    val relayPos: Offset? = if (hasRelay) {
                        val angle = startAngle
                        Offset(
                            center.x + (ringRadius * cos(angle)).toFloat(),
                            center.y + (ringRadius * sin(angle)).toFloat(),
                        )
                    } else {
                        null
                    }

                    peers.forEachIndexed { idx, peer ->
                        val slot = idx + if (hasRelay) 1 else 0
                        val angle = startAngle + (2.0 * PI * slot / totalNodes.coerceAtLeast(1))
                        peerPositions[peer.nodeId] = Offset(
                            center.x + (ringRadius * cos(angle)).toFloat(),
                            center.y + (ringRadius * sin(angle)).toFloat(),
                        )
                    }

                    val dashEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f)
                    val directColor = Color(0xFF06B6D4)
                    val peerRelayColor = Color(0xFF0284C7)
                    val relayColor = Color(0xFF8B5CF6)
                    val blockedColor = Color(0xFFD97706)
                    val downColor = Color(0xFF64748B)

                    if (relayPos != null) {
                        drawLine(
                            color = relayColor.copy(alpha = 0.65f),
                            start = center,
                            end = relayPos,
                            strokeWidth = 2.5f,
                            pathEffect = dashEffect,
                        )
                    }

                    peers.forEach { peer ->
                        val target = peerPositions[peer.nodeId] ?: return@forEach
                        val kind = classifyPeerLink(peer)
                        when (kind) {
                            MiniLinkKind.Direct -> drawLine(
                                color = directColor,
                                start = center,
                                end = target,
                                strokeWidth = 3f,
                            )

                            MiniLinkKind.L3Blocked -> drawLine(
                                color = blockedColor,
                                start = center,
                                end = target,
                                strokeWidth = 3f,
                                pathEffect = dashEffect,
                            )

                            MiniLinkKind.PeerRelay -> {
                                val hop = peer.nextHop?.let { peerPositions[it] } ?: center
                                drawLine(
                                    color = peerRelayColor,
                                    start = hop,
                                    end = target,
                                    strokeWidth = 2.5f,
                                    pathEffect = dashEffect,
                                )
                            }

                            MiniLinkKind.Relay -> {
                                val hub = relayPos ?: center
                                drawLine(
                                    color = relayColor,
                                    start = hub,
                                    end = target,
                                    strokeWidth = 2.5f,
                                    pathEffect = dashEffect,
                                )
                            }

                            MiniLinkKind.Down -> drawLine(
                                color = downColor.copy(alpha = 0.5f),
                                start = center,
                                end = target,
                                strokeWidth = 2f,
                                pathEffect = dashEffect,
                            )
                        }
                    }

                    // 绘制 Relay Hub 节点
                    if (relayPos != null) {
                        drawCircle(color = Color(0xFF8B5CF6), radius = 12.dp.toPx(), center = relayPos)
                        drawCircle(
                            color = Color.White.copy(alpha = 0.7f),
                            radius = 12.dp.toPx(),
                            center = relayPos,
                            style = Stroke(width = 1.5.dp.toPx()),
                        )
                        val relayTitle = status?.relayName?.takeIf { it.isNotBlank() }
                            ?: if (status?.edgeRoom?.connected == true) "边缘房间" else "中继"
                        drawNodeLabel(measurer, relayTitle, relayPos + Offset(0f, 15.dp.toPx()), labelColor)
                    }

                    // 绘制对端节点
                    peers.forEach { peer ->
                        val pos = peerPositions[peer.nodeId] ?: return@forEach
                        val nodeColor = when {
                            !peer.up -> downColor
                            peer.subnetMismatch -> blockedColor
                            peer.direct -> directColor
                            else -> primaryColor
                        }
                        drawCircle(color = nodeColor, radius = 11.dp.toPx(), center = pos)
                        val shortName = peer.alias?.takeIf { it.isNotBlank() }
                            ?: peer.hostname.takeIf { it.isNotBlank() }
                            ?: peer.nodeId.take(6)
                        val rttText = peer.rttMs?.let { "${it}ms" }
                        val caption = if (rttText != null) "$shortName · $rttText" else shortName
                        drawNodeLabel(measurer, caption, pos + Offset(0f, 14.dp.toPx()), labelColor)
                    }

                    // 绘制本机中心节点
                    drawCircle(color = primaryColor.copy(alpha = 0.22f), radius = 21.dp.toPx(), center = center)
                    drawCircle(color = primaryColor, radius = 14.dp.toPx(), center = center)
                    drawCircle(
                        color = Color.White,
                        radius = 14.dp.toPx(),
                        center = center,
                        style = Stroke(width = 2.dp.toPx()),
                    )
                    val selfLabel = networkName?.takeIf { it.isNotBlank() }
                        ?.let { "本机 (${localNodeId.take(6)})" }
                        ?: "本机"
                    drawNodeLabel(measurer, selfLabel, center + Offset(0f, 18.dp.toPx()), labelColor)
                }

                if (peers.isEmpty()) {
                    Text(
                        text = if (networkName.isNullOrBlank()) "加入或创建网络后显示实时拓扑" else "暂无发现的在线对端",
                        style = MaterialTheme.typography.bodySmall,
                        color = metaColor,
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .padding(top = 10.dp),
                    )
                }
            }
        }

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            LegendDot(Color(0xFF06B6D4), "直连")
            LegendDot(Color(0xFF0284C7), "对等跳转")
            LegendDot(Color(0xFF8B5CF6), "中继/边缘")
            LegendDot(Color(0xFFD97706), "网段不匹配")
            LegendDot(Color(0xFF64748B), "离线")
        }
    }
}

@Composable
private fun LegendDot(color: Color, label: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Canvas(modifier = Modifier.size(8.dp)) {
            drawCircle(color = color)
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawNodeLabel(
    measurer: TextMeasurer,
    text: String,
    centerTop: Offset,
    color: Color,
) {
    val layout = measurer.measure(
        text = text,
        style = TextStyle(color = color, fontSize = 10.sp),
    )
    val left = (centerTop.x - layout.size.width / 2f)
        .coerceIn(4f, (size.width - layout.size.width - 4f).coerceAtLeast(4f))
    val top = centerTop.y.coerceAtMost((size.height - layout.size.height - 2f).coerceAtLeast(0f))
    drawText(layout, topLeft = Offset(left, top))
}
