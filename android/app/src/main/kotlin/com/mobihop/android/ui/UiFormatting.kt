package com.mobihop.android.ui

import com.mobihop.android.api.DoctorCheck
import com.mobihop.android.api.EventEntry
import com.mobihop.android.api.PeerInfo

enum class PeerFilter(val label: String) {
    All("全部"),
    Online("在线"),
    Direct("直连"),
    Relay("中继/跳转"),
    Offline("离线"),
}

enum class EventFilter(val label: String) {
    All("全部"),
    Issues("异常"),
    Network("组网"),
    Agent("协同"),
}

fun isLocalPeer(peer: PeerInfo, localNodeId: String?): Boolean =
    !localNodeId.isNullOrBlank() && peer.nodeId == localNodeId

fun peerDisplayName(peer: PeerInfo): String =
    peer.alias?.takeIf { it.isNotBlank() }
        ?: peer.hostname.takeIf { it.isNotBlank() }
        ?: peer.nodeId.take(10)

fun peerPathTier(peer: PeerInfo): String = when {
    peer.pathTier.equals("peer-relay", ignoreCase = true) -> "peer-relay"
    peer.pathTier.equals("relay", ignoreCase = true) -> "relay"
    peer.direct -> "direct"
    !peer.nextHop.isNullOrBlank() -> "peer-relay"
    else -> "unknown"
}

fun peerPathLabel(peer: PeerInfo, localNodeId: String?): String = when {
    isLocalPeer(peer, localNodeId) -> "本机"
    !peer.up -> "离线"
    peer.subnetMismatch -> "网段冲突"
    else -> when (peerPathTier(peer)) {
        "direct" -> "直连" + (peer.directMode?.takeIf { it.isNotBlank() }?.let { "·$it" } ?: "")
        "peer-relay" -> "对等跳转"
        "relay" -> "中继"
        else -> "未知路径"
    }
}

fun peerMatchesFilter(peer: PeerInfo, localNodeId: String?, filter: PeerFilter): Boolean = when (filter) {
    PeerFilter.All -> true
    PeerFilter.Online -> peer.up
    PeerFilter.Direct -> peer.up && peerPathTier(peer) == "direct"
    PeerFilter.Relay -> peer.up && peerPathTier(peer) != "direct"
    PeerFilter.Offline -> !peer.up
}

fun filterPeers(
    peers: List<PeerInfo>,
    localNodeId: String?,
    filter: PeerFilter,
    query: String = "",
): List<PeerInfo> {
    val q = query.trim().lowercase()
    return peers
        .filter { peerMatchesFilter(it, localNodeId, filter) }
        .filter { peer ->
            if (q.isEmpty()) {
                true
            } else {
                listOf(
                    peer.alias.orEmpty(),
                    peer.hostname,
                    peer.nodeId,
                    peer.virtualIpv4.orEmpty(),
                    peer.osArch,
                ).any { it.lowercase().contains(q) }
            }
        }
        .sortedWith(
            compareBy<PeerInfo> { !it.up }
                .thenBy { it.subnetMismatch }
                .thenBy { peerDisplayName(it).lowercase() },
        )
}

fun sortedPeers(peers: List<PeerInfo>): List<PeerInfo> = filterPeers(peers, null, PeerFilter.All)

fun eventMatchesQuery(event: EventEntry, query: String): Boolean {
    val q = query.trim().lowercase()
    if (q.isEmpty()) return true
    return listOf(event.kind, event.message, event.peer.orEmpty(), event.detail.orEmpty(), event.severity)
        .any { it.lowercase().contains(q) }
}

fun eventMatchesFilter(event: EventEntry, filter: EventFilter): Boolean {
    val kind = event.kind.lowercase()
    return when (filter) {
        EventFilter.All -> true
        EventFilter.Issues -> event.severity.equals("error", true) || event.severity.equals("warning", true)
        EventFilter.Network -> !isAgentEventKind(kind)
        EventFilter.Agent -> isAgentEventKind(kind)
    }
}

private fun isAgentEventKind(kind: String): Boolean =
    listOf("agent", "approval", "audit", "host", "mcp", "tool", "sandbox").any { kind.contains(it) }

fun filterEvents(events: List<EventEntry>, filter: EventFilter, query: String = ""): List<EventEntry> =
    events.filter { eventMatchesFilter(it, filter) && eventMatchesQuery(it, query) }

fun doctorChecksForDisplay(checks: List<DoctorCheck>, onlyIssues: Boolean): List<DoctorCheck> {
    val filtered = if (onlyIssues) checks.filter { it.severity.equals("error", true) || it.severity.equals("warning", true) } else checks
    return filtered.sortedBy { severityRank(it.severity) }
}

private fun severityRank(severity: String): Int = when (severity.lowercase()) {
    "error" -> 0
    "warning" -> 1
    "info" -> 2
    "ok" -> 3
    else -> 4
}

fun doctorSeverityLabel(severity: String): String = when (severity.lowercase()) {
    "ok" -> "通过"
    "info" -> "提示"
    "warning" -> "警告"
    "error" -> "严重"
    else -> severity
}

fun doctorGradeLabel(grade: String): String = when (grade.lowercase()) {
    "excellent" -> "优秀"
    "good" -> "良好"
    "fair" -> "一般"
    "poor" -> "较差"
    "critical" -> "危险"
    else -> grade
}
