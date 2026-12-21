package com.mobihop.android.api

import kotlinx.serialization.Serializable

@Serializable
data class ApiErrorBody(
    val code: String = "unknown",
    val message: String = "",
)

class ControlApiException(
    val statusCode: Int,
    val errorCode: String,
    override val message: String,
) : Exception(message)

@Serializable
data class RelayLimitSnapshot(
    val maxBytesPerWindow: Long = 0,
    val maxPacketsPerWindow: Long = 0,
    val windowMs: Long = 0,
    val maxBps: Long = 0,
    val rejectedPackets: Long = 0,
)

@Serializable
data class HandshakeHealth(
    val ok: Long = 0,
    val rejected: Long = 0,
    val noiseFailed: Long = 0,
    val initReceived: Long = 0,
    val timeouts: Long = 0,
    val pending: Long = 0,
    val rekeyExhausted: Long = 0,
    val deferred: Long = 0,
    val deferredDropped: Long = 0,
    val decryptAttempts: Long = 0,
    val keyConfirmed: Long = 0,
    val keyMismatch: Long = 0,
    val sessionMissing: Long = 0,
    val decryptFailures: Long = 0,
    val sessionReset: Long = 0,
    val pqOk: Long = 0,
    val pqFallback: Long = 0,
    val pqFailed: Long = 0,
)

@Serializable
data class BootstrapPeer(
    val addr: String,
    val nodeId: String,
    val connected: Boolean = false,
)

@Serializable
data class ControlStatusSnapshot(
    val reachable: Boolean = false,
    val aclVersion: Long? = null,
    val deviceStatus: String? = null,
    val revoked: Boolean = false,
    val lastError: String = "",
)

@Serializable
data class EdgeRoomSnapshot(
    val configured: Boolean = false,
    val endpoint: String? = null,
    val connected: Boolean = false,
    val peers: Int = 0,
    val lastError: String? = null,
    val lastConnectedMs: Long? = null,
    val reconnects: Long = 0,
)

@Serializable
data class BootstrapRelayStatus(
    val addr: String,
    val nodeId: String? = null,
    val source: String = "",
    val resolved: String? = null,
    val lastResolvedMs: Long? = null,
    val error: String? = null,
)

@Serializable
data class BootstrapSnapshot(
    val pinsFile: String = "",
    val relays: List<BootstrapRelayStatus> = emptyList(),
)

@Serializable
data class StunProbeSnapshot(
    val state: String = "disabled",
    val natType: String? = null,
    val confidence: String? = null,
    val mapping: String? = null,
    val filtering: String? = null,
    val mapped: String? = null,
    val serversOk: Int = 0,
    val serversTotal: Int = 0,
    val elapsedMs: Long = 0,
    val mappedVariants: Int = 0,
    val observed: List<String> = emptyList(),
)

@Serializable
data class PathAccounting(
    val rxTotal: Long = 0,
    val directRx: Long = 0,
    val relayRx: Long = 0,
    val relayViaRx: Long = 0,
    val legMissingRx: Long = 0,
    val probeRx: Long = 0,
    val undecodableRx: Long = 0,
    val plainRx: Long = 0,
    val unknownRx: Long = 0,
    val directTx: Long = 0,
    val egressDirect: Long = 0,
    val egressRelay: Long = 0,
    val egressTransit: Long = 0,
    val egressWsRelay: Long = 0,
    val directRouteBypass: Long = 0,
    val directCandidateHits: Long = 0,
    val relayForwarded: Long = 0,
)

@Serializable
data class StatusSnapshot(
    val nodeId: String = "",
    val networkName: String = "",
    val knownNodes: Int = 0,
    val linkCount: Int = 0,
    val blockedPeers: List<String> = emptyList(),
    val relayLimit: RelayLimitSnapshot? = null,
    val natTypeDetected: String? = null,
    val natTypeDeclared: String? = null,
    val pathTier: String? = null,
    val rttMs: Double? = null,
    val lossRate: Double? = null,
    val relayName: String? = null,
    val networkEnabled: Boolean = true,
    val handshake: HandshakeHealth? = null,
    val bootstrapPeers: List<BootstrapPeer> = emptyList(),
    val pathAccounting: PathAccounting? = null,
    val stunProbe: StunProbeSnapshot? = null,
    val control: ControlStatusSnapshot? = null,
    val bootstrap: BootstrapSnapshot? = null,
    val edgeRoom: EdgeRoomSnapshot? = null,
)

@Serializable
data class PeerInfo(
    val nodeId: String,
    val hostname: String = "",
    val alias: String? = null,
    val aliasConflict: Boolean = false,
    val osArch: String = "",
    val virtualIpv4: String? = null,
    val virtualIpv6: String? = null,
    val subnetMismatch: Boolean = false,
    val nextHop: String? = null,
    val direct: Boolean = false,
    val directEgressRatio: Double = 0.0,
    val lastDirectTxAtMs: Long? = null,
    val rttMs: Int? = null,
    val lossRate: Double? = null,
    val pathTier: String? = null,
    val directMode: String? = null,
    val isGateway: Boolean = false,
    val agentTools: List<String> = emptyList(),
    val natType: String? = null,
    val up: Boolean = false,
    val txBps: Long? = null,
    val rxBps: Long? = null,
)

@Serializable
data class PeersResponse(
    val peers: List<PeerInfo> = emptyList(),
)

@Serializable
data class RouteEntry(
    val prefix: String,
    val nodeId: String,
    val nextHop: String? = null,
    val kind: String = "host",
    val source: String = "saved",
)

@Serializable
data class RoutesResponse(
    val routes: List<RouteEntry> = emptyList(),
)

@Serializable
data class EventEntry(
    val seq: Long,
    val tsMs: Long,
    val kind: String,
    val severity: String,
    val peer: String? = null,
    val instanceId: String? = null,
    val message: String,
    val detail: String? = null,
)

@Serializable
data class EventsResponse(
    val events: List<EventEntry> = emptyList(),
    val total: Long = 0,
    val dropped: Long = 0,
    val capacity: Int = 0,
)

@Serializable
data class NodeConfigSeed(
    val addr: String,
    val nodeId: String,
    val identityPubkey: String? = null,
    val ws: String? = null,
    val wsFingerprint: String? = null,
    val wsOnly: Boolean = false,
    val wsConnectIp: String? = null,
    val wsInsecureSkipVerify: Boolean? = null,
    val tcp: Boolean = false,
)

@Serializable
data class NodeConfigRelay(
    val addr: String,
    val nodeId: String,
    val priority: Int = 0,
    val blind: Boolean = false,
    val tcp: Boolean = false,
)

@Serializable
data class NodeConfigApplyInfo(
    val appliedLive: Boolean = false,
    val requiresRestart: Boolean = false,
    val liveFields: List<String> = emptyList(),
    val restartFields: List<String> = emptyList(),
    val note: String = "",
)

@Serializable
data class NodeConfigSnapshot(
    val revision: String = "",
    val networkName: String = "",
    val nodeAlias: String? = null,
    val listen: String = "[::]:0",
    val tcpListen: String? = null,
    val virtualIpv4: String? = null,
    val virtualIpv6: String? = null,
    val virtualIpv4Auto: Boolean = false,
    val seeds: List<NodeConfigSeed> = emptyList(),
    val relays: List<NodeConfigRelay> = emptyList(),
    val pskConfigured: Boolean = false,
    val relayTokenConfigured: Boolean = false,
    val updatedAtMs: Long? = null,
    val rollbackAvailable: Boolean = false,
    val liveApply: NodeConfigApplyInfo? = null,
    val mtu: Int = 1384,
    val portMapping: String = "off",
    val portMappingLeaseSecs: Int? = null,
    val portMappingGateway: String? = null,
    val unifiedTunnel: Boolean = false,
    val exitCapability: String? = null,
    val exitNode: String? = null,
    val controlEndpoint: String? = null,
    val controlEnrollmentConfigured: Boolean = false,
    val edgeUrl: String? = null,
    val edgeConnectIp: String? = null,
    val monitoringEnabled: Boolean = false,
    val monitoringEndpoint: String? = null,
    val monitoringTokenConfigured: Boolean = false,
    val monitoringIntervalSecs: Long = 30,
    val staticRoutes: List<String> = emptyList(),
    val dnsUpstreams: List<String> = emptyList(),
)

@Serializable
data class NodeRuntimeRequest(
    val action: String,
    val confirm: Boolean = true,
)

@Serializable
data class NodeRuntimeStatus(
    val enabled: Boolean = false,
    val state: String = "paused",
    val supportsRestart: Boolean = false,
    val detail: String? = null,
)

@Serializable
data class ProfileScenario(
    val id: String,
    val name: String,
    val hint: String = "",
    val icon: String = "home",
)

@Serializable
data class OccupiedCidr(
    val cidr: String,
    val source: String,
    val label: String,
)

@Serializable
data class NetworkProfile(
    val id: String,
    val name: String,
    val scenario: String = "default",
    val icon: String = "home",
    val color: String = "#1D70B8",
    val networkName: String,
    val virtualIpv4: String,
    val virtualIpv4Auto: Boolean = false,
    val pskConfigured: Boolean = false,
    val seedCount: Int = 0,
    val relayCount: Int = 0,
    val relays: List<NodeConfigRelay> = emptyList(),
    val seeds: List<NodeConfigSeed> = emptyList(),
    val edgeUrl: String? = null,
    val listenPort: Int? = null,
    val active: Boolean = false,
    val conflict: String? = null,
    val temporary: Boolean = false,
    val joinedFromInvite: Boolean = false,
    val expiresAtMs: Long? = null,
    val createdAtMs: Long = 0,
    val updatedAtMs: Long = 0,
)

@Serializable
data class NetworkProfileCatalog(
    val profiles: List<NetworkProfile> = emptyList(),
    val activeId: String? = null,
    val currentNetworkName: String? = null,
    val suggestedVirtualIpv4: String = "10.66.2.1/24",
    val occupied: List<OccupiedCidr> = emptyList(),
    val scenarios: List<ProfileScenario> = emptyList(),
)

@Serializable
data class NetworkProfileCreateRequest(
    val name: String,
    val scenario: String? = null,
    val icon: String? = null,
    val color: String? = null,
    val networkName: String? = null,
    val psk: String? = null,
    val virtualIpv4: String? = null,
    val relays: List<NodeConfigRelay>? = null,
    val edgeUrl: String? = null,
    val listenPort: Int? = null,
    val confirm: Boolean = true,
)

@Serializable
data class NetworkProfileActivateRequest(
    val confirm: Boolean = true,
    val expectedRevision: String? = null,
)

@Serializable
data class NetworkProfileActivateResult(
    val catalog: NetworkProfileCatalog,
    val snapshot: NodeConfigSnapshot,
    val apply: NodeConfigApplyInfo,
)

@Serializable
data class NodeJoinRequest(
    val link: String,
    val confirm: Boolean = true,
    val virtualIpv4: String? = null,
)

@Serializable
data class NodeJoinResult(
    val snapshot: NodeConfigSnapshot,
    val apply: NodeConfigApplyInfo,
    val networkName: String,
    val seedCount: Int = 0,
    val relayCount: Int = 0,
    val edgeRoomCount: Int = 0,
)

@Serializable
data class DoctorSummary(
    val ok: Int = 0,
    val info: Int = 0,
    val warning: Int = 0,
    val error: Int = 0,
)

@Serializable
data class DoctorAction(
    val id: String,
    val label: String,
    val description: String = "",
    val risk: String = "low",
    val kind: String = "runtime_action",
    val presetId: String? = null,
    val runtimeOp: String? = null,
    val requiresRestart: Boolean = false,
)

@Serializable
data class DoctorCheck(
    val id: String,
    val category: String,
    val title: String,
    val severity: String,
    val summary: String,
    val evidence: List<String> = emptyList(),
    val suggestion: String? = null,
    val actions: List<DoctorAction> = emptyList(),
)

@Serializable
data class DoctorReport(
    val id: String,
    val generatedAtMs: Long,
    val durationMs: Long,
    val score: Int,
    val grade: String,
    val checks: List<DoctorCheck> = emptyList(),
    val summary: DoctorSummary = DoctorSummary(),
    val platform: String = "android",
    val appVersion: String = "",
    val nodeId: String? = null,
    val networkName: String? = null,
    val note: String = "",
)

@Serializable
data class CapabilityFeature(
    val label: String,
    val status: String,
    val summary: String = "",
    val reason: String? = null,
    val phase: String? = null,
    val writable: Boolean = false,
    val surfaces: List<String> = emptyList(),
)

@Serializable
data class CapabilitySnapshot(
    val api: String = "",
    val schemaVersion: Int = 1,
    val version: String = "",
    val features: Map<String, CapabilityFeature> = emptyMap(),
)

data class DiagBundleResult(
    val fileName: String,
    val bytes: ByteArray,
)
