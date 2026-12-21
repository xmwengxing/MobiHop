package com.mobihop.android.api

/**
 * 手机端节点核心状态机。
 */
enum class NodeLifecyclePhase {
    /** 未配置网络：尚未创建或加入任何网络。 */
    NotJoined,

    /** 已入网但数据面未启动（或已手动停止 / 系统 VPN 被撤销）。 */
    JoinedIdle,

    /** 正在启动节点、建立虚拟网卡并挂载 TUN。 */
    Starting,

    /** 已入网并处于控制面准入等待批准状态。 */
    WaitingApproval,

    /** 节点运行中且虚拟网卡已挂载。 */
    Running,

    /** 启动、挂载或控制面异常。 */
    Error,
}

data class NodeStateInput(
    val serviceRunning: Boolean,
    val starting: Boolean,
    val tunAttached: Boolean,
    val lastError: String?,
    val config: NodeConfigSnapshot?,
    val runtime: NodeRuntimeStatus?,
    val status: StatusSnapshot?,
    val catalog: NetworkProfileCatalog?,
)

object NodeLifecycleReducer {
    fun derive(input: NodeStateInput): NodeLifecyclePhase {
        if (!input.lastError.isNullOrBlank()) {
            return NodeLifecyclePhase.Error
        }
        if (input.starting) {
            return NodeLifecyclePhase.Starting
        }
        val controlDeviceStatus = input.status?.control?.deviceStatus?.lowercase()
        val awaitingApproval = controlDeviceStatus == "pending" || controlDeviceStatus == "waiting_approval"
        val configured = hasConfiguredNetwork(input.config, input.catalog)
        if (!configured) {
            return NodeLifecyclePhase.NotJoined
        }
        // 只有节点确实在运行时的 pending 才是「等待准入」；服务停止后残留的旧状态
        // 应按已入网待机展示，避免出现「等待批准」却已停止的自相矛盾状态。
        if (input.serviceRunning && awaitingApproval) {
            return NodeLifecyclePhase.WaitingApproval
        }
        if (input.serviceRunning && input.tunAttached && input.runtime?.enabled == true) {
            return NodeLifecyclePhase.Running
        }
        if (input.serviceRunning && !input.tunAttached && input.runtime?.enabled == true) {
            return NodeLifecyclePhase.Starting
        }
        return NodeLifecyclePhase.JoinedIdle
    }

    fun hasConfiguredNetwork(
        config: NodeConfigSnapshot?,
        catalog: NetworkProfileCatalog?,
    ): Boolean {
        if (config != null && config.networkName.isNotBlank() && config.pskConfigured) {
            return true
        }
        if (catalog != null && catalog.profiles.isNotEmpty()) {
            return true
        }
        return false
    }

    fun nextActionHint(phase: NodeLifecyclePhase, networkName: String?): String = when (phase) {
        NodeLifecyclePhase.NotJoined -> "当前未加入任何网络；点击「创建网络」或「加入网络」开始。"
        NodeLifecyclePhase.JoinedIdle -> {
            val label = networkName?.takeIf { it.isNotBlank() } ?: "当前网络"
            "已配置「$label」，点击「启动节点」建立虚拟网卡并接入网格。"
        }
        NodeLifecyclePhase.Starting -> "正在启动节点并建立虚拟网卡，请稍候…"
        NodeLifecyclePhase.WaitingApproval -> "网络已开启设备准入，等待管理员批准当前设备加入。"
        NodeLifecyclePhase.Running -> {
            val label = networkName?.takeIf { it.isNotBlank() } ?: "网格"
            "正在运行「$label」；可在下方查看对端、拓扑或进入完整控制台。"
        }
        NodeLifecyclePhase.Error -> "节点出现异常，请查看下方错误信息或重连。"
    }
}
