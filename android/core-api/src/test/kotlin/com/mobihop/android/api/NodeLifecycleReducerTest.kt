package com.mobihop.android.api

import org.junit.Assert.assertEquals
import org.junit.Test

class NodeLifecycleReducerTest {
    @Test
    fun derivesAllCorePhases() {
        val emptyConfig = NodeConfigSnapshot(networkName = "", pskConfigured = false)
        assertEquals(
            NodeLifecyclePhase.NotJoined,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = false,
                    starting = false,
                    tunAttached = false,
                    lastError = null,
                    config = emptyConfig,
                    runtime = null,
                    status = null,
                    catalog = NetworkProfileCatalog(),
                ),
            ),
        )

        val configured = NodeConfigSnapshot(networkName = "mobi-a1b2c3", pskConfigured = true)
        assertEquals(
            NodeLifecyclePhase.JoinedIdle,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = false,
                    starting = false,
                    tunAttached = false,
                    lastError = null,
                    config = configured,
                    runtime = NodeRuntimeStatus(enabled = false, state = "paused"),
                    status = null,
                    catalog = null,
                ),
            ),
        )

        assertEquals(
            NodeLifecyclePhase.Starting,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = true,
                    starting = true,
                    tunAttached = false,
                    lastError = null,
                    config = configured,
                    runtime = null,
                    status = null,
                    catalog = null,
                ),
            ),
        )

        assertEquals(
            NodeLifecyclePhase.WaitingApproval,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = true,
                    starting = false,
                    tunAttached = true,
                    lastError = null,
                    config = configured,
                    runtime = NodeRuntimeStatus(enabled = true, state = "running"),
                    status = StatusSnapshot(
                        nodeId = "0123456789abcdef",
                        networkName = "mobi-a1b2c3",
                        control = ControlStatusSnapshot(deviceStatus = "pending"),
                    ),
                    catalog = null,
                ),
            ),
        )

        assertEquals(
            NodeLifecyclePhase.Running,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = true,
                    starting = false,
                    tunAttached = true,
                    lastError = null,
                    config = configured,
                    runtime = NodeRuntimeStatus(enabled = true, state = "running"),
                    status = StatusSnapshot(nodeId = "0123456789abcdef", networkName = "mobi-a1b2c3"),
                    catalog = null,
                ),
            ),
        )

        assertEquals(
            NodeLifecyclePhase.Error,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = false,
                    starting = false,
                    tunAttached = false,
                    lastError = "VPN 权限被系统撤销",
                    config = configured,
                    runtime = null,
                    status = null,
                    catalog = null,
                ),
            ),
        )
    }

    @Test
    fun stalePendingStatusDoesNotOutrankStoppedOrUnconfiguredState() {
        val configured = NodeConfigSnapshot(networkName = "mobi-a1b2c3", pskConfigured = true)
        val pendingStatus = StatusSnapshot(
            nodeId = "0123456789abcdef",
            networkName = "mobi-a1b2c3",
            control = ControlStatusSnapshot(deviceStatus = "pending"),
        )
        // 节点已停止但轮询里还留着上一次的 pending：应回到 JoinedIdle 而不是 WaitingApproval。
        assertEquals(
            NodeLifecyclePhase.JoinedIdle,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = false,
                    starting = false,
                    tunAttached = false,
                    lastError = null,
                    config = configured,
                    runtime = NodeRuntimeStatus(enabled = false, state = "paused"),
                    status = pendingStatus,
                    catalog = null,
                ),
            ),
        )
        // 根本没有配置网络时，残留的 pending 也不能把状态推到 WaitingApproval。
        assertEquals(
            NodeLifecyclePhase.NotJoined,
            NodeLifecycleReducer.derive(
                NodeStateInput(
                    serviceRunning = true,
                    starting = false,
                    tunAttached = true,
                    lastError = null,
                    config = NodeConfigSnapshot(networkName = "", pskConfigured = false),
                    runtime = NodeRuntimeStatus(enabled = true, state = "running"),
                    status = pendingStatus,
                    catalog = NetworkProfileCatalog(),
                ),
            ),
        )
    }
}
