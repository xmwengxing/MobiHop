package com.mobihop.android.ui

import com.mobihop.android.api.NodeConfigSnapshot
import com.mobihop.android.api.NodeLifecyclePhase
import com.mobihop.android.api.NodeRuntimeStatus
import com.mobihop.android.api.StatusSnapshot
import com.mobihop.android.core.NativeEndpoint
import com.mobihop.android.vpn.ServiceRuntimeSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeUiStateTest {
    @Test
    fun stateDerivesRunningAndDiagnosticsSummary() {
        val ep = NativeEndpoint(
            handle = 1L,
            nodeId = "0123456789abcdef",
            apiAddr = "127.0.0.1:41234",
            udpAddr = "[::]:52018",
            token = "tok",
            tunAttached = true,
        )
        val state = NodeUiState(
            serviceBound = true,
            serviceSnapshot = ServiceRuntimeSnapshot(
                endpoint = ep,
                tunAttached = true,
                foregroundActive = true,
                activeCidr = "10.66.12.1/24",
            ),
            config = NodeConfigSnapshot(
                networkName = "mobi-123456",
                pskConfigured = true,
                virtualIpv4 = "10.66.12.1/24",
            ),
            runtime = NodeRuntimeStatus(enabled = true, state = "running"),
            status = StatusSnapshot(
                nodeId = "0123456789abcdef",
                networkName = "mobi-123456",
                pathTier = "direct",
                linkCount = 2,
            ),
        )
        assertEquals(NodeLifecyclePhase.Running, state.phase)
        assertEquals("mobi-123456", state.activeNetworkName)
        val diag = state.buildDiagnosticsText()
        assertTrue(diag.contains("phase=Running"))
        assertTrue(diag.contains("tunAttached=true"))
        assertTrue(diag.contains("links=2"))
    }
}
