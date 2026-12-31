package com.mobihop.android.ui

import com.mobihop.android.api.DoctorCheck
import com.mobihop.android.api.EventEntry
import com.mobihop.android.api.PeerInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UiFormattingTest {
    private fun peer(
        id: String,
        up: Boolean = true,
        direct: Boolean = false,
        pathTier: String? = null,
        alias: String? = null,
        ip: String = "10.99.0.2",
        subnetMismatch: Boolean = false,
    ) = PeerInfo(
        nodeId = id,
        hostname = "host-$id",
        alias = alias,
        virtualIpv4 = ip,
        direct = direct,
        pathTier = pathTier,
        up = up,
        subnetMismatch = subnetMismatch,
    )

    @Test
    fun pathLabelPrefersCanonicalTierAndFlagsLocalAndOffline() {
        val local = peer("self")
        assertEquals("本机", peerPathLabel(local, "self"))
        assertEquals("离线", peerPathLabel(peer("p1", up = false), "self"))
        assertEquals("网段冲突", peerPathLabel(peer("p2", subnetMismatch = true), "self"))
        assertEquals("直连", peerPathLabel(peer("p3", direct = true, pathTier = "direct"), "self"))
        assertEquals("中继", peerPathLabel(peer("p4", pathTier = "relay"), "self"))
        assertEquals("对等跳转", peerPathLabel(peer("p5", pathTier = "peer-relay"), "self"))
    }

    @Test
    fun filterPeersMatchesOnlineDirectRelayAndSearch() {
        val peers = listOf(
            peer("a", direct = true, pathTier = "direct", alias = "mac-mini", ip = "10.99.0.3"),
            peer("b", pathTier = "relay", alias = "nas", ip = "10.99.0.4"),
            peer("c", up = false, alias = "old-win", ip = "10.99.0.5"),
        )
        assertEquals(2, filterPeers(peers, "self", PeerFilter.Online).size)
        assertEquals(listOf("a"), filterPeers(peers, "self", PeerFilter.Direct).map { it.nodeId })
        assertEquals(listOf("b"), filterPeers(peers, "self", PeerFilter.Relay).map { it.nodeId })
        assertEquals(listOf("c"), filterPeers(peers, "self", PeerFilter.Offline).map { it.nodeId })
        assertEquals(listOf("a"), filterPeers(peers, "self", PeerFilter.All, "MAC").map { it.nodeId })
        assertEquals(listOf("b"), filterPeers(peers, "self", PeerFilter.All, "10.99.0.4").map { it.nodeId })
        assertFalse(filterPeers(peers, "self", PeerFilter.All, "missing").isNotEmpty())
    }

    @Test
    fun eventsFilterBySeverityAndAgentKindAndQuery() {
        val events = listOf(
            EventEntry(1, 1000, "peer", "info", message = "peer handshake ok", detail = "direct"),
            EventEntry(2, 2000, "agent", "warning", peer = "a", message = "approval pending"),
            EventEntry(3, 3000, "path", "error", message = "relay timeout"),
        )
        assertEquals(listOf(3L, 2L), filterEvents(events.asReversed(), EventFilter.Issues).map { it.seq })
        assertEquals(listOf(2L), filterEvents(events, EventFilter.Agent).map { it.seq })
        assertEquals(listOf(1L, 3L), filterEvents(events, EventFilter.Network).map { it.seq })
        assertEquals(listOf(1L), filterEvents(events, EventFilter.All, "handshake").map { it.seq })
        assertTrue(eventMatchesQuery(events[1], "pending"))
    }

    @Test
    fun doctorChecksSortErrorsFirstAndFilterIssues() {
        val checks = listOf(
            DoctorCheck("ok1", "general", "ok", "ok", "fine"),
            DoctorCheck("warn1", "network", "warn", "warning", "warn"),
            DoctorCheck("err1", "security", "err", "error", "bad"),
            DoctorCheck("info1", "general", "info", "info", "note"),
        )
        assertEquals(listOf("err1", "warn1", "info1", "ok1"), doctorChecksForDisplay(checks, false).map { it.id })
        assertEquals(listOf("err1", "warn1"), doctorChecksForDisplay(checks, true).map { it.id })
        assertEquals("通过", doctorSeverityLabel("ok"))
        assertEquals("严重", doctorSeverityLabel("error"))
        assertEquals("优秀", doctorGradeLabel("excellent"))
    }
}
