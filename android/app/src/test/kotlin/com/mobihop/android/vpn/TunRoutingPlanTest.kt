package com.mobihop.android.vpn

import com.mobihop.android.api.NodeConfigSnapshot
import com.mobihop.android.api.RouteEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TunRoutingPlanTest {
    @Test
    fun buildsMeshSubnetDnsExitAndSplitTunnelPlanDeterministically() {
        val baseConfig = NodeConfigSnapshot(
            networkName = "net-a",
            virtualIpv4 = "10.77.2.1/24",
            virtualIpv6 = "fd00:77::1/64",
            mtu = 1384,
            staticRoutes = listOf("172.16.10.5/24"),
            dnsUpstreams = listOf("223.5.5.5", "223.5.5.5", "invalid-host"),
            exitNode = null,
        )
        val routes = listOf(
            RouteEntry(prefix = "10.77.2.2/32", nodeId = "peer1", kind = "host"),
            RouteEntry(prefix = "192.168.50.0/24", nodeId = "peer1", kind = "subnet"),
        )

        val planNoExit = TunRoutingPlan.build(
            config = baseConfig,
            routes = routes,
            disallowedPackages = setOf("com.example.b", "com.example.a"),
        )
        assertFalse(planNoExit.exitNodeActive)
        assertEquals(
            listOf(
                CidrRoute("10.77.2.0", 24),
                CidrRoute("172.16.10.0", 24),
                CidrRoute("192.168.50.0", 24),
            ),
            planNoExit.ipv4Routes,
        )
        assertEquals(listOf("223.5.5.5"), planNoExit.dnsServers)
        assertEquals(listOf("com.example.a", "com.example.b"), planNoExit.disallowedPackages)

        val planWithExit = TunRoutingPlan.build(
            config = baseConfig.copy(exitNode = "aabbccddeeff0011"),
            routes = routes,
            disallowedPackages = setOf("com.example.a", "com.example.b"),
        )
        assertTrue(planWithExit.exitNodeActive)
        assertTrue(planWithExit.ipv4Routes.contains(CidrRoute("0.0.0.0", 0)))
        assertTrue(planWithExit.ipv6Routes.contains(CidrRoute("::", 0)))
        assertNotEquals(planNoExit.signature, planWithExit.signature)
    }

    @Test
    fun malformedConfigNeverCrashesAndNonLiteralRoutesAreIgnored() {
        val corrupt = NodeConfigSnapshot(
            networkName = "net-b",
            virtualIpv4 = "not-an-ipv4/24",
            virtualIpv6 = "not-an-ipv6/64",
            mtu = 100,
            staticRoutes = listOf(
                "example.com/24",          // 主机名：不得走 DNS
                "999.1.1.1/24",            // 越界八位组
                "fd00:1::1/64",            // 合法 IPv6 路由
                "10.1.2.3/24/24",          // 双斜杠
            ),
            dnsUpstreams = listOf("dns.example.com", "not-an-ip", "2400:3200::1"),
            exitNode = null,
        )
        val plan = TunRoutingPlan.build(
            config = corrupt,
            routes = listOf(RouteEntry(prefix = "sub.example.com/24", nodeId = "p", kind = "subnet")),
            disallowedPackages = emptySet(),
        )
        // IPv4 配置损坏时回退到默认地址，MTU 被钳制到合法下限。
        assertEquals("10.77.0.1", plan.primaryIpv4)
        assertEquals(24, plan.primaryIpv4Prefix)
        assertEquals(576, plan.mtu)
        // 坏 IPv6 不再抛 UnknownHostException，直接忽略。
        assertEquals(null, plan.primaryIpv6)
        val expectedV6 = java.net.InetAddress.getByName("fd00:1::")
        assertTrue(
            plan.ipv6Routes.any {
                it.prefix == 64 && runCatching { java.net.InetAddress.getByName(it.address) == expectedV6 }.getOrDefault(false)
            },
        )
        assertTrue(plan.ipv4Routes.none { it.address.contains("example") })
        assertTrue(plan.ipv4Routes.none { it.address.startsWith("999") })
        // DNS 只保留字面量 IP。
        assertEquals(listOf("2400:3200::1"), plan.dnsServers)
    }

    @Test
    fun validIpv4PrefixAndIpv6PrefixAreNormalized() {
        val config = NodeConfigSnapshot(
            networkName = "net-c",
            virtualIpv4 = "10.88.4.9/16",
            virtualIpv6 = "FD00:88::1/64",
            mtu = 1420,
            staticRoutes = emptyList(),
            dnsUpstreams = emptyList(),
            exitNode = null,
        )
        val plan = TunRoutingPlan.build(config, emptyList(), emptySet())
        assertEquals("10.88.4.9", plan.primaryIpv4)
        assertEquals(16, plan.primaryIpv4Prefix)
        assertEquals(CidrRoute("10.88.0.0", 16), plan.ipv4Routes.first())
        assertEquals(64, plan.primaryIpv6Prefix)
        assertTrue(plan.primaryIpv6!!.contains(':'))
    }

    @Test
    fun signatureChangesWhenDnsStaticRoutesExitOrSplitTunnelChanges() {
        val base = NodeConfigSnapshot(
            networkName = "net-d",
            virtualIpv4 = "10.99.0.9/24",
            virtualIpv6 = "fd00:99::9/64",
            mtu = 1384,
            staticRoutes = emptyList(),
            dnsUpstreams = emptyList(),
            exitNode = null,
        )
        val basePlan = TunRoutingPlan.build(base, emptyList(), emptySet())
        val dnsChanged = TunRoutingPlan.build(base.copy(dnsUpstreams = listOf("1.1.1.1")), emptyList(), emptySet())
        val routeChanged = TunRoutingPlan.build(base.copy(staticRoutes = listOf("172.20.0.0/16")), emptyList(), emptySet())
        val exitChanged = TunRoutingPlan.build(base.copy(exitNode = "aabbccddeeff0011"), emptyList(), emptySet())
        val splitChanged = TunRoutingPlan.build(base, emptyList(), setOf("com.example.browser"))
        for (variant in listOf(dnsChanged, routeChanged, exitChanged, splitChanged)) {
            assertNotEquals(basePlan.signature, variant.signature)
        }
    }

    @Test
    fun exitNodeWithoutVirtualIpv6DoesNotInventIpv6DefaultRoute() {
        val config = NodeConfigSnapshot(
            networkName = "net-e",
            virtualIpv4 = "10.99.1.9/24",
            virtualIpv6 = null,
            mtu = 1384,
            staticRoutes = emptyList(),
            dnsUpstreams = emptyList(),
            exitNode = "aabbccddeeff0011",
        )
        val plan = TunRoutingPlan.build(config, emptyList(), emptySet())
        assertTrue(plan.exitNodeActive)
        assertTrue(plan.ipv4Routes.any { it.address == "0.0.0.0" && it.prefix == 0 })
        assertTrue(plan.ipv6Routes.none { it.prefix == 0 })
    }
}
