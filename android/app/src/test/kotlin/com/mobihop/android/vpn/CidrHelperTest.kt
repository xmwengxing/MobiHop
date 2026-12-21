package com.mobihop.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class CidrHelperTest {
    @Test
    fun parseCidrAndRouteBaseWorkForIpv4AndIpv6() {
        assertEquals("10.66.12.1" to 24, NodeVpnService.parseCidr("10.66.12.1/24"))
        assertEquals("10.66.12.0", NodeVpnService.routeBase("10.66.12.1", 24))
        assertEquals("10.77.0.0", NodeVpnService.routeBase("10.77.5.9", 16))
        assertEquals(
            java.net.InetAddress.getByName("fd00:10:66::"),
            java.net.InetAddress.getByName(NodeVpnService.routeBaseV6("fd00:10:66::1", 64)),
        )
    }

    @Test
    fun invalidInputsAreRejectedWithoutMaskingOrThrowing() {
        // 多斜杠不合法：整串保留、回退默认前缀，而不是吞掉多余段拼出伪地址。
        assertEquals("10.66.12.1/24/32" to 24, NodeVpnService.parseCidr("10.66.12.1/24/32"))
        // 越界八位组不再被 and(0xff) 静默回绕。
        assertEquals("10.66.300.1", NodeVpnService.routeBase("10.66.300.1", 24))
        // 非字面量/坏 IPv6 不触发 DNS 也不抛异常。
        assertEquals("not-an-ip", NodeVpnService.routeBaseV6("not-an-ip", 64))
        assertEquals("fd00::zz", NodeVpnService.routeBaseV6("fd00::zz", 64))
    }
}
