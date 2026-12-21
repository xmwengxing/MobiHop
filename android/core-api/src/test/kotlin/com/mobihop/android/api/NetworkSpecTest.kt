package com.mobihop.android.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkSpecTest {
    @Test
    fun defaultsProducesValidFourFields() {
        val spec = NetworkSpec.defaults()
        val validated = NetworkSpec.validate(
            networkNameRaw = spec.networkName,
            pskRaw = spec.psk,
            listenPortRaw = spec.listenPort.toString(),
            virtualIpv4Raw = spec.virtualIpv4Cidr,
        )
        assertTrue(validated.isSuccess)
        assertEquals(52018, spec.listenPort)
        assertTrue(spec.routeBase().endsWith(".0"))
    }

    @Test
    fun validateRejectsInvalidInputs() {
        assertTrue(NetworkSpec.validate("ab", "12345678", "52018", "10.66.2.1/24").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "short", "52018", "10.66.2.1/24").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "80", "10.66.2.1/24").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "127.0.0.1/24").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "10.66.2.0/24").isFailure)
        // 前缀与服务端 parse_virtual_ipv4 对齐：/15 与 /31 拒绝，/16 与 /30 接受。
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "10.66.2.1/15").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "10.66.2.1/31").isFailure)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "10.66.2.1/16").isSuccess)
        assertTrue(NetworkSpec.validate("mobi-123456", "12345678", "52018", "10.66.2.1/30").isSuccess)
        // 凭据上限 256 字符与服务端一致。
        assertTrue(NetworkSpec.validate("mobi-123456", "9".repeat(256), "52018", "10.66.2.1/24").isSuccess)
        assertTrue(NetworkSpec.validate("mobi-123456", "9".repeat(257), "52018", "10.66.2.1/24").isFailure)
        assertNull(NetworkSpec.parseVirtualIpv4Cidr("10.66.2.1"))
    }

    @Test
    fun routeBaseRejectsOutOfRangeOctetsWithoutMaskingThem() {
        assertEquals("10.66.12.0", NetworkSpec("mobi-123456", "12345678", 52018, "10.66.12.1/24").routeBase())
        assertEquals("10.66.300.1", NetworkSpec("mobi-123456", "12345678", 52018, "10.66.300.1/24").routeBase())
    }
}
