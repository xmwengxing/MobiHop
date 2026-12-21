package com.mobihop.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeCoreParseTest {
    @Test
    fun parsesVersionAndEndpointPayloads() {
        val version = NativeCore.parseVersion(
            """{"ok":true,"version":"0.2.0","abi":"aarch64","os":"android"}""",
        )
        assertEquals("0.2.0", version.version)
        assertEquals("aarch64", version.abi)
        assertEquals("android", version.os)

        val endpoint = NativeCore.parseEndpoint(
            """{"ok":true,"handle":42,"node_id":"0123456789abcdef","api_addr":"127.0.0.1:45678","udp_addr":"[::]:52018","token":"secret","tun_attached":false}""",
        )
        assertEquals(42L, endpoint.handle)
        assertEquals("0123456789abcdef", endpoint.nodeId)
        assertEquals("http://127.0.0.1:45678", endpoint.baseUrl)
        assertFalse(endpoint.tunAttached)

        // JSON null 不能被当作字符串 "null" 填进可空字段。
        val nullUdp = NativeCore.parseEndpoint(
            """{"ok":true,"handle":7,"node_id":"n1","api_addr":"127.0.0.1:45679","udp_addr":null,"token":"t","tun_attached":true}""",
        )
        assertNull(nullUdp.udpAddr)
        assertTrue(nullUdp.tunAttached)

        val missingToken = assertThrows(IllegalStateException::class.java) {
            NativeCore.parseEndpoint(
                """{"ok":true,"handle":7,"node_id":"n1","api_addr":"127.0.0.1:45679","token":null}""",
            )
        }
        assertTrue(missingToken.message.orEmpty().contains("token"))
    }

    @Test
    fun parsesErrorPayloadAsIllegalState() {
        val err = assertThrows(IllegalStateException::class.java) {
            NativeCore.parseOk("""{"ok":false,"error":"无效节点句柄"}""")
        }
        assertTrue(err.message.orEmpty().contains("无效节点句柄"))

        val fallback = assertThrows(IllegalStateException::class.java) {
            NativeCore.parseOk("""{"ok":false,"error":null}""")
        }
        assertEquals("原生层返回失败", fallback.message)
    }

    @Test
    fun encodesPlatformFactsJsonSchema() {
        val payload = PlatformFactsPayload(
            interfaces = listOf(
                PlatformInterfaceFact(
                    name = "wlan0",
                    up = true,
                    addresses = listOf("192.168.77.180/24"),
                ),
            ),
        )
        val encoded = payload.toJsonString()
        assertTrue(encoded.contains("\"wlan0\""))
        assertTrue(encoded.contains("\"192.168.77.180/24\""))
    }
}
