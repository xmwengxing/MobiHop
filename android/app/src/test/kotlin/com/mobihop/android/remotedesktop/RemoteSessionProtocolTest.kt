package com.mobihop.android.remotedesktop

import com.mobihop.android.remotedesktop.session.AnnexB
import com.mobihop.android.remotedesktop.session.HostControlMessage
import com.mobihop.android.remotedesktop.session.InviteCodec
import com.mobihop.android.remotedesktop.session.PinUtil
import com.mobihop.android.remotedesktop.session.RemoteDesktopTarget
import com.mobihop.android.remotedesktop.session.RemoteProtocol
import com.mobihop.android.remotedesktop.session.WireFraming
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

class RemoteSessionProtocolTest {
    private fun b64(urlSafeJson: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(urlSafeJson.toByteArray(Charsets.UTF_8))

    @Test
    fun inviteDecodeSupportsU64MaxExpiryAndTcpTransport() {
        val raw = "mrd1." + b64(
            """{"v":1,"node":"node-1","vip":"127.0.0.1","port":47900,"token":"0123456789abcdef0123456789abcdef","fp":"sha256:${"ab".repeat(32)}","perm":["view","control"],"exp":18446744073709551615,"ttl_secs":3600,"transport":"tcp"}""",
        )
        val invite = InviteCodec.decode(raw, nowMs = 1_800_000_000_000L)
        assertEquals("127.0.0.1", invite.vip)
        assertEquals(47900, invite.port)
        assertEquals("tcp", invite.transport)
        assertTrue(invite.allowControl)
        assertEquals(null, invite.expiresAtMs)
        val target = InviteCodec.toTarget(invite)
        assertEquals("0123456789abcdef0123456789abcdef", target.token)
        assertEquals("ab".repeat(32), target.pinHex)
        assertEquals("tcp", target.transport)
    }

    @Test
    fun inviteDecodeRejectsExpiredAndMalformedInputs() {
        val expired = "mrd1." + b64(
            """{"v":1,"vip":"10.0.0.2","port":47900,"token":"0123456789abcdef","fp":"sha256:${"cd".repeat(32)}","perm":["view"],"exp":1000,"ttl_secs":10,"transport":"tcp"}""",
        )
        try {
            InviteCodec.decode(expired, nowMs = 2000L)
            fail("expired invite should fail")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("过期"))
        }
        for (bad in listOf(
            "",
            "mrd2.abc",
            "mrd1.!!!not-base64!!!",
            "mrd1." + b64("""{"v":1,"vip":"10.0.0.2","port":0,"token":"0123456789abcdef","fp":"sha256:${"cd".repeat(32)}"}"""),
            "mrd1." + b64("""{"v":1,"vip":"10.0.0.2","port":47900,"token":"short","fp":"sha256:${"cd".repeat(32)}"}"""),
            "mrd1." + b64("""{"v":1,"vip":"10.0.0.2","port":47900,"token":"0123456789abcdef","fp":"sha256:bad"}"""),
        )) {
            try {
                InviteCodec.decode(bad)
                fail("should reject: $bad")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertTrue(PinUtil.isValidFingerprint("sha256:" + "ef".repeat(32)))
        assertFalse(PinUtil.isValidFingerprint("sha256:1234"))
    }

    @Test
    fun helloJsonMatchesHostHandshakeFields() {
        val target = RemoteDesktopTarget(
            host = "10.0.0.2",
            port = 47900,
            transport = "tcp",
            token = "token-0123456789abcdef",
            pinHex = "11".repeat(32),
        )
        val obj = Json.parseToJsonElement(RemoteProtocol.encodeHello(target)).jsonObject
        assertEquals("hello", obj["type"]!!.jsonPrimitive.content)
        assertEquals("1", obj["protocol"]!!.jsonPrimitive.content)
        assertEquals("token-0123456789abcdef", obj["token"]!!.jsonPrimitive.content)
        val caps = obj["capabilities"]!!.jsonObject
        assertEquals("2", caps["version"]!!.jsonPrimitive.content)
        assertEquals("true", caps["client_cursor"]!!.jsonPrimitive.content)
        val codecs = caps["codecs"]!!.toString()
        assertTrue(codecs.contains("\"codec\":\"h264\""))
        assertFalse(RemoteProtocol.encodeHello(target).contains("password"))

        val direct = target.copy(token = null, password = "secret", authMode = "access_password")
        val directObj = Json.parseToJsonElement(RemoteProtocol.encodeHello(direct)).jsonObject
        assertEquals("secret", directObj["password"]!!.jsonPrimitive.content)
        assertEquals("access_password", directObj["auth_mode"]!!.jsonPrimitive.content)
        assertEquals("", directObj["token"]!!.jsonPrimitive.content)
    }

    @Test
    fun controlMessageParsersMatchHostWireShape() {
        val welcome = RemoteProtocol.parseControl(
            """{"type":"welcome","session_id":"sess-123","display":0,"codec":"h264","width":1280,"height":720,"fps":30,"permissions":["view","control"]}""",
        ) as HostControlMessage.Welcome
        assertEquals("sess-123", welcome.sessionId)
        assertEquals(1280, welcome.width)
        assertEquals(720, welcome.height)
        assertEquals(listOf("view", "control"), welcome.permissions)

        val reject = RemoteProtocol.parseControl("""{"type":"reject","code":"bad_token","message":"invalid"}""")
        assertEquals(HostControlMessage.Reject("bad_token", "invalid"), reject)

        val perms = RemoteProtocol.parseControl("""{"type":"permissions_updated","permissions":["view"]}""")
        assertEquals(HostControlMessage.PermissionsUpdated(listOf("view")), perms)

        val caps = RemoteProtocol.parseControl(
            """{"type":"host_capabilities","capabilities":{"virtual_display_detected":true,"gamepad_driver_detected":false,"gamepad_driver_name":null,"gamepad_injection_supported":true}}""",
        ) as HostControlMessage.HostCapabilities
        assertTrue(caps.virtualDisplayDetected)
        assertFalse(caps.gamepadDriverDetected)
        assertTrue(caps.gamepadInjectionSupported)
        assertEquals(null, caps.gamepadDriverName)

        val cursor = RemoteProtocol.parseControl(
            """{"type":"cursor_shape","visible":true,"shape_hash":99,"width":32,"height":32,"hotspot_x":1,"hotspot_y":2,"rgba_b64":"AAAA"}""",
        ) as HostControlMessage.CursorShape
        assertTrue(cursor.visible)
        assertTrue(cursor.hasBitmap)
        assertEquals(99L, cursor.shapeHash)

        val ping = RemoteProtocol.parseControl("""{"type":"ping","seq":7,"sent_ms":12345}""")
        assertEquals(HostControlMessage.Ping(7, 12345), ping)
        val stop = RemoteProtocol.parseControl("""{"type":"stop","reason":"host_shutdown"}""")
        assertEquals(HostControlMessage.Stop("host_shutdown"), stop)
        val unknown = RemoteProtocol.parseControl("""{"type":"clipboard_text","text":"hi"}""")
        assertTrue(unknown is HostControlMessage.Unknown)
        assertNotNull(RemoteProtocol.encodePong(7, 12345))
        assertTrue(Json.parseToJsonElement(RemoteProtocol.encodePong(7, 12345)).jsonObject["type"]!!.jsonPrimitive.content == "pong")
    }

    @Test
    fun wireFramingRoundTripsControlAndVideoHeadersBigEndian() {
        val ctrl = WireFraming.encodeControlFrame("""{"type":"ping"}""")
        assertEquals(WireFraming.CHAN_CONTROL, ctrl[0].toInt())
        assertEquals(15L, WireFraming.u32(ctrl, 1))
        assertEquals("""{"type":"ping"}""", String(ctrl.copyOfRange(5, ctrl.size), Charsets.UTF_8))

        val payload = byteArrayOf(0, 0, 0, 1, 0x65, 0x11, 0x22)
        val header = WireFraming.VideoHeader(keyframe = true, frameId = 0x01020304L, ptsUs = 0x1122334455667788L)
        val video = WireFraming.encodeVideoPacket(header, payload)
        assertEquals(WireFraming.CHAN_VIDEO, video[0].toInt())
        assertEquals((13 + payload.size).toLong(), WireFraming.u32(video, 1))
        val parsed = WireFraming.parseVideoHeader(video.copyOfRange(5, 18))
        assertEquals(header, parsed)
        assertArrayEquals(payload, video.copyOfRange(18, video.size))

        val withHeader = video.copyOfRange(5, 18)
        val parsedP = WireFraming.parseVideoHeader(withHeader)
        assertFalse(WireFraming.parseVideoHeader(withHeader.copyOf().also { it[0] = 0 }).keyframe)
        assertEquals(parsedP.frameId, 0x01020304L)
    }

    @Test
    fun annexBSplitsSpsPpsAndDetectsKeyframe() {
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F)
        val pps = byteArrayOf(0, 0, 1, 0x68, 0xCE.toByte(), 0x3C)
        val idr = byteArrayOf(0, 0, 0, 1, 0x65, 0x88.toByte(), 0x84.toByte())
        val frame = sps + pps + idr
        val nals = AnnexB.splitNals(frame)
        assertEquals(listOf(7, 8, 5), nals.map { it.first })
        assertArrayEquals(sps, AnnexB.findNal(frame, AnnexB.NAL_SPS))
        assertArrayEquals(pps, AnnexB.findNal(frame, AnnexB.NAL_PPS))
        assertTrue(AnnexB.isKeyframe(frame))
        val pFrame = byteArrayOf(0, 0, 0, 1, 0x41, 0x9A.toByte())
        assertFalse(AnnexB.isKeyframe(pFrame))
        assertTrue(AnnexB.splitNals(byteArrayOf(1, 2, 3)).isEmpty())
    }
}