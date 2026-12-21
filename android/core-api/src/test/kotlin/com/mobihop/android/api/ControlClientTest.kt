package com.mobihop.android.api

import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class ControlClientTest {
    private lateinit var server: MockWebServer
    private lateinit var client: ControlClient

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        client = ControlClient(
            baseUrl = server.url("/").toString(),
            token = "test-bearer-token",
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun getStatusAndPeersDecodeRpcFixturesAndSendBearerHeader() = runBlocking {
        server.enqueue(
            MockResponse().setBody(
                """
                {
                  "nodeId": "9f21a8e41102cc01",
                  "networkName": "office-mesh",
                  "knownNodes": 4,
                  "linkCount": 3,
                  "blockedPeers": [],
                  "natTypeDetected": "full_cone",
                  "pathTier": "direct",
                  "rttMs": 14.5,
                  "lossRate": 0.0,
                  "networkEnabled": true,
                  "edgeRoom": {
                    "configured": true,
                    "endpoint": "wss://relay.example.com",
                    "connected": true,
                    "peers": 2,
                    "reconnects": 0
                  }
                }
                """.trimIndent(),
            ),
        )
        server.enqueue(
            MockResponse().setBody(
                """
                {
                  "peers": [
                    {
                      "nodeId": "a1b2c3d4e5f60718",
                      "hostname": "devbox",
                      "alias": "lab-pc",
                      "aliasConflict": false,
                      "osArch": "linux/x86_64",
                      "virtualIpv4": "10.66.12.10/24",
                      "subnetMismatch": false,
                      "nextHop": "a1b2c3d4e5f60718",
                      "direct": true,
                      "directEgressRatio": 1.0,
                      "rttMs": 12,
                      "lossRate": 0.0,
                      "pathTier": "direct",
                      "directMode": "UDP",
                      "isGateway": false,
                      "agentTools": [],
                      "up": true,
                      "txBps": 4096,
                      "rxBps": 8192
                    }
                  ]
                }
                """.trimIndent(),
            ),
        )

        val status = client.getStatus()
        assertEquals("office-mesh", status.networkName)
        assertEquals("direct", status.pathTier)
        assertTrue(status.edgeRoom?.connected == true)

        val peers = client.getPeers()
        assertEquals(1, peers.size)
        assertEquals("lab-pc", peers.first().alias)
        assertEquals("UDP", peers.first().directMode)

        val firstReq = server.takeRequest()
        assertEquals("Bearer test-bearer-token", firstReq.getHeader("Authorization"))
        assertEquals("/api/v1/status", firstReq.path)
    }

    @Test
    fun profilesAndJoinAndErrorBodyAreHandled() = runBlocking {
        server.enqueue(
            MockResponse().setBody(
                """
                {
                  "profiles": [
                    {
                      "id": "p1",
                      "name": "手机直连网",
                      "scenario": "default",
                      "icon": "phone",
                      "color": "#1D70B8",
                      "networkName": "mobi-a1b2c3",
                      "virtualIpv4": "10.66.22.1/24",
                      "virtualIpv4Auto": false,
                      "pskConfigured": true,
                      "seedCount": 0,
                      "relayCount": 0,
                      "listenPort": 52018,
                      "active": true,
                      "createdAtMs": 1000,
                      "updatedAtMs": 1000
                    }
                  ],
                  "activeId": "p1",
                  "currentNetworkName": "mobi-a1b2c3",
                  "suggestedVirtualIpv4": "10.66.23.1/24",
                  "occupied": [],
                  "scenarios": []
                }
                """.trimIndent(),
            ),
        )
        val catalog = client.getProfiles()
        assertEquals("p1", catalog.activeId)
        assertEquals(52018, catalog.profiles.first().listenPort)

        server.enqueue(
            MockResponse().setBody(
                """
                {
                  "catalog": {
                    "profiles": [],
                    "activeId": "p1",
                    "currentNetworkName": "mobi-a1b2c3",
                    "suggestedVirtualIpv4": "10.77.2.1/24",
                    "occupied": [],
                    "scenarios": []
                  },
                  "snapshot": {
                    "revision": "rev-1",
                    "networkName": "mobi-a1b2c3",
                    "listen": "[::]:52018",
                    "virtualIpv4": "10.66.22.1/24",
                    "seeds": [],
                    "relays": [],
                    "pskConfigured": true,
                    "relayTokenConfigured": false,
                    "rollbackAvailable": false,
                    "mtu": 1384,
                    "portMapping": "off",
                    "unifiedTunnel": false
                  },
                  "apply": {
                    "appliedLive": true,
                    "requiresRestart": true,
                    "liveFields": ["networkName"],
                    "restartFields": ["virtualIpv4", "listen"],
                    "note": "已写入配置，虚拟网段与监听端口将在重建后生效"
                  }
                }
                """.trimIndent(),
            ),
        )
        val activated = client.activateProfile("p1")
        assertEquals("mobi-a1b2c3", activated.snapshot.networkName)
        assertEquals("rev-1", activated.snapshot.revision)
        assertTrue(activated.apply.appliedLive)

        server.enqueue(
            MockResponse()
                .setResponseCode(400)
                .setBody("""{"code":"invalid_invite","message":"邀请链接已过期"}"""),
        )
        val err = runCatching {
            client.joinNetwork(NodeJoinRequest(link = "mobihop://join/v1/bad", confirm = true))
        }.exceptionOrNull() as ControlApiException
        assertEquals(400, err.statusCode)
        assertEquals("invalid_invite", err.errorCode)
        assertEquals("邀请链接已过期", err.message)
    }

    @Test
    fun diagExportExtractsFilenameAndBytes() = runBlocking {
        server.enqueue(
            MockResponse()
                .addHeader("Content-Disposition", "attachment; filename=\"mobihop-diag-test.tar\"")
                .setBody("TARBYTES"),
        )
        val bundle = client.exportDiagnostics()
        assertEquals("mobihop-diag-test.tar", bundle.fileName)
        assertEquals("TARBYTES", bundle.bytes.decodeToString())
    }

    @Test
    fun profileIdPathSegmentIsPercentEncodedAndDefaultHttpClientIsShared() = runBlocking {
        assertSame(ControlClient.defaultHttpClient(), ControlClient.defaultHttpClient())
        assertEquals("p%201%2Fx", encodePathSegment("p 1/x"))

        server.enqueue(MockResponse().setResponseCode(200).setBody("{}"))
        client.deleteProfile("p 1/x")
        val req = server.takeRequest()
        assertEquals("DELETE", req.method)
        assertEquals("/api/v1/node/profiles/p%201%2Fx", req.path)
    }
}
