package com.mobihop.android.remotedesktop.session

import com.mobihop.android.remotedesktop.input.RemoteInputSink
import com.mobihop.android.remotedesktop.input.WireGamepadState
import com.mobihop.android.remotedesktop.input.WireInputEvent
import com.mobihop.android.remotedesktop.input.WireProtocol
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLException

data class RemoteSessionInfo(
    val sessionId: String,
    val display: Int,
    val codec: String,
    val width: Int,
    val height: Int,
    val fps: Int,
    val permissions: List<String>,
) {
    val canControl: Boolean get() = permissions.contains("control")
}

interface RemoteDesktopListener {
    fun onConnected(info: RemoteSessionInfo)
    fun onPermissions(permissions: List<String>)
    fun onHostCapabilities(capabilities: HostControlMessage.HostCapabilities)
    fun onCursorShape(shape: HostControlMessage.CursorShape)
    fun onVideoFrame(frame: WireFraming.WireVideoFrame)
    fun onLog(message: String)
    fun onDisconnected(reason: String)
}

/**
 * Android 远程桌面客户端：负责 TLS 建连、Hello/Welcome 握手、控制消息与视频帧分发，
 * 并作为 [RemoteInputSink] 把虚拟输入内核的 JSON 直接写入控制通道。
 *
 * 所有回调都在网络线程触发；UI 层负责切到主线程。
 */
class RemoteDesktopClient(private val listener: RemoteDesktopListener) : RemoteInputSink {
    private val started = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val connected = AtomicBoolean(false)
    private val intentionalClose = AtomicBoolean(false)
    private val closeDelivered = AtomicBoolean(false)

    @Volatile private var transport: RemoteSessionTransport? = null
    @Volatile private var pingThread: Thread? = null
    @Volatile private var connectThread: Thread? = null
    @Volatile private var peerFingerprint: String? = null
    @Volatile private var lastLatencyMs: Long = -1

    var sessionInfo: RemoteSessionInfo? = null
        private set

    val observedFingerprint: String? get() = peerFingerprint

    fun connect(target: RemoteDesktopTarget) {
        if (!started.compareAndSet(false, true)) {
            listener.onLog("当前客户端实例已使用过，请创建新实例")
            return
        }
        closed.set(false)
        intentionalClose.set(false)
        closeDelivered.set(false)
        connected.set(false)
        val t = Thread({ connectInternal(target) }, "mrd-connect")
        t.isDaemon = true
        connectThread = t
        t.start()
    }

    fun isConnected(): Boolean = connected.get() && !closed.get()

    fun latencyMs(): Long = lastLatencyMs

    /** 主动断开：先尽力发送 release_all 并按序关闭，不触发 onDisconnected。 */
    fun disconnect() {
        intentionalClose.set(true)
        connected.set(false)
        stopPing()
        val tr = transport
        transport = null
        if (tr != null) {
            runCatching { tr.sendControlJson(WireProtocol.encodeReleaseAll()) }
            runCatching { tr.close() }
        }
        closed.set(true)
    }

    fun requestKeyframe() {
        val tr = transport ?: return
        if (connected.get()) tr.sendControlJson(RemoteProtocol.encodeRequestKeyframe())
    }

    override fun sendInput(events: List<WireInputEvent>) {
        if (!connected.get()) return
        val tr = transport ?: return
        tr.sendControlJson(WireProtocol.encodeInput(events))
    }

    override fun sendGamepad(state: WireGamepadState) {
        if (!connected.get()) return
        val tr = transport ?: return
        tr.sendControlJson(WireProtocol.encodeGamepad(state))
    }

    override fun releaseAll() {
        if (!connected.get()) return
        val tr = transport ?: return
        tr.sendControlJson(WireProtocol.encodeReleaseAll())
    }

    private fun connectInternal(target: RemoteDesktopTarget) {
        val mode = target.transport.lowercase()
        val tr: RemoteSessionTransport
        when (mode) {
            "tcp" -> {
                val conn = try {
                    PinnedTls.connect(target.host, target.port, target.pinHex)
                } catch (e: Exception) {
                    if (intentionalClose.get()) return
                    deliverDisconnected("连接失败: ${friendlyConnectError(e)}")
                    return
                }
                if (intentionalClose.get()) {
                    runCatching { conn.socket.close() }
                    return
                }
                peerFingerprint = conn.observedFingerprint
                if (target.pinHex == null) {
                    listener.onLog("直连证书指纹（TOFU）: ${conn.observedFingerprint}")
                }
                runCatching { conn.socket.soTimeout = 0 }
                listener.onLog("传输: TCP/TLS")
                tr = RemoteTransport(
                    socket = conn.socket,
                    onControlJson = ::handleControlJson,
                    onVideoFrame = ::handleVideoFrame,
                    onClosed = ::handleTransportClosed,
                )
            }
            "quic" -> {
                val conn = try {
                    QuicNative.connect(target.host, target.port, target.pinHex)
                } catch (e: Exception) {
                    if (intentionalClose.get()) return
                    deliverDisconnected("连接失败: ${friendlyConnectError(e)}")
                    return
                }
                if (intentionalClose.get()) {
                    QuicNative.close(conn.handle)
                    return
                }
                peerFingerprint = conn.fingerprint
                if (target.pinHex == null) {
                    listener.onLog("直连证书指纹（TOFU）: ${conn.fingerprint}")
                }
                listener.onLog("传输: QUIC（ALPN mrd/1）")
                tr = RemoteQuicTransport(
                    handle = conn.handle,
                    onControlJson = ::handleControlJson,
                    onVideoFrame = ::handleVideoFrame,
                    onClosed = ::handleTransportClosed,
                )
            }
            else -> {
                deliverDisconnected("不支持的传输类型: ${target.transport}（仅支持 QUIC / TCP）")
                return
            }
        }
        transport = tr
        tr.start()
        if (!tr.sendControlJson(RemoteProtocol.encodeHello(target))) {
            deliverDisconnected("发送握手失败")
            return
        }
        // 握手超时保护（连接已建立但未收到 Welcome/Reject）。
        val watchdog = Thread({
            try {
                Thread.sleep(HANDSHAKE_TIMEOUT_MS)
            } catch (_: InterruptedException) {
                return@Thread
            }
            if (!connected.get() && !closed.get() && !intentionalClose.get()) {
                closeFromRemote("握手超时：主机未返回 Welcome")
            }
        }, "mrd-handshake-watchdog").apply { isDaemon = true }
        watchdog.start()
    }

    private fun handleControlJson(raw: String) {
        val msg = try {
            RemoteProtocol.parseControl(raw)
        } catch (_: Exception) {
            return
        }
        when (msg) {
            is HostControlMessage.Welcome -> {
                if (connected.get()) return
                sessionInfo = RemoteSessionInfo(
                    sessionId = msg.sessionId,
                    display = msg.display,
                    codec = msg.codec,
                    width = msg.width,
                    height = msg.height,
                    fps = msg.fps,
                    permissions = msg.permissions,
                )
                connected.set(true)
                listener.onConnected(sessionInfo!!)
                transport?.sendControlJson(RemoteProtocol.encodeProbeCapabilities())
                startPing()
            }
            is HostControlMessage.Reject -> {
                val detail = buildString {
                    append(msg.code.ifBlank { "rejected" })
                    if (msg.message.isNotBlank()) append(": ").append(msg.message.take(160))
                }
                closeFromRemote("主机拒绝连接（$detail）")
            }
            is HostControlMessage.PermissionsUpdated -> {
                if (!connected.get()) return
                listener.onPermissions(msg.permissions)
            }
            is HostControlMessage.HostCapabilities -> {
                if (!connected.get()) return
                listener.onHostCapabilities(msg)
            }
            is HostControlMessage.CursorShape -> {
                if (!connected.get()) return
                listener.onCursorShape(msg)
            }
            is HostControlMessage.Ping -> {
                transport?.sendControlJson(RemoteProtocol.encodePong(msg.seq, msg.sentMs))
            }
            is HostControlMessage.Pong -> {
                val rtt = System.currentTimeMillis() - msg.sentMs
                if (rtt in 0..10_000) lastLatencyMs = rtt
            }
            is HostControlMessage.Stop -> {
                val suffix = if (msg.reason.isNotBlank()) "（${msg.reason.take(80)}）" else ""
                closeFromRemote("远端已结束会话$suffix")
            }
            is HostControlMessage.StreamConfigApplied,
            is HostControlMessage.RequestKeyframe,
            is HostControlMessage.Unknown -> Unit
        }
    }

    private fun handleVideoFrame(frame: WireFraming.WireVideoFrame) {
        if (!connected.get()) return
        listener.onVideoFrame(frame)
    }

    private fun handleTransportClosed(reason: String) {
        if (intentionalClose.get()) return
        connected.set(false)
        stopPing()
        deliverDisconnected(reason)
    }

    private fun closeFromRemote(reason: String) {
        if (intentionalClose.get()) return
        connected.set(false)
        stopPing()
        val tr = transport
        transport = null
        runCatching { tr?.close() }
        deliverDisconnected(reason)
    }

    private fun deliverDisconnected(reason: String) {
        if (closeDelivered.compareAndSet(false, true)) {
            runCatching { listener.onDisconnected(reason) }
        }
        closed.set(true)
        intentionalClose.set(true)
    }

    private fun startPing() {
        stopPing()
        val t = Thread({
            var seq = 1L
            while (!closed.get() && connected.get() && !intentionalClose.get()) {
                try {
                    Thread.sleep(PING_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                if (!connected.get()) return@Thread
                transport?.sendControlJson(RemoteProtocol.encodePing(seq++, System.currentTimeMillis()))
            }
        }, "mrd-ping")
        t.isDaemon = true
        pingThread = t
        t.start()
    }

    private fun stopPing() {
        pingThread?.interrupt()
        pingThread = null
    }

    private fun friendlyConnectError(e: Exception): String = when {
        e is UnknownHostException -> "找不到主机地址"
        e is SocketTimeoutException -> "连接或 TLS 握手超时"
        e is ConnectException -> "目标端口不可达（请确认主机已启动且允许 TCP 连接）"
        e is SSLException -> "TLS 握手失败（请确认主机与协助码匹配、传输为 TCP）"
        e is IOException -> e.message?.take(120) ?: "网络错误"
        e is IllegalStateException -> e.message?.take(120) ?: "连接被拒绝"
        else -> e.message?.take(120) ?: e.javaClass.simpleName
    }

    private companion object {
        const val HANDSHAKE_TIMEOUT_MS = 7000L
        const val PING_INTERVAL_MS = 2000L
    }
}