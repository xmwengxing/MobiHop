package com.mobihop.android.remotedesktop.session

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

/** 远程桌面会话传输抽象：TCP/TLS 单流复用与 QUIC 多流共用。 */
interface RemoteSessionTransport {
    fun start()
    /** 不阻塞调用线程；队列满或已关闭返回 false。 */
    fun sendControlJson(json: String): Boolean
    /** 主动关闭，不触发 `onClosed` 回调。 */
    fun close()
}

/**
 * 远程桌面 TCP/TLS 单流复用传输（与 `transport.rs::spawn_tcp_pumps` 字节级一致）：
 * - 通道 1：控制消息（4 字节大端长度 + UTF-8 JSON）；
 * - 通道 2：视频帧（4 字节总长度，含 13 字节帧头：keyframe/frame_id/pts_us + Annex-B 数据）。
 *
 * 读取与写入各用独立线程；关闭时由 Socket 关闭唤醒阻塞读，只向外回调一次断开原因。
 */
class RemoteTransport(
    private val socket: Socket,
    private val onControlJson: (String) -> Unit,
    private val onVideoFrame: (WireFraming.WireVideoFrame) -> Unit,
    private val onClosed: (String) -> Unit,
) : RemoteSessionTransport {
    private val input: InputStream = BufferedInputStream(socket.getInputStream(), 64 * 1024)
    private val output = BufferedOutputStream(socket.getOutputStream(), 64 * 1024)
    private val writeQueue = LinkedBlockingQueue<ByteArray>(QUEUE_CAPACITY)
    private val closed = AtomicBoolean(false)
    private val intentionalClose = AtomicBoolean(false)
    private val closeNotified = AtomicBoolean(false)

    private val readerThread = Thread({ readLoop() }, "mrd-reader").apply { isDaemon = true }
    private val writerThread = Thread({ writeLoop() }, "mrd-writer").apply { isDaemon = true }

    override fun start() {
        readerThread.start()
        writerThread.start()
    }

    /** 不阻塞调用线程；队列满或已关闭返回 false。 */
    override fun sendControlJson(json: String): Boolean {
        if (closed.get()) return false
        val frame = try {
            WireFraming.encodeControlFrame(json)
        } catch (_: Exception) {
            return false
        }
        return writeQueue.offer(frame)
    }

    /** 主动关闭，不触发 [onClosed] 回调。 */
    override fun close() {
        intentionalClose.set(true)
        shutdownSocket()
    }

    private fun shutdownSocket() {
        if (closed.compareAndSet(false, true)) {
            runCatching { socket.close() }
            readerThread.interrupt()
            writerThread.interrupt()
        }
    }

    private fun fail(reason: String) {
        shutdownSocket()
        if (!intentionalClose.get() && closeNotified.compareAndSet(false, true)) {
            runCatching { onClosed(reason) }
        }
    }

    private fun readLoop() {
        try {
            val header = ByteArray(5)
            while (!closed.get()) {
                readFully(header, 5)
                val channel = header[0].toInt() and 0xFF
                val lenLong = WireFraming.u32(header, 1)
                if (lenLong > Int.MAX_VALUE) throw IOException("帧长度越界: $lenLong")
                val len = lenLong.toInt()
                when (channel) {
                    WireFraming.CHAN_CONTROL -> {
                        if (len <= 0 || len > WireFraming.MAX_CONTROL_BYTES) {
                            throw IOException("控制帧长度非法: $len")
                        }
                        val body = ByteArray(len)
                        readFully(body, len)
                        val text = String(body, Charsets.UTF_8)
                        runCatching { onControlJson(text) }
                    }
                    WireFraming.CHAN_VIDEO -> {
                        if (len <= WireFraming.VIDEO_HEADER_LEN || len > WireFraming.MAX_VIDEO_BYTES) {
                            throw IOException("视频帧长度非法: $len")
                        }
                        val vhdr = ByteArray(WireFraming.VIDEO_HEADER_LEN)
                        readFully(vhdr, vhdr.size)
                        val parsed = WireFraming.parseVideoHeader(vhdr)
                        val payload = ByteArray(len - WireFraming.VIDEO_HEADER_LEN)
                        readFully(payload, payload.size)
                        val frame = WireFraming.WireVideoFrame(
                            keyframe = parsed.keyframe,
                            frameId = parsed.frameId,
                            ptsUs = parsed.ptsUs,
                            data = payload,
                        )
                        runCatching { onVideoFrame(frame) }
                    }
                    else -> throw IOException("未知通道类型: $channel")
                }
            }
        } catch (_: EOFException) {
            if (!closed.get()) fail("远端关闭了连接")
        } catch (e: IOException) {
            if (!closed.get()) fail("连接中断: ${e.message ?: e.javaClass.simpleName}")
        } catch (e: Exception) {
            if (!closed.get()) fail("协议错误: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun writeLoop() {
        try {
            while (!closed.get()) {
                val frame = writeQueue.take()
                output.write(frame)
                output.flush()
            }
        } catch (_: InterruptedException) {
            // 正常关闭。
        } catch (e: IOException) {
            if (!closed.get()) fail("发送中断: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun readFully(buf: ByteArray, size: Int) {
        var off = 0
        while (off < size) {
            val n = input.read(buf, off, size - off)
            if (n < 0) throw EOFException()
            off += n
        }
    }

    private companion object {
        const val QUEUE_CAPACITY = 512
    }
}