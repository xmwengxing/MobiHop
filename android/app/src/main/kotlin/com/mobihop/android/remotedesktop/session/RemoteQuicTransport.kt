package com.mobihop.android.remotedesktop.session

import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 远程桌面 QUIC 传输（与 Host `transport.rs::spawn_quic_pumps` 对齐）：
 * - 双向控制流：4 字节大端长度 + UTF-8 JSON；
 * - Host 单向视频流：17 字节帧头（keyframe/frame_id/pts_us/len）+ Annex-B，原生层转成
 *   与 TCP 相同的 13 字节帧头 + 数据后返回；
 * - 控制读、视频读、控制写各一个线程；关闭时只回调一次断开原因。
 */
class RemoteQuicTransport(
    private val handle: Long,
    private val onControlJson: (String) -> Unit,
    private val onVideoFrame: (WireFraming.WireVideoFrame) -> Unit,
    private val onClosed: (String) -> Unit,
) : RemoteSessionTransport {
    private val writeQueue = LinkedBlockingQueue<String>(QUEUE_CAPACITY)
    private val closed = AtomicBoolean(false)
    private val intentionalClose = AtomicBoolean(false)
    private val closeNotified = AtomicBoolean(false)

    private val controlThread = Thread({ readControlLoop() }, "mrd-quic-control").apply { isDaemon = true }
    private val videoThread = Thread({ readVideoLoop() }, "mrd-quic-video").apply { isDaemon = true }
    private val writerThread = Thread({ writeLoop() }, "mrd-quic-writer").apply { isDaemon = true }

    override fun start() {
        controlThread.start()
        videoThread.start()
        writerThread.start()
    }

    override fun sendControlJson(json: String): Boolean {
        if (closed.get()) return false
        if (json.toByteArray(Charsets.UTF_8).size > WireFraming.MAX_CONTROL_BYTES) return false
        return writeQueue.offer(json)
    }

    override fun close() {
        intentionalClose.set(true)
        shutdown()
    }

    private fun shutdown() {
        if (closed.compareAndSet(false, true)) {
            QuicNative.close(handle)
            controlThread.interrupt()
            videoThread.interrupt()
            writerThread.interrupt()
        }
    }

    private fun fail(reason: String) {
        shutdown()
        if (!intentionalClose.get() && closeNotified.compareAndSet(false, true)) {
            runCatching { onClosed(reason) }
        }
    }

    private fun readControlLoop() {
        while (!closed.get()) {
            val text = try {
                QuicNative.readControl(handle)
            } catch (e: Throwable) {
                if (!closed.get()) fail(describeReadError(e))
                return
            }
            if (text.isNotEmpty()) runCatching { onControlJson(text) }
        }
    }

    private fun readVideoLoop() {
        while (!closed.get()) {
            val packet = try {
                QuicNative.readVideo(handle)
            } catch (e: Throwable) {
                if (!closed.get()) fail(describeReadError(e))
                return
            }
            if (packet.size < WireFraming.VIDEO_HEADER_LEN) continue
            val parsed = runCatching { WireFraming.parseVideoHeader(packet) }.getOrNull() ?: continue
            val data = packet.copyOfRange(WireFraming.VIDEO_HEADER_LEN, packet.size)
            val frame = WireFraming.WireVideoFrame(
                keyframe = parsed.keyframe,
                frameId = parsed.frameId,
                ptsUs = parsed.ptsUs,
                data = data,
            )
            runCatching { onVideoFrame(frame) }
        }
    }

    private fun writeLoop() {
        try {
            while (!closed.get()) {
                val json = writeQueue.take()
                val ok = try {
                    QuicNative.sendControl(handle, json)
                } catch (_: Throwable) {
                    false
                }
                if (!ok) {
                    if (!closed.get()) fail("QUIC 发送失败：连接已关闭")
                    return
                }
            }
        } catch (_: InterruptedException) {
            // 正常关闭。
        }
    }

    private fun describeReadError(e: Throwable): String {
        val raw = e.message?.trim().orEmpty()
        val lower = raw.lowercase()
        return when {
            raw.isEmpty() -> "远端关闭了连接"
            lower.contains("connection closed") ||
                lower.contains("connection lost") ||
                lower.contains("application closed") ||
                lower.contains("timed out") ||
                lower.contains("remote closed") ||
                raw.contains("连接已关闭") -> "远端关闭了连接"
            else -> "QUIC 连接中断: ${raw.take(160)}"
        }
    }

    private companion object {
        const val QUEUE_CAPACITY = 512
    }
}