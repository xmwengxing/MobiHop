package com.mobihop.android.remotedesktop.session

import android.media.MediaCodec
import android.media.MediaFormat
import android.view.Surface
import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue

/**
 * 基于 Android MediaCodec 的 H.264 Annex-B 低延迟解码器：
 * - 只在拿到含 SPS/PPS 的关键帧后配置 `csd-0/csd-1`，随后整帧送解码；
 * - 输出直接渲染到 SurfaceView 的 Surface（`releaseOutputBuffer(index, true)`）；
 * - 队列溢出/丢帧/切换 Surface 后自动请求关键帧，避免长期花屏。
 *
 * MediaCodec 只在本类解码线程内创建/使用/释放，其他线程只投递帧与切换 Surface 引用。
 */
class H264Decoder(
    private val onError: (String) -> Unit,
    private val onNeedKeyframe: () -> Unit,
) {
    private val queue = LinkedBlockingQueue<WireFraming.WireVideoFrame>(QUEUE_CAPACITY)

    @Volatile private var running = false
    @Volatile private var surface: Surface? = null
    @Volatile private var displayWidth = 1280
    @Volatile private var displayHeight = 720
    @Volatile private var needKeyframe = true
    @Volatile private var lastKeyframeRequestMs = 0L

    private var worker: Thread? = null
    private val errorReported = java.util.concurrent.atomic.AtomicBoolean(false)

    fun start() {
        if (running) return
        running = true
        worker = Thread({ decodeLoop() }, "mrd-h264-decoder").apply {
            isDaemon = true
            start()
        }
    }

    fun updateDisplaySize(width: Int, height: Int) {
        if (width > 0 && height > 0) {
            displayWidth = width
            displayHeight = height
        }
    }

    /** 传 null 表示 Surface 销毁；下一次非空 Surface 会等待新关键帧重新配置。 */
    fun setSurface(newSurface: Surface?) {
        if (surface === newSurface) return
        surface = newSurface
        queue.clear()
        needKeyframe = true
        if (newSurface != null) requestKeyframeThrottled()
    }

    fun submit(frame: WireFraming.WireVideoFrame) {
        if (!running) return
        if (!queue.offer(frame)) {
            // 积压过多：清空并等待下一个关键帧，避免解码器被陈旧 P 帧淹没。
            queue.clear()
            needKeyframe = true
            requestKeyframeThrottled()
            if (frame.keyframe) queue.offer(frame)
        }
    }

    fun stop() {
        if (!running) return
        running = false
        queue.clear()
        worker?.interrupt()
        runCatching { worker?.join(800) }
        worker = null
    }

    private fun requestKeyframeThrottled() {
        val now = System.nanoTime() / 1_000_000L
        if (now - lastKeyframeRequestMs >= KEYFRAME_REQUEST_INTERVAL_MS) {
            lastKeyframeRequestMs = now
            runCatching { onNeedKeyframe() }
        }
    }

    private fun decodeLoop() {
        var codec: MediaCodec? = null
        var activeSurface: Surface? = null
        var pending: WireFraming.WireVideoFrame? = null
        val info = MediaCodec.BufferInfo()

        fun releaseCodec() {
            codec?.let { c ->
                runCatching { c.stop() }
                runCatching { c.release() }
            }
            codec = null
            activeSurface = null
        }

        try {
            while (running) {
                val wantedSurface = surface
                if (wantedSurface == null) {
                    if (codec != null) releaseCodec()
                    pending = null
                    sleepQuietly(5)
                    continue
                }

                if (codec == null || activeSurface !== wantedSurface) {
                    if (codec != null) releaseCodec()
                    needKeyframe = true
                    requestKeyframeThrottled()
                    // 等待新 Surface 上的关键帧（含 SPS/PPS）后再 configure。
                    if (pending == null) pending = queue.poll(5, java.util.concurrent.TimeUnit.MILLISECONDS)
                    val frame = pending ?: continue
                    if (!frame.keyframe) {
                        pending = null
                        continue
                    }
                    val sps = AnnexB.findNal(frame.data, AnnexB.NAL_SPS)
                    val pps = AnnexB.findNal(frame.data, AnnexB.NAL_PPS)
                    if (sps == null || pps == null) {
                        pending = null
                        requestKeyframeThrottled()
                        continue
                    }
                    val created = createDecoder(wantedSurface, sps, pps)
                    if (created == null) {
                        pending = null
                        sleepQuietly(20)
                        continue
                    }
                    codec = created
                    activeSurface = wantedSurface
                    needKeyframe = false
                }

                val c = codec ?: continue
                var fed = false
                if (pending == null) pending = queue.poll()
                val frame = pending
                if (frame != null) {
                    if (needKeyframe && !frame.keyframe) {
                        pending = null
                    } else {
                        val inIndex = try {
                            c.dequeueInputBuffer(0L)
                        } catch (e: Exception) {
                            reportError("解码输入异常: ${e.message ?: e.javaClass.simpleName}")
                            releaseCodec()
                            pending = null
                            continue
                        }
                        if (inIndex >= 0) {
                            try {
                                val buf = c.getInputBuffer(inIndex)
                                if (buf == null || buf.capacity() < frame.data.size) {
                                    reportError("视频帧过大或输入缓冲不可用 (${frame.data.size} bytes)")
                                    releaseCodec()
                                    pending = null
                                } else {
                                    buf.clear()
                                    buf.put(frame.data)
                                    val flags = if (frame.keyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                                    c.queueInputBuffer(inIndex, 0, frame.data.size, frame.ptsUs, flags)
                                    pending = null
                                    fed = true
                                    needKeyframe = false
                                }
                            } catch (e: Exception) {
                                reportError("送入解码器失败: ${e.message ?: e.javaClass.simpleName}")
                                releaseCodec()
                                pending = null
                            }
                        }
                    }
                }

                // 输出缓冲每轮排空，不设置渲染时间戳（立即上屏）。
                try {
                    while (true) {
                        val outIndex = c.dequeueOutputBuffer(info, 0L)
                        when {
                            outIndex >= 0 -> c.releaseOutputBuffer(outIndex, true)
                            outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                                val fmt = c.outputFormat
                                val w = fmt.getInteger(MediaFormat.KEY_WIDTH)
                                val h = fmt.getInteger(MediaFormat.KEY_HEIGHT)
                                if (w > 0 && h > 0) {
                                    // SurfaceView 宽高由会话尺寸决定；这里只记录，避免旋转后失配。
                                    displayWidth = w
                                    displayHeight = h
                                }
                            }
                            outIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> break
                            else -> break
                        }
                    }
                } catch (e: Exception) {
                    if (running) {
                        reportError("解码输出异常: ${e.message ?: e.javaClass.simpleName}")
                    }
                    releaseCodec()
                }

                if (!fed) sleepQuietly(2)
            }
        } catch (_: InterruptedException) {
            // 正常停止。
        } finally {
            releaseCodec()
        }
    }

    private fun createDecoder(surface: Surface, sps: ByteArray, pps: ByteArray): MediaCodec? {
        var codec: MediaCodec? = null
        return try {
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, displayWidth, displayHeight).apply {
                setByteBuffer("csd-0", ByteBuffer.wrap(sps))
                setByteBuffer("csd-1", ByteBuffer.wrap(pps))
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, WireFraming.MAX_VIDEO_BYTES)
                setInteger(MediaFormat.KEY_FRAME_RATE, 30)
            }
            val c = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            codec = c
            c.configure(format, surface, null, 0)
            c.start()
            c
        } catch (e: Exception) {
            codec?.let { runCatching { it.release() } }
            reportError("无法启动 H.264 解码器: ${e.message ?: e.javaClass.simpleName}")
            null
        }
    }

    private fun reportError(message: String) {
        if (errorReported.compareAndSet(false, true)) {
            runCatching { onError(message) }
        }
    }

    private fun sleepQuietly(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
            // 由外层检查 running。
        }
    }

    private companion object {
        const val QUEUE_CAPACITY = 24
        const val KEYFRAME_REQUEST_INTERVAL_MS = 700L
    }
}