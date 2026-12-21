package com.mobihop.android.remotedesktop.input

import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * 输入发送管线（纯 Kotlin，时间源可注入）：
 * - 相对位移在 [minIntervalMs] 窗口内**累加合并**（不是覆盖），减少高频 JSON 帧；
 * - 单轴位移超过 [maxStep]（宿主对 `mouse_move_rel` 的 clamp ±2000）自动分片；
 * - 非位移事件（按键/鼠标键/滚轮）到来时先 flush 待发位移，保证顺序；
 * - 浮点余数保留，低速移动不会因取整永远丢失。
 */
class InputDispatcher(
    private val minIntervalMs: Long = 4L,
    private val maxStep: Int = 2000,
    private val clockMs: () -> Long,
    private val sender: (List<WireInputEvent>) -> Unit,
) {
    private var pendingDx = 0.0
    private var pendingDy = 0.0
    private var lastFlushMs = Long.MIN_VALUE / 4

    fun enqueueRel(dx: Float, dy: Float) {
        if (!dx.isFinite() || !dy.isFinite()) return
        pendingDx += dx.toDouble()
        pendingDy += dy.toDouble()
        val now = clockMs()
        if (now - lastFlushMs >= minIntervalMs || abs(pendingDx) >= maxStep || abs(pendingDy) >= maxStep) {
            flushAt(now)
        }
    }

    /** 按键/按钮/滚轮/绝对移动等离散事件：先合并待发位移，同一批内保持位移在前、事件在后。 */
    fun enqueue(event: WireInputEvent) {
        enqueueAll(listOf(event))
    }

    fun enqueueAll(events: List<WireInputEvent>) {
        if (events.isEmpty()) return
        val now = clockMs()
        val out = takePendingEvents().toMutableList()
        out += events
        if (out.isEmpty()) return
        sender(out)
        lastFlushMs = now
    }

    fun flushIfDue(now: Long = clockMs()) {
        if (pendingDx != 0.0 || pendingDy != 0.0) {
            if (now - lastFlushMs >= minIntervalMs) flushAt(now)
        }
    }

    fun flushNow(now: Long = clockMs()) {
        flushAt(now)
    }

    fun clearPending() {
        pendingDx = 0.0
        pendingDy = 0.0
    }

    private fun flushAt(now: Long) {
        val events = takePendingEvents()
        if (events.isEmpty()) return
        sender(events)
        lastFlushMs = now
    }

    private fun takePendingEvents(): List<WireInputEvent> {
        val ix = pendingDx.roundToInt()
        val iy = pendingDy.roundToInt()
        if (ix == 0 && iy == 0) return emptyList()
        pendingDx -= ix
        pendingDy -= iy
        return splitRel(ix, iy)
    }

    companion object {
        /** 把一个相对位移拆成每轴绝对值 ≤ [maxStep] 的事件列表（保持方向与总位移）。 */
        fun splitRel(dx: Int, dy: Int, maxStep: Int = 2000): List<WireInputEvent> {
            if (dx == 0 && dy == 0) return emptyList()
            val chunks = maxOf(
                (abs(dx) + maxStep - 1) / maxStep,
                (abs(dy) + maxStep - 1) / maxStep,
                1,
            )
            val out = ArrayList<WireInputEvent>(chunks)
            for (i in 0 until chunks) {
                val sx = splitPart(dx, chunks, i)
                val sy = splitPart(dy, chunks, i)
                if (sx != 0 || sy != 0) out += WireInputEvent.MouseMoveRel(sx, sy)
            }
            return out
        }

        private fun splitPart(total: Int, chunks: Int, index: Int): Int {
            val sign = if (total < 0) -1 else 1
            val absTotal = abs(total)
            val base = absTotal / chunks
            val rem = absTotal % chunks
            val part = base + if (index < rem) 1 else 0
            return sign * part
        }
    }
}