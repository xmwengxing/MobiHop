package com.mobihop.android.remotedesktop.input

import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.sign

sealed interface MouseAction {
    data class MoveRel(val dx: Float, val dy: Float) : MouseAction
    data class Button(val button: String, val down: Boolean) : MouseAction
    data class Wheel(val dx: Int, val dy: Int) : MouseAction
}

data class MouseGestureConfig(
    /** 每个 View 像素对应的宿主像素倍率（displayWidth / contentRect.width）。 */
    val hostPxPerViewPx: Float = 1f,
    val sensitivity: Float = 1f,
    val densityPxPerDp: Float = 1f,
    val slopDp: Float = 12f,
    val tapTimeMs: Long = 250L,
    val longPressMs: Long = 600L,
    val wheelStepDp: Float = 24f,
)

/**
 * 触控板相对鼠标手势状态机（借鉴 Moonlight RelativeTouchContext 阈值，按 pointerId 跟踪）：
 * - 单指移动 → 相对位移；轻点 → 左键；长按 600ms 后滑动 → 按住左键拖动；
 * - 双指轻点 → 右键；双指滑动 → 滚轮（每 24dp 一格 ±120）。
 */
class TrackpadGestureRecognizer(private val config: MouseGestureConfig) {
    private enum class Mode { NONE, SINGLE_UNDECIDED, SINGLE_MOVE, SINGLE_DRAG, TWO_PENDING, TWO_SCROLL }

    private data class P(
        var startX: Float,
        var startY: Float,
        var lastX: Float,
        var lastY: Float,
        val startT: Long,
    )

    private var mode = Mode.NONE
    private val pointers = LinkedHashMap<Int, P>()
    private var twoStartT = 0L
    private var twoMoved = false
    private var wheelAccumX = 0f
    private var wheelAccumY = 0f
    private val slopPx: Float get() = config.slopDp * config.densityPxPerDp
    private val wheelStepPx: Float get() = config.wheelStepDp * config.densityPxPerDp

    fun isDraggingButton(): Boolean = mode == Mode.SINGLE_DRAG

    fun onDown(pointerId: Int, x: Float, y: Float, timeMs: Long): List<MouseAction> {
        if (pointers.containsKey(pointerId) || pointers.size >= 2) return emptyList()
        val p = P(x, y, x, y, timeMs)
        pointers[pointerId] = p
        val out = mutableListOf<MouseAction>()
        if (pointers.size == 1) {
            mode = Mode.SINGLE_UNDECIDED
        } else if (pointers.size == 2) {
            if (mode == Mode.SINGLE_DRAG) out += MouseAction.Button("left", false)
            mode = Mode.TWO_PENDING
            twoStartT = timeMs
            twoMoved = false
            wheelAccumX = 0f
            wheelAccumY = 0f
        }
        return out
    }

    fun onMove(pointerId: Int, x: Float, y: Float, timeMs: Long): List<MouseAction> {
        val p = pointers[pointerId] ?: return emptyList()
        val dx = x - p.lastX
        val dy = y - p.lastY
        p.lastX = x
        p.lastY = y
        val out = mutableListOf<MouseAction>()
        when (mode) {
            Mode.SINGLE_UNDECIDED -> {
                if (hypot(x - p.startX, y - p.startY) > slopPx) {
                    mode = Mode.SINGLE_MOVE
                    out += moveRel(x - p.startX, y - p.startY)
                }
            }
            Mode.SINGLE_MOVE, Mode.SINGLE_DRAG -> {
                if (dx != 0f || dy != 0f) out += moveRel(dx, dy)
            }
            Mode.TWO_PENDING -> {
                if (!twoMoved) {
                    val moved = pointers.values.any { hypot(it.lastX - it.startX, it.lastY - it.startY) > slopPx }
                    if (moved) {
                        twoMoved = true
                        mode = Mode.TWO_SCROLL
                    }
                }
                if (mode == Mode.TWO_SCROLL) {
                    // 两指平均位移驱动滚轮
                    wheelAccumX += dx / 2f
                    wheelAccumY += dy / 2f
                    out += drainWheel()
                }
            }
            Mode.TWO_SCROLL -> {
                wheelAccumX += dx / 2f
                wheelAccumY += dy / 2f
                out += drainWheel()
            }
            Mode.NONE -> Unit
        }
        return out
    }

    fun onUp(pointerId: Int, x: Float, y: Float, timeMs: Long, canceled: Boolean = false): List<MouseAction> {
        val p = pointers.remove(pointerId) ?: return emptyList()
        val out = mutableListOf<MouseAction>()
        when (mode) {
            Mode.SINGLE_UNDECIDED -> {
                if (!canceled && timeMs - p.startT < config.longPressMs) {
                    out += MouseAction.Button("left", true)
                    out += MouseAction.Button("left", false)
                }
                mode = Mode.NONE
            }
            Mode.SINGLE_MOVE -> {
                mode = Mode.NONE
            }
            Mode.SINGLE_DRAG -> {
                out += MouseAction.Button("left", false)
                mode = Mode.NONE
            }
            Mode.TWO_PENDING -> {
                val elapsed = timeMs - twoStartT
                if (!canceled && !twoMoved && elapsed <= config.tapTimeMs) {
                    out += MouseAction.Button("right", true)
                    out += MouseAction.Button("right", false)
                }
                // 一指点起后另一指仍在屏上：整段手势结束，剩余指针不再响应直到抬起
                if (pointers.isEmpty()) mode = Mode.NONE else mode = Mode.NONE
                if (pointers.isNotEmpty()) pointers.clear()
            }
            Mode.TWO_SCROLL -> {
                if (pointers.size <= 1) {
                    pointers.clear()
                    mode = Mode.NONE
                }
            }
            Mode.NONE -> Unit
        }
        return out
    }

    fun onCancel(): List<MouseAction> {
        val out = mutableListOf<MouseAction>()
        if (mode == Mode.SINGLE_DRAG) out += MouseAction.Button("left", false)
        pointers.clear()
        mode = Mode.NONE
        wheelAccumX = 0f
        wheelAccumY = 0f
        return out
    }

    fun onTick(timeMs: Long): List<MouseAction> {
        if (mode == Mode.SINGLE_UNDECIDED && pointers.size == 1) {
            val p = pointers.values.first()
            if (timeMs - p.startT >= config.longPressMs &&
                hypot(p.lastX - p.startX, p.lastY - p.startY) <= slopPx
            ) {
                mode = Mode.SINGLE_DRAG
                return listOf(MouseAction.Button("left", true))
            }
        }
        return emptyList()
    }

    private fun moveRel(rawDx: Float, rawDy: Float): MouseAction.MoveRel {
        val factor = config.hostPxPerViewPx * config.sensitivity
        return MouseAction.MoveRel(rawDx * factor, rawDy * factor)
    }

    private fun drainWheel(): List<MouseAction> {
        val out = mutableListOf<MouseAction>()
        val step = wheelStepPx.coerceAtLeast(1f)
        while (abs(wheelAccumX) >= step || abs(wheelAccumY) >= step) {
            val nx = if (abs(wheelAccumX) >= step) sign(wheelAccumX).toInt() else 0
            val ny = if (abs(wheelAccumY) >= step) sign(wheelAccumY).toInt() else 0
            wheelAccumX -= nx * step
            wheelAccumY -= ny * step
            // 手指向上滑（dy<0）→ 滚轮向上（dy = +120），与宿主 MouseWheel 正值向上/向右一致
            out += MouseAction.Wheel(dx = nx * 120, dy = -ny * 120)
        }
        return out
    }
}

/** 滑屏相对视角：只关注单个指针的连续位移，不做点击/滚动。 */
class SwipeLookRecognizer(private val config: MouseGestureConfig) {
    private var activeId: Int = -1
    private var lastX = 0f
    private var lastY = 0f

    fun onDown(pointerId: Int, x: Float, y: Float): Boolean {
        if (activeId != -1) return false
        activeId = pointerId
        lastX = x
        lastY = y
        return true
    }

    fun onMove(pointerId: Int, x: Float, y: Float): MouseAction.MoveRel? {
        if (pointerId != activeId) return null
        val dx = x - lastX
        val dy = y - lastY
        lastX = x
        lastY = y
        val factor = config.hostPxPerViewPx * config.sensitivity
        return MouseAction.MoveRel(dx * factor, dy * factor)
    }

    fun onUp(pointerId: Int) {
        if (pointerId == activeId) activeId = -1
    }

    fun onCancel() {
        activeId = -1
    }

    val activePointerId: Int get() = activeId
}