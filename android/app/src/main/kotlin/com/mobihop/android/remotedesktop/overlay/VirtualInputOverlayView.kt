package com.mobihop.android.remotedesktop.overlay

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.os.Build
import android.os.SystemClock
import android.view.Choreographer
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import com.mobihop.android.remotedesktop.input.MouseMode
import com.mobihop.android.remotedesktop.input.VirtualInputEngine
import com.mobihop.android.remotedesktop.layout.ControlBinding
import com.mobihop.android.remotedesktop.layout.ControlElement
import com.mobihop.android.remotedesktop.layout.ElementType
import kotlin.math.min

/**
 * 单个透明原生 View：统一接管全部触控（按 pointerId 捕获），Canvas 绘制虚拟按键/鼠标摇杆/本地光标。
 * 不依赖 Compose 重组；onTouchEvent 热路径零分配（除 MotionEvent 访问外）。
 */
class VirtualInputOverlayView(context: Context) : View(context) {
    private var engine: VirtualInputEngine? = null
    private var frameCallback: Choreographer.FrameCallback? = null
    private var attached = false
    private var lastMouseButtonState = 0
    private var dexTouchpadLeftDown = false
    private var wheelAccumX = 0f
    private var wheelAccumY = 0f
    private var pointerCaptureRequested = false
    private var hasMouseCapture = false

    init {
        isFocusable = true
        isFocusableInTouchMode = true
    }

    var onOverlayStateChanged: (() -> Unit)? = null

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }
    private val tempRect = RectF()
    private val cursorPath = Path()
    private val dashPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        color = 0xFFFFC857.toInt()
        strokeWidth = 3f * resources.displayMetrics.density
        pathEffect = DashPathEffect(floatArrayOf(12f, 8f), 0f)
    }

    fun bind(engine: VirtualInputEngine) {
        this.engine = engine
        post { updateContentRect(width, height) }
        invalidate()
    }

    fun refreshViewport() {
        updateContentRect(width, height)
        invalidate()
    }

    fun onHostPause() {
        releasePointerCapture()
        pointerCaptureRequested = false
        lastMouseButtonState = 0
        dexTouchpadLeftDown = false
        engine?.releaseAll(sendToHost = true, reason = "host_pause")
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        attached = true
        startFrameLoop()
    }

    override fun onDetachedFromWindow() {
        attached = false
        frameCallback?.let { Choreographer.getInstance().removeFrameCallback(it) }
        frameCallback = null
        releasePointerCapture()
        lastMouseButtonState = 0
        dexTouchpadLeftDown = false
        engine?.releaseAll(sendToHost = true, reason = "detached")
        super.onDetachedFromWindow()
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (!hasWindowFocus) {
            releasePointerCapture()
            lastMouseButtonState = 0
            dexTouchpadLeftDown = false
            engine?.releaseAll(sendToHost = true, reason = "focus_lost")
        }
    }

    private fun startFrameLoop() {
        val cb = object : Choreographer.FrameCallback {
            override fun doFrame(frameTimeNanos: Long) {
                if (!attached) return
                val e = engine
                if (e != null) {
                    e.onTick(SystemClock.uptimeMillis())
                    if (e.mouseMode == MouseMode.JOYSTICK && e.joystickActive) invalidate()
                }
                Choreographer.getInstance().postFrameCallback(this)
            }
        }
        frameCallback = cb
        Choreographer.getInstance().postFrameCallback(cb)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        updateContentRect(w, h)
    }

    private fun updateContentRect(w: Int, h: Int) {
        val e = engine ?: return
        if (w <= 0 || h <= 0) return
        val caps = e.currentCapabilities()
        val aspect = caps.displayWidth.toFloat() / caps.displayHeight.toFloat().coerceAtLeast(1f)
        var cw = w.toFloat()
        var ch = cw / aspect
        if (ch > h) {
            ch = h.toFloat()
            cw = ch * aspect
        }
        val left = (w - cw) / 2f
        val top = (h - ch) / 2f
        e.updateViewport(
            com.mobihop.android.remotedesktop.input.ViewRect(left, top, left + cw, top + ch),
            resources.displayMetrics.density,
        )
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val e = engine ?: return false
        if (isMouseSource(event)) return handleMouseTouchEvent(e, event)
        if (event.actionMasked == MotionEvent.ACTION_DOWN) {
            parent?.requestDisallowInterceptTouchEvent(true)
            requestUnbufferedDispatch(event)
        }
        val canceled = event.actionMasked == MotionEvent.ACTION_CANCEL ||
            (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && (event.flags and MotionEvent.FLAG_CANCELED) != 0)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> {
                val idx = event.actionIndex
                e.onPointerDown(event.getPointerId(idx), event.getX(idx), event.getY(idx), event.eventTime)
            }
            MotionEvent.ACTION_MOVE -> {
                val historySize = event.historySize
                val pointerCount = event.pointerCount
                for (h in 0 until historySize) {
                    val t = event.getHistoricalEventTime(h)
                    for (p in 0 until pointerCount) {
                        e.onPointerMove(event.getPointerId(p), event.getHistoricalX(p, h), event.getHistoricalY(p, h), t)
                    }
                }
                for (p in 0 until pointerCount) {
                    e.onPointerMove(event.getPointerId(p), event.getX(p), event.getY(p), event.eventTime)
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_POINTER_UP -> {
                val idx = event.actionIndex
                e.onPointerUp(event.getPointerId(idx), event.getX(idx), event.getY(idx), event.eventTime, canceled)
            }
            MotionEvent.ACTION_CANCEL -> e.onPointerCancel(event.eventTime)
        }
        invalidate()
        return true
    }

    override fun performClick(): Boolean = super.performClick()

    // ───────────────────────────── 实体鼠标（Pointer Capture + 回退绝对） ─────────────────────────────

    private fun isMouseSource(event: MotionEvent): Boolean =
        event.source == InputDevice.SOURCE_MOUSE_RELATIVE || event.isFromSource(InputDevice.SOURCE_MOUSE)

    private fun handleMouseTouchEvent(e: VirtualInputEngine, event: MotionEvent): Boolean {
        val action = event.actionMasked
        if (action == MotionEvent.ACTION_DOWN) {
            parent?.requestDisallowInterceptTouchEvent(true)
            if (!hasMouseCapture && !pointerCaptureRequested) {
                pointerCaptureRequested = true
                requestFocus()
                requestPointerCapture()
            }
        }
        if (!hasMouseCapture && (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_MOVE)) {
            e.onExternalMouseAbsolute(event.x, event.y)
        }
        // 部分 Samsung DeX 触摸板（source=12290）及个别注入器不置 BUTTON_PRIMARY，只用 ACTION_DOWN/UP 表示左键。
        if (event.source == 12290 || event.buttonState == 0) {
            if (action == MotionEvent.ACTION_DOWN && !dexTouchpadLeftDown) {
                dexTouchpadLeftDown = true
                e.onExternalMouseButton("left", true)
            } else if ((action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) && dexTouchpadLeftDown) {
                dexTouchpadLeftDown = false
                e.onExternalMouseButton("left", false)
            }
        }
        when (action) {
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> syncMouseButtons(e, 0)
            else -> syncMouseButtons(e, event.buttonState)
        }
        handleMouseWheel(e, event)
        invalidate()
        return true
    }

    override fun onGenericMotionEvent(event: MotionEvent): Boolean {
        if (!isMouseSource(event)) return super.onGenericMotionEvent(event)
        val e = engine ?: return false
        val action = event.actionMasked
        if (!hasMouseCapture && (action == MotionEvent.ACTION_HOVER_MOVE || action == MotionEvent.ACTION_MOVE)) {
            e.onExternalMouseAbsolute(event.x, event.y)
        }
        syncMouseButtons(e, if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) 0 else event.buttonState)
        handleMouseWheel(e, event)
        invalidate()
        return true
    }

    override fun onCapturedPointerEvent(event: MotionEvent): Boolean {
        val e = engine ?: return false
        val action = event.actionMasked
        if (action == MotionEvent.ACTION_MOVE || action == MotionEvent.ACTION_HOVER_MOVE) {
            val dx = event.getAxisValue(MotionEvent.AXIS_RELATIVE_X)
            val dy = event.getAxisValue(MotionEvent.AXIS_RELATIVE_Y)
            if (dx != 0f || dy != 0f) e.onExternalMouseRelative(dx, dy)
        }
        syncMouseButtons(e, if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) 0 else event.buttonState)
        handleMouseWheel(e, event)
        invalidate()
        return true
    }

    override fun onPointerCaptureChange(hasCapture: Boolean) {
        super.onPointerCaptureChange(hasCapture)
        pointerCaptureRequested = false
        val was = hasMouseCapture
        hasMouseCapture = hasCapture
        if (!hasCapture && was) {
            lastMouseButtonState = 0
            dexTouchpadLeftDown = false
            wheelAccumX = 0f
            wheelAccumY = 0f
            engine?.releaseAll(sendToHost = true, reason = "pointer_capture_lost")
        }
    }

    private fun syncMouseButtons(e: VirtualInputEngine, buttonState: Int) {
        val changed = buttonState xor lastMouseButtonState
        if (changed == 0) return
        if (changed and MotionEvent.BUTTON_PRIMARY != 0) {
            e.onExternalMouseButton("left", buttonState and MotionEvent.BUTTON_PRIMARY != 0)
        }
        if (changed and MotionEvent.BUTTON_SECONDARY != 0) {
            e.onExternalMouseButton("right", buttonState and MotionEvent.BUTTON_SECONDARY != 0)
        }
        if (changed and MotionEvent.BUTTON_TERTIARY != 0) {
            e.onExternalMouseButton("middle", buttonState and MotionEvent.BUTTON_TERTIARY != 0)
        }
        if (changed and MotionEvent.BUTTON_BACK != 0) {
            e.onExternalMouseButton("back", buttonState and MotionEvent.BUTTON_BACK != 0)
        }
        if (changed and MotionEvent.BUTTON_FORWARD != 0) {
            e.onExternalMouseButton("forward", buttonState and MotionEvent.BUTTON_FORWARD != 0)
        }
        lastMouseButtonState = buttonState
    }

    private fun handleMouseWheel(e: VirtualInputEngine, event: MotionEvent) {
        val h = event.getAxisValue(MotionEvent.AXIS_HSCROLL)
        val v = event.getAxisValue(MotionEvent.AXIS_VSCROLL)
        if (h == 0f && v == 0f) return
        wheelAccumX += h
        wheelAccumY += v
        val nx = wheelAccumX.toInt()
        val ny = wheelAccumY.toInt()
        if (nx != 0 || ny != 0) {
            wheelAccumX -= nx
            wheelAccumY -= ny
            // Android 滚轮向上为负，宿主协议正值向上，因此垂直轴取反。
            e.onExternalMouseWheel(nx, -ny)
        }
    }

    override fun onDraw(canvas: Canvas) {
        val e = engine ?: return
        val rect = e.contentRect
        if (!rect.isValid) return
        val density = resources.displayMetrics.density
        // 画面内容区边界（调试壳背景由 Activity 绘制，这里仅画操作层）
        if (e.mouseMode == MouseMode.JOYSTICK && !e.editMode) drawMouseJoystick(canvas, e, density)
        for (el in e.profile.elements) {
            drawElement(canvas, e, el, density)
        }
        if (e.editMode) drawSelection(canvas, e, density)
        if (e.cursor.visible && !e.editMode) drawCursor(canvas, e, density)
    }

    private fun drawMouseJoystick(canvas: Canvas, e: VirtualInputEngine, density: Float) {
        val r = e.contentRect
        val cx = r.toViewX(e.mouseStickRect.x + e.mouseStickRect.w / 2f)
        val cy = r.toViewY(e.mouseStickRect.y + e.mouseStickRect.h / 2f)
        val radius = min(r.width * e.mouseStickRect.w, r.height * e.mouseStickRect.h) * 0.42f
        val active = e.joystickActive
        fillPaint.color = if (active) 0x552E86FF else 0x331F2937
        canvas.drawCircle(cx, cy, radius, fillPaint)
        strokePaint.color = if (active) 0xFF7CB8FF.toInt() else 0x8894A3B8.toInt()
        strokePaint.strokeWidth = 2.5f * density
        canvas.drawCircle(cx, cy, radius, strokePaint)
        val vx = e.joystickVisual.first.coerceIn(-1f, 1f)
        val vy = e.joystickVisual.second.coerceIn(-1f, 1f)
        fillPaint.color = if (active) 0xBB4C9AFF.toInt() else 0x8860A5FA.toInt()
        canvas.drawCircle(cx + vx * radius, cy + vy * radius, radius * 0.36f, fillPaint)
        textPaint.textSize = 12f * density
        textPaint.color = 0xCCFFFFFF.toInt()
        canvas.drawText("鼠标", cx, cy + radius + 16f * density, textPaint)
    }

    private fun drawElement(canvas: Canvas, e: VirtualInputEngine, el: ControlElement, density: Float) {
        val r = e.contentRect
        val l = r.toViewX(el.rect.x)
        val t = r.toViewY(el.rect.y)
        val rr = r.toViewX(el.rect.right)
        val b = r.toViewY(el.rect.bottom)
        tempRect.set(l, t, rr, b)
        val pressed = el.id in e.activeElements
        val alpha = (el.opacity * 255f).toInt().coerceIn(25, 255)
        val fill = if (pressed) 0x994C9AFF.toInt() else Color.argb(alpha, 0x1F, 0x35, 0x55)
        val stroke = if (e.editMode) 0xFFFFC857.toInt() else if (pressed) 0xFF9CC8FF.toInt() else 0xCC8AB4F8.toInt()
        fillPaint.color = fill
        strokePaint.color = stroke
        strokePaint.strokeWidth = (if (pressed) 3f else 2f) * density
        when (el.type) {
            ElementType.BUTTON -> {
                val rad = min(tempRect.width(), tempRect.height()) * 0.28f
                canvas.drawRoundRect(tempRect, rad, rad, fillPaint)
                canvas.drawRoundRect(tempRect, rad, rad, strokePaint)
                drawLabel(canvas, el.label, tempRect.centerX(), tempRect.centerY(), min(tempRect.width(), tempRect.height()) * 0.34f)
            }
            ElementType.DPAD -> {
                val cx = tempRect.centerX()
                val cy = tempRect.centerY()
                val rad = min(tempRect.width(), tempRect.height()) * 0.5f
                canvas.drawCircle(cx, cy, rad * 0.94f, fillPaint)
                canvas.drawCircle(cx, cy, rad * 0.94f, strokePaint)
                val mask = e.dpadVisual[el.id] ?: 0
                val armW = rad * 0.32f
                val armL = rad * 0.72f
                strokePaint.strokeWidth = 2.5f * density
                if (mask and 1 != 0) canvas.drawRect(cx - armW / 2, cy - armL, cx + armW / 2, cy - armW / 2, fillPaint)
                if (mask and 2 != 0) canvas.drawRect(cx - armW / 2, cy + armW / 2, cx + armW / 2, cy + armL, fillPaint)
                if (mask and 4 != 0) canvas.drawRect(cx - armL, cy - armW / 2, cx - armW / 2, cy + armW / 2, fillPaint)
                if (mask and 8 != 0) canvas.drawRect(cx + armW / 2, cy - armW / 2, cx + armL, cy + armW / 2, fillPaint)
                textPaint.color = 0xCCFFFFFF.toInt()
                textPaint.textSize = min(tempRect.width(), tempRect.height()) * 0.16f
                canvas.drawText("↑", cx, cy - armL * 0.55f, textPaint)
                canvas.drawText("↓", cx, cy + armL * 0.75f, textPaint)
                canvas.drawText("←", cx - armL * 0.62f, cy + textPaint.textSize * 0.35f, textPaint)
                canvas.drawText("→", cx + armL * 0.62f, cy + textPaint.textSize * 0.35f, textPaint)
            }
            ElementType.STICK -> {
                val cx = tempRect.centerX()
                val cy = tempRect.centerY()
                val rad = min(tempRect.width(), tempRect.height()) * 0.5f
                canvas.drawCircle(cx, cy, rad * 0.95f, fillPaint)
                canvas.drawCircle(cx, cy, rad * 0.95f, strokePaint)
                val vec = e.stickVisual[el.id] ?: (0f to 0f)
                val kx = cx + vec.first * rad * 0.55f
                val ky = cy + vec.second * rad * 0.55f
                fillPaint.color = if (pressed) 0xCC6EB1FF.toInt() else 0x994C9AFF.toInt()
                canvas.drawCircle(kx, ky, rad * 0.38f, fillPaint)
                strokePaint.color = 0xCCE2EEFF.toInt()
                strokePaint.strokeWidth = 2f * density
                canvas.drawCircle(kx, ky, rad * 0.38f, strokePaint)
                drawLabel(canvas, el.label, cx, cy + rad + 14f * density, 12f * density)
            }
            ElementType.TRIGGER -> {
                val rad = min(tempRect.width(), tempRect.height()) * 0.22f
                canvas.drawRoundRect(tempRect, rad, rad, fillPaint)
                canvas.drawRoundRect(tempRect, rad, rad, strokePaint)
                if (pressed) {
                    fillPaint.color = 0x664C9AFF
                    canvas.drawRoundRect(tempRect, rad, rad, fillPaint)
                }
                drawLabel(canvas, el.label, tempRect.centerX(), tempRect.centerY(), min(tempRect.width(), tempRect.height()) * 0.3f)
            }
        }
    }

    private fun drawLabel(canvas: Canvas, text: String, cx: Float, cy: Float, sizePx: Float) {
        if (text.isEmpty()) return
        textPaint.textSize = sizePx.coerceIn(10f, 42f)
        textPaint.color = 0xF2FFFFFF.toInt()
        val baseline = cy - (textPaint.descent() + textPaint.ascent()) / 2f
        canvas.drawText(text, cx, baseline, textPaint)
    }

    private fun drawSelection(canvas: Canvas, e: VirtualInputEngine, density: Float) {
        val id = e.selectedIdForRender ?: return
        val el = e.profile.elements.firstOrNull { it.id == id } ?: return
        val r = e.contentRect
        tempRect.set(r.toViewX(el.rect.x), r.toViewY(el.rect.y), r.toViewX(el.rect.right), r.toViewY(el.rect.bottom))
        canvas.drawRoundRect(tempRect, 8f * density, 8f * density, dashPaint)
        fillPaint.color = 0xFFFFC857.toInt()
        val hs = 12f * density
        canvas.drawCircle(tempRect.right, tempRect.bottom, hs, fillPaint)
    }

    private fun drawCursor(canvas: Canvas, e: VirtualInputEngine, density: Float) {
        val r = e.contentRect
        val x = r.toViewX(e.cursor.xNorm)
        val y = r.toViewY(e.cursor.yNorm)
        val s = 14f * density
        cursorPath.reset()
        cursorPath.moveTo(x, y)
        cursorPath.lineTo(x, y + s * 1.6f)
        cursorPath.lineTo(x + s * 0.45f, y + s * 1.2f)
        cursorPath.lineTo(x + s * 0.95f, y + s * 1.9f)
        cursorPath.lineTo(x + s * 1.2f, y + s * 1.74f)
        cursorPath.lineTo(x + s * 0.72f, y + s * 1.05f)
        cursorPath.lineTo(x + s * 1.22f, y + s * 1.02f)
        cursorPath.close()
        fillPaint.color = Color.WHITE
        canvas.drawPath(cursorPath, fillPaint)
        strokePaint.color = 0xFF111827.toInt()
        strokePaint.strokeWidth = 1.5f * density
        canvas.drawPath(cursorPath, strokePaint)
        strokePaint.color = 0x55FFFFFF
        strokePaint.strokeWidth = 1f * density
        canvas.drawCircle(x, y, s * 0.55f, strokePaint)
    }
}