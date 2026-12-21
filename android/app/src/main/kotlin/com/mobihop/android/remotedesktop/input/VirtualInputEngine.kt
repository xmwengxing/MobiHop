package com.mobihop.android.remotedesktop.input

import com.mobihop.android.remotedesktop.layout.ControlBinding
import com.mobihop.android.remotedesktop.layout.ControlElement
import com.mobihop.android.remotedesktop.layout.ControlProfile
import com.mobihop.android.remotedesktop.layout.ElementType
import com.mobihop.android.remotedesktop.layout.NormalizedRect
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sign

enum class MouseMode {
    /** 直接触摸：单指绝对鼠标点击/拖动，长按右键，双指滚动。 */
    DIRECT,

    /** 触控板相对鼠标。 */
    TRACKPAD,

    /** 虚拟鼠标摇杆（相对速度控制，点击摇杆轻点=左键）。 */
    JOYSTICK,

    /** 空白区滑屏相对视角。 */
    SWIPE_REL,
}

data class ViewRect(val left: Float, val top: Float, val right: Float, val bottom: Float) {
    val width: Float get() = right - left
    val height: Float get() = bottom - top
    val isValid: Boolean get() = width > 1f && height > 1f

    fun toNormalized(x: Float, y: Float): Pair<Float, Float> =
        ((x - left) / width).coerceIn(0f, 1f) to ((y - top) / height).coerceIn(0f, 1f)

    fun toViewX(nx: Float): Float = left + nx * width
    fun toViewY(ny: Float): Float = top + ny * height
}

interface InputEngineListener {
    fun onProfileChanged(profile: ControlProfile)
    fun onStateChanged()
}

/**
 * 虚拟鼠标与虚拟按键的统一输入内核（纯 Kotlin，无 Android 依赖，可用 JVM 单测覆盖）。
 *
 * 职责：命中测试与 pointerId 捕获、虚拟鼠标四种模式、虚拟按键/摇杆/十字键/扳机绑定、
 * 本地光标预测、手柄状态聚合、编辑模式拖动/缩放、全局 releaseAll 兜底。
 */
class VirtualInputEngine(
    initialProfile: ControlProfile,
    private var capabilities: InputCapabilities,
    private val sink: RemoteInputSink,
    private val listener: InputEngineListener? = null,
    var mouseMode: MouseMode = MouseMode.DIRECT,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    var profile: ControlProfile = initialProfile
        private set

    var editMode: Boolean = false
        private set
    var selectedElementId: String? = null
        private set

    var contentRect: ViewRect = ViewRect(0f, 0f, 1920f, 1080f)
        private set
    var densityPxPerDp: Float = 1f
        private set
    var mouseSensitivity: Float = 1f
    var mouseStickRect: NormalizedRect = NormalizedRect(0.04f, 0.56f, 0.30f, 0.40f)

    val cursor = CursorModel(capabilities.displayWidth, capabilities.displayHeight)

    /** 供渲染层读取的展示状态。 */
    val activeElements: MutableSet<String> = mutableSetOf()
    val selectedIdForRender: String? get() = if (editMode) selectedElementId else null
    val stickVisual: MutableMap<String, Pair<Float, Float>> = mutableMapOf()
    val dpadVisual: MutableMap<String, Int> = mutableMapOf()
    var joystickActive: Boolean = false
        private set
    var joystickVisual: Pair<Float, Float> = 0f to 0f
        private set

    private var sortedElements: List<ControlElement>

    private var pendingProfileNotify: ControlProfile? = null

    private val dispatcher = InputDispatcher(
        minIntervalMs = 4L,
        maxStep = 2000,
        clockMs = clockMs,
        sender = { events -> sendEvents(events) },
    )

    private val gamepad = GamepadStateAggregator()
    private var lastGamepadSent = WireGamepadState()
    private var lastGamepadSentMs = 0L

    // 共享按键/鼠标键引用计数（避免多个绑定提前抬起）
    private val keyCounts = mutableMapOf<String, Int>()
    private val mouseButtonCounts = mutableMapOf<String, Int>()

    // 指针绑定
    private val pointerToElement = mutableMapOf<Int, String>()
    private val elementToPointer = mutableMapOf<String, Int>()
    private val mouseZonePointers = mutableSetOf<Int>()
    private val toggleOn = mutableMapOf<String, Boolean>()
    private val lookStickVector = mutableMapOf<String, Pair<Float, Float>>()

    // 鼠标手势
    private val trackpadConfig get() = MouseGestureConfig(
        hostPxPerViewPx = hostPxPerViewPx(),
        sensitivity = mouseSensitivity,
        densityPxPerDp = densityPxPerDp,
    )
    private val lookConfig get() = MouseGestureConfig(
        hostPxPerViewPx = hostPxPerViewPx(),
        sensitivity = mouseSensitivity,
        densityPxPerDp = densityPxPerDp,
    )
    private var trackpad = TrackpadGestureRecognizer(trackpadConfig)
    private var swipeLook = SwipeLookRecognizer(lookConfig)

    private data class DirectPointer(
        val id: Int,
        var startX: Float,
        var startY: Float,
        var lastX: Float,
        var lastY: Float,
        val downT: Long,
        var moved: Boolean = false,
        var longFired: Boolean = false,
    )
    private val directPointers = mutableMapOf<Int, DirectPointer>()
    private var directWheelAccumX = 0f
    private var directWheelAccumY = 0f

    private var lookPointerId: Int? = null

    private var joystickPointerId: Int? = null
    private var joystickDownX = 0f
    private var joystickDownY = 0f
    private var joystickCurX = 0f
    private var joystickCurY = 0f
    private var joystickDownT = 0L
    private var joystickMoved = false
    private val joystickCenter get() = Pair(
        contentRect.toViewX(mouseStickRect.x + mouseStickRect.w / 2f),
        contentRect.toViewY(mouseStickRect.y + mouseStickRect.h / 2f),
    )
    private val joystickRadius get() = min(
        contentRect.width * mouseStickRect.w,
        contentRect.height * mouseStickRect.h,
    ) * 0.42f

    private var lastTickMs = -1L

    // 编辑模式
    private data class EditDrag(
        val elementId: String,
        val pointerId: Int,
        val resize: Boolean,
        val startNx: Float,
        val startNy: Float,
        val orig: NormalizedRect,
    )
    private var editDrag: EditDrag? = null

    init {
        sortedElements = sortElements(profile)
    }

    private fun sortElements(p: ControlProfile): List<ControlElement> =
        p.elements.withIndex()
            .sortedWith(compareByDescending<IndexedValue<ControlElement>> { it.value.layer }.thenByDescending { it.index })
            .map { it.value }

    // ───────────────────────────── 配置更新 ─────────────────────────────

    fun updateCapabilities(newCaps: InputCapabilities) {
        val wasControlling = capabilities.canControl
        if (wasControlling && !newCaps.canControl) {
            // 用旧能力发 release_all（新能力下 sink 可能拒绝发送）；先释放再切换
            releaseAll(sendToHost = true, reason = "control_revoked")
        }
        capabilities = newCaps
        cursor.updateDisplay(newCaps.displayWidth, newCaps.displayHeight)
        if (!newCaps.gamepadSupported) {
            // 宿主手柄后端消失：清空手柄状态（下发的帧会被宿主忽略，但本地状态要一致）
            gamepad.clear()
            lastGamepadSent = WireGamepadState()
        }
    }

    fun currentCapabilities(): InputCapabilities = capabilities

    fun updateViewport(rect: ViewRect, density: Float) {
        if (!rect.isValid) return
        val changed = rect != contentRect
        contentRect = rect
        densityPxPerDp = density.coerceAtLeast(0.1f)
        if (changed) {
            trackpad = TrackpadGestureRecognizer(trackpadConfig)
            swipeLook = SwipeLookRecognizer(lookConfig)
            if (mouseZonePointers.isNotEmpty() || lookPointerId != null) {
                releaseAll(sendToHost = true, reason = "viewport_changed")
            }
        }
    }

    fun updateProfile(newProfile: ControlProfile) {
        releaseAll(sendToHost = true, reason = "profile_changed")
        profile = newProfile
        sortedElements = sortElements(newProfile)
        selectedElementId = null
        if (!editMode) activeElements.clear()
        toggleOn.keys.retainAll(newProfile.elements.map { it.id }.toSet())
        listener?.onProfileChanged(newProfile)
    }

    fun switchMouseMode(mode: MouseMode) {
        if (mode == mouseMode) return
        releaseAll(sendToHost = true, reason = "mouse_mode_changed")
        mouseMode = mode
    }

    fun setEditMode(enabled: Boolean) {
        if (editMode == enabled) return
        releaseAll(sendToHost = true, reason = "edit_mode_changed")
        editMode = enabled
        editDrag = null
        if (!enabled) selectedElementId = null
        listener?.onStateChanged()
    }

    // ───────────────────────────── 事件入口 ─────────────────────────────

    fun onPointerDown(pointerId: Int, x: Float, y: Float, timeMs: Long) {
        if (editMode) {
            handleEditDown(pointerId, x, y)
            return
        }
        if (!capabilities.canControl) return

        val hit = hitTest(x, y)
        if (hit != null) {
            if (elementToPointer.containsKey(hit.id)) return
            pointerToElement[pointerId] = hit.id
            elementToPointer[hit.id] = pointerId
            activateElementOnDown(hit, x, y, timeMs)
            listener?.onStateChanged()
            return
        }
        // 空白区域归鼠标模式
        when (mouseMode) {
            MouseMode.DIRECT -> directDown(pointerId, x, y, timeMs)
            MouseMode.TRACKPAD -> {
                if (mouseZonePointers.size >= 2) return
                mouseZonePointers += pointerId
                applyMouseActions(trackpad.onDown(pointerId, x, y, timeMs))
            }
            MouseMode.SWIPE_REL -> {
                if (swipeLook.onDown(pointerId, x, y)) lookPointerId = pointerId
            }
            MouseMode.JOYSTICK -> {
                if (joystickPointerId == null && inJoystickZone(x, y)) {
                    joystickPointerId = pointerId
                    joystickDownX = x; joystickDownY = y
                    joystickCurX = x; joystickCurY = y
                    joystickDownT = timeMs
                    joystickMoved = false
                    joystickActive = true
                    joystickVisual = 0f to 0f
                    listener?.onStateChanged()
                }
            }
        }
    }

    fun onPointerMove(pointerId: Int, x: Float, y: Float, timeMs: Long) {
        if (editMode) {
            handleEditMove(pointerId, x, y)
            return
        }
        if (!capabilities.canControl) return

        val elementId = pointerToElement[pointerId]
        if (elementId != null) {
            val el = profile.elements.firstOrNull { it.id == elementId } ?: return
            moveElementPointer(el, x, y, timeMs)
            return
        }
        when (mouseMode) {
            MouseMode.DIRECT -> if (directPointers.containsKey(pointerId)) directMove(pointerId, x, y, timeMs)
            MouseMode.TRACKPAD -> if (pointerId in mouseZonePointers) {
                applyMouseActions(trackpad.onMove(pointerId, x, y, timeMs))
            }
            MouseMode.SWIPE_REL -> if (lookPointerId == pointerId) {
                swipeLook.onMove(pointerId, x, y)?.let { applyMouseActions(listOf(it)) }
            }
            MouseMode.JOYSTICK -> {
                if (joystickPointerId == pointerId) {
                    joystickCurX = x; joystickCurY = y
                    val (cx, cy) = joystickCenter
                    val radius = joystickRadius.coerceAtLeast(1f)
                    if (hypot(x - joystickDownX, y - joystickDownY) > 10f * densityPxPerDp) joystickMoved = true
                    val dx = ((x - cx) / radius).coerceIn(-1f, 1f)
                    val dy = ((y - cy) / radius).coerceIn(-1f, 1f)
                    joystickVisual = dx to dy
                    listener?.onStateChanged()
                }
            }
        }
    }

    fun onPointerUp(pointerId: Int, x: Float, y: Float, timeMs: Long, canceled: Boolean = false) {
        if (editMode) {
            handleEditUp(pointerId)
            return
        }
        val elementId = pointerToElement.remove(pointerId)
        if (elementId != null) {
            elementToPointer.remove(elementId)
            val el = profile.elements.firstOrNull { it.id == elementId }
            if (el != null) deactivateElementOnUp(el, canceled)
            listener?.onStateChanged()
            return
        }
        when (mouseMode) {
            MouseMode.DIRECT -> directUp(pointerId, x, y, timeMs, canceled)
            MouseMode.TRACKPAD -> if (mouseZonePointers.remove(pointerId)) {
                applyMouseActions(trackpad.onUp(pointerId, x, y, timeMs, canceled))
                if (mouseZonePointers.isEmpty()) trackpad = TrackpadGestureRecognizer(trackpadConfig)
            }
            MouseMode.SWIPE_REL -> if (lookPointerId == pointerId) {
                swipeLook.onUp(pointerId)
                lookPointerId = null
            }
            MouseMode.JOYSTICK -> if (joystickPointerId == pointerId) {
                val quickTap = !canceled && !joystickMoved && (timeMs - joystickDownT) < 200L
                if (quickTap) {
                    mousePress("left"); mouseRelease("left")
                }
                joystickPointerId = null
                joystickActive = false
                joystickVisual = 0f to 0f
                listener?.onStateChanged()
            }
        }
    }

    /** 系统手势抢占/取消：释放所有指针与按下状态（不触发点击）。 */
    fun onPointerCancel(timeMs: Long) {
        if (editMode) {
            editDrag?.let { drag ->
                val el = profile.elements.firstOrNull { it.id == drag.elementId }
                if (el != null) replaceElement(el.copy(rect = drag.orig))
            }
            editDrag = null
            pointerToElement.clear(); elementToPointer.clear()
            return
        }
        releaseAll(sendToHost = true, reason = "pointer_cancel")
    }

    /** 每帧（Choreographer）调用：长按检测、摇杆鼠标速度、手柄心跳、位移 flush。 */
    fun onTick(timeMs: Long) {
        if (!capabilities.canControl || editMode) {
            lastTickMs = timeMs
            return
        }
        val dt = if (lastTickMs < 0) 0f else ((timeMs - lastTickMs) / 1000f).coerceIn(0f, 0.05f)
        lastTickMs = timeMs

        dispatcher.flushIfDue(timeMs)

        if (mouseMode == MouseMode.TRACKPAD) {
            applyMouseActions(trackpad.onTick(timeMs))
        }
        if (mouseMode == MouseMode.DIRECT) {
            directTick(timeMs)
        }
        val maxSpeed = capabilities.displayWidth * 1.2f * mouseSensitivity
        if (mouseMode == MouseMode.JOYSTICK && joystickPointerId != null && joystickActive) {
            val (cx, cy) = joystickCenter
            val radius = joystickRadius.coerceAtLeast(1f)
            var dx = (joystickCurX - cx) / radius
            var dy = (joystickCurY - cy) / radius
            val rawMag = hypot(dx, dy)
            if (rawMag > 0.12f) {
                val mag = min(rawMag, 1f)
                val curve = ((mag - 0.12f) / 0.88f).pow(1.6f)
                val n = curve / rawMag
                val vx = dx * n * maxSpeed
                val vy = dy * n * maxSpeed
                if (dt > 0f) dispatcher.enqueueRel(vx * dt, vy * dt)
            }
        }
        for ((elId, vec) in lookStickVector) {
            val el = profile.elements.firstOrNull { it.id == elId } ?: continue
            val b = el.binding as? ControlBinding.MouseLook ?: continue
            val speed = maxSpeed * b.sensitivity
            if (dt > 0f && (vec.first != 0f || vec.second != 0f)) {
                dispatcher.enqueueRel(vec.first * speed * dt, vec.second * speed * dt)
            }
        }
        maybeSendGamepad(timeMs, heartbeat = true)
        listener?.onStateChanged()
    }

    /**
     * 全局释放：清空本地所有按下状态并（可选）向宿主发送 release_all。
     * 触发点：切后台、失焦、收回控制、断线、转屏、切换布局/模式、进入编辑、系统取消。
     */
    fun releaseAll(sendToHost: Boolean = true, reason: String = "release_all") {
        pointerToElement.clear()
        elementToPointer.clear()
        mouseZonePointers.clear()
        directPointers.clear()
        directWheelAccumX = 0f; directWheelAccumY = 0f
        trackpad = TrackpadGestureRecognizer(trackpadConfig)
        swipeLook = SwipeLookRecognizer(lookConfig)
        lookPointerId = null
        joystickPointerId = null
        joystickActive = false
        joystickVisual = 0f to 0f
        stickVisual.clear()
        dpadVisual.clear()
        lookStickVector.clear()
        editDrag = null
        if (!editMode) activeElements.clear() else activeElements.retainAll(toggleOn.filterValues { it }.keys)
        keyCounts.clear()
        mouseButtonCounts.clear()
        gamepad.clear()
        lastGamepadSent = WireGamepadState()
        lastGamepadSentMs = 0L
        dispatcher.clearPending()
        if (sendToHost && capabilities.canControl) sink.releaseAll()
        lastTickMs = -1L
        listener?.onStateChanged()
    }

    // ───────────────────────────── 鼠标模式实现 ─────────────────────────────

    private fun hostPxPerViewPx(): Float {
        val w = contentRect.width.coerceAtLeast(1f)
        return capabilities.displayWidth / w
    }

    private fun applyMouseActions(actions: List<MouseAction>) {
        if (actions.isEmpty()) return
        for (a in actions) {
            when (a) {
                is MouseAction.MoveRel -> dispatcher.enqueueRel(a.dx, a.dy)
                is MouseAction.Button -> if (a.down) mousePress(a.button) else mouseRelease(a.button)
                is MouseAction.Wheel -> dispatcher.enqueue(WireInputEvent.MouseWheel(a.dx, a.dy))
            }
        }
    }

    private fun directDown(pointerId: Int, x: Float, y: Float, timeMs: Long) {
        if (directPointers.size >= 2) return
        val p = DirectPointer(pointerId, x, y, x, y, timeMs)
        directPointers[pointerId] = p
        if (directPointers.size == 1) {
            val (nx, ny) = contentRect.toNormalized(x, y)
            dispatcher.enqueue(WireInputEvent.MouseMove(nx.toDouble(), ny.toDouble()))
            mousePress("left")
        } else {
            // 第二指落下 → 进入双指滚动：先松开左键
            if (directPointers.values.any { it.moved }) {
                mouseRelease("left")
            }
            directWheelAccumX = 0f; directWheelAccumY = 0f
        }
    }

    private fun directMove(pointerId: Int, x: Float, y: Float, timeMs: Long) {
        val p = directPointers[pointerId] ?: return
        val dx = x - p.lastX
        val dy = y - p.lastY
        p.lastX = x; p.lastY = y
        if (!p.moved && hypot(x - p.startX, y - p.startY) > 12f * densityPxPerDp) p.moved = true
        if (directPointers.size == 2) {
            directWheelAccumX += dx / 2f
            directWheelAccumY += dy / 2f
            val step = 24f * densityPxPerDp
            while (abs(directWheelAccumX) >= step || abs(directWheelAccumY) >= step) {
                val nx = if (abs(directWheelAccumX) >= step) sign(directWheelAccumX).toInt() else 0
                val ny = if (abs(directWheelAccumY) >= step) sign(directWheelAccumY).toInt() else 0
                directWheelAccumX -= nx * step
                directWheelAccumY -= ny * step
                dispatcher.enqueue(WireInputEvent.MouseWheel(nx * 120, -ny * 120))
            }
            return
        }
        val (nx, ny) = contentRect.toNormalized(x, y)
        dispatcher.enqueue(WireInputEvent.MouseMove(nx.toDouble(), ny.toDouble()))
        if (!p.longFired && p.moved) {
            // 长按已触发右键后移动：保持右键点击已结束，只移动光标
        }
    }

    private fun directTick(timeMs: Long) {
        if (directPointers.size != 1) return
        val p = directPointers.values.first()
        if (!p.moved && !p.longFired && timeMs - p.downT >= 500L) {
            p.longFired = true
            mouseRelease("left")
            mousePress("right"); mouseRelease("right")
        }
    }

    private fun directUp(pointerId: Int, x: Float, y: Float, timeMs: Long, canceled: Boolean) {
        val p = directPointers.remove(pointerId) ?: return
        if (directPointers.isEmpty()) {
            if (!p.longFired) mouseRelease("left")
            directWheelAccumX = 0f; directWheelAccumY = 0f
        } else {
            // 还有一指：结束滚动模式，避免残留滚动状态
            directPointers.clear()
            mouseRelease("left")
            directWheelAccumX = 0f; directWheelAccumY = 0f
        }
    }

    // ───────────────────────────── 实体鼠标 ─────────────────────────────

    /** 捕获到的实体鼠标相对位移（View 像素），按画面缩放与灵敏度换算为宿主像素。 */
    fun onExternalMouseRelative(dxView: Float, dyView: Float) {
        if (!capabilities.canControl || !dxView.isFinite() || !dyView.isFinite()) return
        val scale = hostPxPerViewPx() * mouseSensitivity
        dispatcher.enqueueRel(dxView * scale, dyView * scale)
    }

    /** 指针捕获不可用时的回退：按 SOURCE_MOUSE 绝对坐标发送 mouse_move。 */
    fun onExternalMouseAbsolute(viewX: Float, viewY: Float) {
        if (!capabilities.canControl) return
        val (nx, ny) = contentRect.toNormalized(viewX, viewY)
        dispatcher.enqueue(WireInputEvent.MouseMove(nx.toDouble(), ny.toDouble()))
    }

    fun onExternalMouseButton(button: String, down: Boolean) {
        if (!capabilities.canControl) return
        if (down) mousePress(button) else mouseRelease(button)
    }

    /** 滚轮转数（±1 对应宿主一格 ±120）；垂直轴由调用方按 Android 方向约定取反。 */
    fun onExternalMouseWheel(dxNotches: Int, dyNotches: Int) {
        if (!capabilities.canControl) return
        if (dxNotches == 0 && dyNotches == 0) return
        dispatcher.enqueue(WireInputEvent.MouseWheel(dxNotches * 120, dyNotches * 120))
    }

    private fun inJoystickZone(x: Float, y: Float): Boolean {
        val (nx, ny) = contentRect.toNormalized(x, y)
        return mouseStickRect.contains(nx, ny)
    }

    // ───────────────────────────── 元素动作 ─────────────────────────────

    private fun hitTest(x: Float, y: Float): ControlElement? {
        if (!contentRect.isValid) return null
        val (nx, ny) = contentRect.toNormalized(x, y)
        for (el in sortedElements) {
            if (el.rect.contains(nx, ny)) return el
        }
        return null
    }

    private fun elementCenter(el: ControlElement): Pair<Float, Float> = Pair(
        contentRect.toViewX(el.rect.x + el.rect.w / 2f),
        contentRect.toViewY(el.rect.y + el.rect.h / 2f),
    )

    private fun activateElementOnDown(el: ControlElement, x: Float, y: Float, timeMs: Long) {
        when (el.type) {
            ElementType.BUTTON -> {
                if (el.toggle) {
                    val nowOn = !(toggleOn[el.id] ?: false)
                    toggleOn[el.id] = nowOn
                    if (nowOn) {
                        activateBinding(el, el.binding, timeMs)
                        activeElements += el.id
                    } else {
                        deactivateBinding(el, el.binding, timeMs)
                        activeElements -= el.id
                    }
                } else {
                    activeElements += el.id
                    activateBinding(el, el.binding, timeMs)
                }
            }
            ElementType.DPAD -> {
                activeElements += el.id
                updateDpad(el, x, y, timeMs)
            }
            ElementType.STICK -> {
                activeElements += el.id
                updateStick(el, x, y, timeMs)
            }
            ElementType.TRIGGER -> {
                activeElements += el.id
                val slot = "el:${el.id}"
                when (val b = el.binding) {
                    is ControlBinding.GamepadTrigger -> {
                        if (capabilities.gamepadSupported) {
                            gamepad.setTrigger(b.trigger, slot, 255)
                            maybeSendGamepad(timeMs)
                        }
                    }
                    is ControlBinding.GamepadButton -> gamepadButtonPress(b.bit, timeMs)
                    else -> Unit
                }
            }
        }
    }

    private fun moveElementPointer(el: ControlElement, x: Float, y: Float, timeMs: Long) {
        when (el.type) {
            ElementType.DPAD -> updateDpad(el, x, y, timeMs)
            ElementType.STICK -> updateStick(el, x, y, timeMs)
            else -> Unit
        }
    }

    private fun deactivateElementOnUp(el: ControlElement, canceled: Boolean) {
        when (el.type) {
            ElementType.BUTTON -> {
                if (el.toggle) {
                    activeElements.toggleVisual(el.id, toggleOn[el.id] ?: false)
                } else {
                    activeElements -= el.id
                    deactivateBinding(el, el.binding, clockMs())
                }
            }
            ElementType.DPAD -> {
                activeElements -= el.id
                val old = dpadVisual[el.id] ?: 0
                setDpadMask(el, old, 0, clockMs())
                dpadVisual.remove(el.id)
            }
            ElementType.STICK -> {
                activeElements -= el.id
                stickVisual.remove(el.id)
                lookStickVector.remove(el.id)
                val b = el.binding
                if (b is ControlBinding.GamepadAxis) {
                    gamepad.clearAxis(b.axis, "stick:${el.id}")
                    maybeSendGamepad(clockMs())
                }
            }
            ElementType.TRIGGER -> {
                activeElements -= el.id
                val slot = "el:${el.id}"
                when (val b = el.binding) {
                    is ControlBinding.GamepadTrigger -> {
                        gamepad.clearTrigger(b.trigger, slot)
                        maybeSendGamepad(clockMs())
                    }
                    is ControlBinding.GamepadButton -> gamepadButtonRelease(b.bit, clockMs())
                    else -> Unit
                }
            }
        }
    }

    private fun MutableSet<String>.toggleVisual(id: String, on: Boolean) {
        if (on) add(id) else remove(id)
    }

    private fun updateDpad(el: ControlElement, x: Float, y: Float, timeMs: Long) {
        val (cx, cy) = elementCenter(el)
        val hw = (contentRect.width * el.rect.w / 2f).coerceAtLeast(1f)
        val hh = (contentRect.height * el.rect.h / 2f).coerceAtLeast(1f)
        val dx = (x - cx) / hw
        val dy = (y - cy) / hh
        var mask = 0
        if (hypot(dx, dy) > 0.25f) {
            if (dy < -0.25f) mask = mask or 1
            if (dy > 0.25f) mask = mask or 2
            if (dx < -0.25f) mask = mask or 4
            if (dx > 0.25f) mask = mask or 8
        }
        val old = dpadVisual[el.id] ?: 0
        if (old == mask) return
        dpadVisual[el.id] = mask
        setDpadMask(el, old, mask, timeMs)
        listener?.onStateChanged()
    }

    private fun setDpadMask(el: ControlElement, oldMask: Int, newMask: Int, timeMs: Long) {
        val b = el.binding as? ControlBinding.Dpad ?: return
        val codes = listOf("up", "down", "left", "right")
        for (i in 0..3) {
            val bit = 1 shl i
            val was = oldMask and bit != 0
            val now = newMask and bit != 0
            if (was == now) continue
            val pressed = now
            if (b.output == "gamepad") {
                val gamepadBit = 12 + i
                if (pressed) gamepadButtonPress(gamepadBit, timeMs) else gamepadButtonRelease(gamepadBit, timeMs)
            } else {
                val code = when (i) {
                    0 -> b.up; 1 -> b.down; 2 -> b.left; else -> b.right
                }
                if (pressed) keyPress(code) else keyRelease(code)
            }
        }
        check(codes.size == 4)
    }

    private fun updateStick(el: ControlElement, x: Float, y: Float, timeMs: Long) {
        val (cx, cy) = elementCenter(el)
        val radius = min(contentRect.width * el.rect.w, contentRect.height * el.rect.h) / 2f
        var dx = (x - cx) / radius.coerceAtLeast(1f)
        var dy = (y - cy) / radius.coerceAtLeast(1f)
        val rawMag = hypot(dx, dy)
        if (rawMag > 1f) { dx /= rawMag; dy /= rawMag }
        stickVisual[el.id] = dx to dy
        val mag = min(hypot(dx, dy), 1f)
        val dead = 0.12f
        val (ux, uy) = if (mag <= dead) {
            0f to 0f
        } else {
            val curve = ((mag - dead) / (1f - dead)).pow(1.6f)
            val scale = curve / mag
            dx * scale to dy * scale
        }
        when (val b = el.binding) {
            is ControlBinding.GamepadAxis -> {
                if (capabilities.gamepadSupported) {
                    gamepad.setAxis(b.axis, "stick:${el.id}", ux, uy)
                    maybeSendGamepad(timeMs)
                }
            }
            is ControlBinding.MouseLook -> {
                lookStickVector[el.id] = ux to uy
            }
            else -> Unit
        }
    }

    private fun activateBinding(el: ControlElement, b: ControlBinding, timeMs: Long) {
        when (b) {
            is ControlBinding.Key -> keyPress(b.code)
            is ControlBinding.Combo -> {
                b.mods.forEach { keyPress(it) }
                keyPress(b.code)
            }
            is ControlBinding.MouseButton -> mousePress(b.button)
            is ControlBinding.MouseWheel -> {
                val dy = if (b.direction == "up") 120 else -120
                dispatcher.enqueue(WireInputEvent.MouseWheel(0, dy))
            }
            is ControlBinding.GamepadButton -> gamepadButtonPress(b.bit, timeMs)
            else -> Unit
        }
    }

    private fun deactivateBinding(el: ControlElement, b: ControlBinding, timeMs: Long) {
        when (b) {
            is ControlBinding.Key -> keyRelease(b.code)
            is ControlBinding.Combo -> {
                keyRelease(b.code)
                b.mods.asReversed().forEach { keyRelease(it) }
            }
            is ControlBinding.MouseButton -> mouseRelease(b.button)
            is ControlBinding.MouseWheel -> Unit
            is ControlBinding.GamepadButton -> gamepadButtonRelease(b.bit, timeMs)
            else -> Unit
        }
    }

    private fun keyPress(code: String) {
        val c = keyCounts[code] ?: 0
        keyCounts[code] = c + 1
        if (c == 0) dispatcher.enqueue(WireInputEvent.Key(code, true))
    }

    private fun keyRelease(code: String) {
        val c = keyCounts[code] ?: 0
        if (c <= 0) return
        if (c == 1) {
            keyCounts.remove(code)
            dispatcher.enqueue(WireInputEvent.Key(code, false))
        } else {
            keyCounts[code] = c - 1
        }
    }

    private fun mousePress(button: String) {
        val c = mouseButtonCounts[button] ?: 0
        mouseButtonCounts[button] = c + 1
        if (c == 0) dispatcher.enqueue(WireInputEvent.MouseButton(button, true))
    }

    private fun mouseRelease(button: String) {
        val c = mouseButtonCounts[button] ?: 0
        if (c <= 0) return
        if (c == 1) {
            mouseButtonCounts.remove(button)
            dispatcher.enqueue(WireInputEvent.MouseButton(button, false))
        } else {
            mouseButtonCounts[button] = c - 1
        }
    }

    private fun gamepadButtonPress(bit: Int, timeMs: Long) {
        if (!capabilities.gamepadSupported) return
        if (gamepad.pressButton(bit)) maybeSendGamepad(timeMs)
    }

    private fun gamepadButtonRelease(bit: Int, timeMs: Long) {
        if (!capabilities.gamepadSupported) return
        if (gamepad.releaseButton(bit)) maybeSendGamepad(timeMs)
    }

    private fun maybeSendGamepad(nowMs: Long, heartbeat: Boolean = false) {
        if (!capabilities.gamepadSupported || !capabilities.canControl) return
        val state = gamepad.snapshot()
        val changed = state != lastGamepadSent
        val heartbeatDue = !state.isNeutral() && nowMs - lastGamepadSentMs >= 60L
        if (changed || (heartbeat && heartbeatDue)) {
            sink.sendGamepad(state)
            lastGamepadSent = state
            lastGamepadSentMs = nowMs
        }
    }

    private fun sendEvents(events: List<WireInputEvent>) {
        if (events.isEmpty()) return
        if (!capabilities.canControl) return
        sink.sendInput(events)
        for (ev in events) {
            when (ev) {
                is WireInputEvent.MouseMove -> cursor.moveAbs(ev.x.toFloat(), ev.y.toFloat())
                is WireInputEvent.MouseMoveRel -> cursor.moveRel(ev.dx, ev.dy)
                else -> Unit
            }
        }
    }

    // ───────────────────────────── 编辑模式 ─────────────────────────────

    private fun handleEditDown(pointerId: Int, x: Float, y: Float) {
        val (nx, ny) = contentRect.toNormalized(x, y)
        val hit = hitTest(x, y)
        selectedElementId = hit?.id
        editDrag = null
        if (hit != null) {
            val elemPxW = contentRect.width * hit.rect.w
            val elemPxH = contentRect.height * hit.rect.h
            val handlePx = min(24f * densityPxPerDp, min(elemPxW, elemPxH) * 0.45f)
            val handleNormX = handlePx / contentRect.width.coerceAtLeast(1f)
            val handleNormY = handlePx / contentRect.height.coerceAtLeast(1f)
            val nearHandle = nx >= hit.rect.x && ny >= hit.rect.y &&
                hit.rect.right - nx <= handleNormX && hit.rect.bottom - ny <= handleNormY
            editDrag = EditDrag(hit.id, pointerId, nearHandle, nx, ny, hit.rect)
            if (nearHandle) {
                // 保留右下角缩放
            }
        }
        listener?.onStateChanged()
        listener?.onProfileChanged(profile)
    }

    private fun handleEditMove(pointerId: Int, x: Float, y: Float) {
        val drag = editDrag ?: return
        if (drag.pointerId != pointerId) return
        val (nx, ny) = contentRect.toNormalized(x, y)
        val el = profile.elements.firstOrNull { it.id == drag.elementId } ?: return
        val newRect = if (drag.resize) {
            val w = (nx - drag.orig.x).coerceIn(0.02f, 1f - drag.orig.x)
            val h = (ny - drag.orig.y).coerceIn(0.02f, 1f - drag.orig.y)
            drag.orig.copy(w = w, h = h)
        } else {
            val x0 = (drag.orig.x + (nx - drag.startNx)).coerceIn(0f, 1f - drag.orig.w)
            val y0 = (drag.orig.y + (ny - drag.startNy)).coerceIn(0f, 1f - drag.orig.h)
            drag.orig.copy(x = x0, y = y0)
        }
        replaceElement(el.copy(rect = newRect))
    }

    private fun handleEditUp(pointerId: Int) {
        if (editDrag?.pointerId == pointerId) {
            editDrag = null
            listener?.onProfileChanged(profile)
        }
    }

    private fun replaceElement(element: ControlElement) {
        val updated = profile.copy(
            revision = profile.revision + 1,
            elements = profile.elements.map { if (it.id == element.id) element else it },
        )
        profile = updated
        sortedElements = sortElements(updated)
        listener?.onProfileChanged(updated)
        listener?.onStateChanged()
    }

    fun addElement(type: ElementType): ControlElement {
        val count = profile.elements.size
        val id = "e${nextIdSuffix()}"
        val offset = (count % 5) * 0.04f
        val binding = when (type) {
            ElementType.BUTTON -> ControlBinding.Key("KeyW")
            ElementType.DPAD -> ControlBinding.Dpad(output = "gamepad")
            ElementType.STICK -> ControlBinding.GamepadAxis("left")
            ElementType.TRIGGER -> ControlBinding.GamepadTrigger("rt")
        }
        val rect = when (type) {
            ElementType.BUTTON -> NormalizedRect(0.35f + offset, 0.30f + offset, 0.10f, 0.14f)
            ElementType.DPAD -> NormalizedRect(0.08f + offset, 0.52f, 0.24f, 0.38f)
            ElementType.STICK -> NormalizedRect(0.65f - offset, 0.50f, 0.24f, 0.36f)
            ElementType.TRIGGER -> NormalizedRect(0.84f, 0.12f, 0.09f, 0.24f)
        }
        val label = when (type) {
            ElementType.BUTTON -> "键"
            ElementType.DPAD -> "方向"
            ElementType.STICK -> "摇杆"
            ElementType.TRIGGER -> "扳机"
        }
        val el = ControlElement(id = id, type = type, label = label, rect = rect, binding = binding)
        val updated = profile.copy(revision = profile.revision + 1, elements = profile.elements + el)
        profile = updated
        sortedElements = sortElements(updated)
        selectedElementId = id
        listener?.onProfileChanged(updated)
        listener?.onStateChanged()
        return el
    }

    private fun nextIdSuffix(): Int {
        val used = profile.elements.mapNotNull { it.id.removePrefix("e").toIntOrNull() }.toSet()
        var i = 1
        while (i in used) i++
        return i
    }

    fun deleteSelected() {
        val id = selectedElementId ?: return
        val updated = profile.copy(revision = profile.revision + 1, elements = profile.elements.filterNot { it.id == id })
        selectedElementId = null
        profile = updated
        sortedElements = sortElements(updated)
        listener?.onProfileChanged(updated)
        listener?.onStateChanged()
    }

    fun updateSelectedBinding(binding: ControlBinding) {
        val id = selectedElementId ?: return
        val el = profile.elements.firstOrNull { it.id == id } ?: return
        replaceElement(el.copy(binding = binding))
    }

    fun updateSelectedLabel(label: String) {
        val id = selectedElementId ?: return
        val el = profile.elements.firstOrNull { it.id == id } ?: return
        replaceElement(el.copy(label = label.take(16)))
    }

    fun updateSelectedOpacity(opacity: Float) {
        val id = selectedElementId ?: return
        val el = profile.elements.firstOrNull { it.id == id } ?: return
        replaceElement(el.copy(opacity = opacity.coerceIn(0.1f, 1f)))
    }

    fun selectElement(id: String?) {
        selectedElementId = id
        listener?.onStateChanged()
    }
}


