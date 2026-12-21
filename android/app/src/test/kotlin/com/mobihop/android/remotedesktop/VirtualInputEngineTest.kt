package com.mobihop.android.remotedesktop

import com.mobihop.android.remotedesktop.input.InputCapabilities
import com.mobihop.android.remotedesktop.input.InputEngineListener
import com.mobihop.android.remotedesktop.input.MouseMode
import com.mobihop.android.remotedesktop.input.RemoteInputSink
import com.mobihop.android.remotedesktop.input.VirtualInputEngine
import com.mobihop.android.remotedesktop.input.ViewRect
import com.mobihop.android.remotedesktop.input.WireGamepadState
import com.mobihop.android.remotedesktop.input.WireInputEvent
import com.mobihop.android.remotedesktop.layout.ControlBinding
import com.mobihop.android.remotedesktop.layout.ControlElement
import com.mobihop.android.remotedesktop.layout.ControlProfile
import com.mobihop.android.remotedesktop.layout.ElementType
import com.mobihop.android.remotedesktop.layout.NormalizedRect
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class RecordingSink : RemoteInputSink {
    val events = mutableListOf<WireInputEvent>()
    val gamepads = mutableListOf<WireGamepadState>()
    var releaseAllCount = 0
    override fun sendInput(events: List<WireInputEvent>) { this.events += events }
    override fun sendGamepad(state: WireGamepadState) { gamepads += state }
    override fun releaseAll() { releaseAllCount++ }
}

class VirtualInputEngineTest {
    private fun profile(vararg elements: ControlElement) = ControlProfile("test", "Test", elements = elements.toList())

    private fun button(id: String, rect: NormalizedRect, binding: ControlBinding, toggle: Boolean = false) =
        ControlElement(id, ElementType.BUTTON, "B", rect, 0.5f, 1, toggle, binding)

    private fun newEngine(
        profile: ControlProfile,
        sink: RecordingSink,
        caps: InputCapabilities = InputCapabilities(displayWidth = 1920, displayHeight = 1080),
        mode: MouseMode = MouseMode.SWIPE_REL,
        clock: () -> Long = { 0L },
    ): VirtualInputEngine {
        val e = VirtualInputEngine(profile, caps, sink, listener = null, mouseMode = mode, clockMs = clock)
        e.updateViewport(ViewRect(0f, 0f, 1920f, 1080f), 1f)
        return e
    }

    @Test
    fun threeFingerConcurrentButtonStickAndLook() {
        var now = 0L
        val sink = RecordingSink()
        val keyBtn = button("btn", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.Key("KeyW"))
        val stickEl = ControlElement("stick", ElementType.STICK, "L", NormalizedRect(0.7f, 0.1f, 0.2f, 0.3f), binding = ControlBinding.GamepadAxis("left"))
        val e = newEngine(profile(keyBtn, stickEl), sink, clock = { now })
        // P1 on button center (288,162)
        e.onPointerDown(1, 288f, 162f, now)
        assertTrue(sink.events.contains(WireInputEvent.Key("KeyW", true)))
        // P2 stick center (1536,270) → pull right 90%
        e.onPointerDown(2, 1536f, 270f, now)
        e.onPointerMove(2, 1682f, 270f, now)
        val pad = sink.gamepads.last()
        assertTrue("左摇杆应向右: $pad", pad.lx > 20000)
        // P3 blank area look
        e.onPointerDown(3, 1000f, 900f, now)
        now = 10
        e.onPointerMove(3, 1020f, 900f, now)
        e.onTick(20)
        assertTrue(sink.events.any { it is WireInputEvent.MouseMoveRel && it.dx > 0 })
        // 释放 P1 → 仅 W up，摇杆不受影响
        e.onPointerUp(1, 288f, 162f, now)
        assertTrue(sink.events.contains(WireInputEvent.Key("KeyW", false)))
        assertTrue(sink.gamepads.last().lx > 20000)
        // 释放 P2 → 摇杆归零帧
        e.onPointerUp(2, 1682f, 270f, now)
        assertTrue(sink.gamepads.last().let { it.lx == 0 && it.ly == 0 })
    }

    @Test
    fun cancelReleasesEverythingWithoutStuckKeys() {
        var now = 0L
        val sink = RecordingSink()
        val keyBtn = button("btn", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.Key("KeyW"))
        val e = newEngine(profile(keyBtn), sink, clock = { now })
        e.onPointerDown(1, 288f, 162f, now)
        assertTrue(sink.events.contains(WireInputEvent.Key("KeyW", true)))
        e.onPointerCancel(now)
        assertEquals(1, sink.releaseAllCount)
        // 取消后迟到的事件不得再触发动作
        e.onPointerUp(1, 288f, 162f, now)
        assertFalse(sink.events.contains(WireInputEvent.Key("KeyW", false)))
    }

    @Test
    fun gamepadUnsupportedProducesNoFrames() {
        var now = 0L
        val sink = RecordingSink()
        val btn = button("a", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.GamepadButton(0))
        val e = newEngine(profile(btn), sink, caps = InputCapabilities(displayWidth = 1920, displayHeight = 1080, gamepadSupported = false), clock = { now })
        e.onPointerDown(1, 288f, 162f, now)
        e.onTick(100)
        assertTrue(sink.gamepads.isEmpty())
    }

    @Test
    fun sharedMouseButtonRefCountDoesNotReleaseEarly() {
        var now = 0L
        val sink = RecordingSink()
        val b1 = button("b1", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.MouseButton("left"))
        val b2 = button("b2", NormalizedRect(0.4f, 0.1f, 0.1f, 0.1f), ControlBinding.MouseButton("left"))
        val e = newEngine(profile(b1, b2), sink, clock = { now })
        e.onPointerDown(1, 288f, 162f, now)
        e.onPointerDown(2, 864f, 162f, now)
        val downs = sink.events.filterIsInstance<WireInputEvent.MouseButton>().count { it.down }
        assertEquals(1, downs)
        e.onPointerUp(1, 288f, 162f, now)
        assertFalse(sink.events.any { it == WireInputEvent.MouseButton("left", false) })
        e.onPointerUp(2, 864f, 162f, now)
        assertTrue(sink.events.contains(WireInputEvent.MouseButton("left", false)))
    }

    @Test
    fun comboKeyOrderAndToggle() {
        var now = 0L
        val sink = RecordingSink()
        val combo = button("c", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.Combo(listOf("ControlLeft"), "KeyE"))
        val toggle = button("t", NormalizedRect(0.5f, 0.1f, 0.1f, 0.1f), ControlBinding.Key("KeyW"), toggle = true)
        val e = newEngine(profile(combo, toggle), sink, clock = { now })
        e.onPointerDown(1, 288f, 162f, now)
        e.onPointerUp(1, 288f, 162f, now)
        val keyEvents = sink.events.filterIsInstance<WireInputEvent.Key>()
        assertEquals(
            listOf(
                WireInputEvent.Key("ControlLeft", true),
                WireInputEvent.Key("KeyE", true),
                WireInputEvent.Key("KeyE", false),
                WireInputEvent.Key("ControlLeft", false),
            ),
            keyEvents,
        )
        // toggle: 第一次按下开，抬起保持；第二次按下关
        e.onPointerDown(2, 1152f, 162f, now)
        e.onPointerUp(2, 1152f, 162f, now)
        assertTrue(e.activeElements.contains("t"))
        e.onPointerDown(3, 1152f, 162f, now)
        e.onPointerUp(3, 1152f, 162f, now)
        assertFalse(e.activeElements.contains("t"))
        assertEquals(1, sink.events.filterIsInstance<WireInputEvent.Key>().count { it.code == "KeyW" && it.down })
        assertEquals(1, sink.events.filterIsInstance<WireInputEvent.Key>().count { it.code == "KeyW" && !it.down })
    }

    @Test
    fun trackpadModeEmitsRelativeMoveAndCursor() {
        var now = 0L
        val sink = RecordingSink()
        val e = newEngine(profile(), sink, mode = MouseMode.TRACKPAD, clock = { now })
        e.onPointerDown(1, 500f, 500f, now)
        now = 10
        e.onPointerMove(1, 530f, 500f, now)
        e.onPointerUp(1, 530f, 500f, now + 400)
        val rel = sink.events.filterIsInstance<WireInputEvent.MouseMoveRel>()
        assertEquals(30, rel.sumOf { it.dx })
        assertTrue(e.cursor.xNorm > 0.5f)
    }

    @Test
    fun joystickModeTicksAndQuickTapClicks() {
        var now = 0L
        val sink = RecordingSink()
        val e = newEngine(profile(), sink, mode = MouseMode.JOYSTICK, clock = { now })
        // 摇杆中心在 (0.04+0.15)*1920=364.8, (0.56+0.2)*1080=820.8
        e.onPointerDown(1, 365f, 820f, now)
        e.onPointerMove(1, 500f, 820f, now)
        var ticks = 0
        while (ticks < 5) { now += 16; e.onTick(now); ticks++ }
        val rel = sink.events.filterIsInstance<WireInputEvent.MouseMoveRel>()
        assertTrue("摇杆应持续产生相对位移", rel.sumOf { it.dx } > 0)
        e.onPointerUp(1, 500f, 820f, now)
        // 轻点摇杆 → 左键点击
        val before = sink.events.size
        now += 300
        e.onPointerDown(2, 365f, 820f, now)
        e.onPointerUp(2, 365f, 820f, now + 50)
        val click = sink.events.drop(before).filterIsInstance<WireInputEvent.MouseButton>()
        assertEquals(listOf(true, false), click.map { it.down })
    }

    @Test
    fun capabilityRevokeReleasesAndBlocksInput() {
        var now = 0L
        val sink = RecordingSink()
        val btn = button("btn", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.Key("KeyW"))
        val e = newEngine(profile(btn), sink, clock = { now })
        e.onPointerDown(1, 288f, 162f, now)
        val before = sink.events.size
        e.updateCapabilities(e.currentCapabilities().copy(controlEnabled = false))
        assertEquals(1, sink.releaseAllCount)
        e.onPointerDown(2, 288f, 162f, now)
        assertEquals(before, sink.events.size)
    }

    @Test
    fun editorDragAndResizeUpdatesNormalizedRect() {
        var now = 0L
        val sink = RecordingSink()
        val btn = button("btn", NormalizedRect(0.1f, 0.1f, 0.1f, 0.1f), ControlBinding.Key("KeyW"))
        val mutated = mutableListOf<ControlProfile>()
        val e = VirtualInputEngine(
            profile(btn),
            InputCapabilities(),
            sink,
            listener = object : InputEngineListener {
                override fun onProfileChanged(profile: ControlProfile) { mutated += profile }
                override fun onStateChanged() = Unit
            },
            mouseMode = MouseMode.DIRECT,
            clockMs = { now },
        )
        e.updateViewport(ViewRect(0f, 0f, 1920f, 1080f), 1f)
        e.setEditMode(true)
        // 选中并拖动：从元素中心 (288,162) 拖到 (480, 270) → 归一化 +0.1, +0.1
        e.onPointerDown(1, 288f, 162f, now)
        e.onPointerMove(1, 480f, 270f, now)
        e.onPointerUp(1, 480f, 270f, now)
        val moved = e.profile.elements.first().rect
        assertEquals(0.2f, moved.x, 0.001f)
        assertEquals(0.2f, moved.y, 0.001f)
        // 右下角缩放：右下 (0.3,0.3) → (576,324)，拖到 (672,432) → w/h=0.2
        e.onPointerDown(2, 576f, 324f, now)
        e.onPointerMove(2, 768f, 432f, now)
        e.onPointerUp(2, 768f, 432f, now)
        val resized = e.profile.elements.first().rect
        assertEquals(0.2f, resized.w, 0.001f)
        assertEquals(0.2f, resized.h, 0.001f)
        assertTrue(mutated.isNotEmpty())
        // 编辑模式下不发送任何游戏输入
        assertTrue(sink.events.isEmpty())
    }

    @Test
    fun externalMouseRelativeAbsoluteButtonsAndWheelRespectControl() {
        var now = 0L
        val sink = RecordingSink()
        val e = VirtualInputEngine(profile(), InputCapabilities(displayWidth = 1920, displayHeight = 1080), sink, clockMs = { now })
        // 内容区 960x540 对应宿主 1920x1080：View 像素 * 2 = 宿主像素
        e.updateViewport(ViewRect(0f, 0f, 960f, 540f), 2f)
        e.onExternalMouseRelative(10f, -5f)
        assertTrue(sink.events.contains(WireInputEvent.MouseMoveRel(20, -10)))
        assertTrue(e.cursor.xNorm > 0.5f)
        e.onExternalMouseAbsolute(480f, 270f)
        assertTrue(sink.events.any { it is WireInputEvent.MouseMove && kotlin.math.abs(it.x - 0.5) < 1e-4 })
        e.onExternalMouseButton("left", true)
        e.onExternalMouseButton("left", false)
        assertTrue(sink.events.contains(WireInputEvent.MouseButton("left", true)))
        assertTrue(sink.events.contains(WireInputEvent.MouseButton("left", false)))
        e.onExternalMouseWheel(1, -1)
        assertTrue(sink.events.contains(WireInputEvent.MouseWheel(120, -120)))

        // 控制权被收回后实体鼠标事件必须被忽略
        val blocked = RecordingSink()
        val e2 = VirtualInputEngine(profile(), InputCapabilities(controlEnabled = false), blocked, clockMs = { now })
        e2.updateViewport(ViewRect(0f, 0f, 960f, 540f), 2f)
        e2.onExternalMouseRelative(10f, 10f)
        e2.onExternalMouseAbsolute(100f, 100f)
        e2.onExternalMouseButton("left", true)
        e2.onExternalMouseWheel(0, 1)
        assertTrue(blocked.events.isEmpty())
    }

    @Test
    fun editorSmallElementCenterDragsInsteadOfResizingAtPhoneDensity() {
        var now = 0L
        val sink = RecordingSink()
        val btn = button("btn", NormalizedRect(0.4f, 0.4f, 0.1f, 0.14f), ControlBinding.Key("KeyW"))
        val e = VirtualInputEngine(
            profile(btn),
            InputCapabilities(),
            sink,
            mouseMode = MouseMode.DIRECT,
            clockMs = { now },
        )
        // 近似真机：1006x566 内容区、density=3；元素约 100x79 px
        e.updateViewport(ViewRect(0f, 0f, 1006f, 566f), 3f)
        e.setEditMode(true)
        // 从元素中心 (452, 266) 拖动到 (552, 316)：应平移 (约 +0.1, +0.088)，不应触发缩放
        e.onPointerDown(1, 452f, 266f, now)
        e.onPointerMove(1, 552f, 316f, now)
        e.onPointerUp(1, 552f, 316f, now)
        val moved = e.profile.elements.first().rect
        assertEquals(0.1f, moved.w, 0.001f)
        assertEquals(0.14f, moved.h, 0.001f)
        assertEquals(0.5f, moved.x, 0.01f)
        assertEquals(0.488f, moved.y, 0.01f)
        // 右下角附近拖动应缩放
        val cornerX = (moved.x + moved.w) * 1006f
        val cornerY = (moved.y + moved.h) * 566f
        e.onPointerDown(2, cornerX - 4f, cornerY - 4f, now)
        e.onPointerMove(2, cornerX + 60f, cornerY + 40f, now)
        e.onPointerUp(2, cornerX + 60f, cornerY + 40f, now)
        val resized = e.profile.elements.first().rect
        assertTrue(resized.w > moved.w + 0.03f)
        assertTrue(resized.h > moved.h + 0.03f)
    }

    @Test
    fun addDeleteSelectAndBindingUpdate() {
        val sink = RecordingSink()
        val e = newEngine(profile(), sink)
        e.setEditMode(true)
        val el = e.addElement(ElementType.BUTTON)
        assertEquals(el.id, e.selectedElementId)
        assertNotNull(e.profile.elements.firstOrNull { it.id == el.id })
        e.updateSelectedBinding(ControlBinding.MouseButton("right"))
        assertEquals(ControlBinding.MouseButton("right"), e.profile.elements.first().binding)
        e.updateSelectedOpacity(2f)
        assertEquals(1.0f, e.profile.elements.first().opacity, 0.001f)
        e.deleteSelected()
        assertTrue(e.profile.elements.isEmpty())
    }
}

