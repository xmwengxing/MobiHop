package com.mobihop.android.remotedesktop

import com.mobihop.android.remotedesktop.input.MouseAction
import com.mobihop.android.remotedesktop.input.MouseGestureConfig
import com.mobihop.android.remotedesktop.input.SwipeLookRecognizer
import com.mobihop.android.remotedesktop.input.TrackpadGestureRecognizer
import com.mobihop.android.remotedesktop.input.WireGamepadState
import com.mobihop.android.remotedesktop.input.WireInputEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MouseGestureRecognizerTest {
    private fun rec(config: MouseGestureConfig = MouseGestureConfig(hostPxPerViewPx = 2f, sensitivity = 1f, densityPxPerDp = 1f)) =
        TrackpadGestureRecognizer(config)

    @Test
    fun singleTapFiresLeftClickOnUp() {
        val r = rec()
        assertTrue(r.onDown(1, 100f, 100f, 0L).isEmpty())
        assertEquals(listOf(MouseAction.Button("left", true), MouseAction.Button("left", false)), r.onUp(1, 101f, 100f, 80L))
    }

    @Test
    fun singleMoveEmitsRelativeMoveScaled() {
        val r = rec()
        r.onDown(1, 100f, 100f, 0L)
        assertTrue(r.onMove(1, 105f, 100f, 10L).isEmpty()) // 在 slop 内不移动
        val moved = r.onMove(1, 120f, 100f, 20L).single() as MouseAction.MoveRel
        // 越过 slop 后从起点计算 20px * hostPxPerViewPx 2 = 40
        assertEquals(40f, moved.dx, 0.001f)
        assertTrue(r.onUp(1, 120f, 100f, 300L).isEmpty())
    }

    @Test
    fun longPressThenMoveDragsLeftButton() {
        val r = rec()
        r.onDown(1, 100f, 100f, 0L)
        assertTrue(r.onTick(599L).isEmpty())
        assertEquals(listOf(MouseAction.Button("left", true)), r.onTick(600L))
        val move = r.onMove(1, 110f, 100f, 650L).single() as MouseAction.MoveRel
        assertEquals(20f, move.dx, 0.001f)
        assertEquals(listOf(MouseAction.Button("left", false)), r.onUp(1, 110f, 100f, 700L))
    }

    @Test
    fun twoFingerTapFiresRightClick() {
        val r = rec()
        r.onDown(1, 100f, 100f, 0L)
        r.onDown(2, 160f, 100f, 30L)
        val out = r.onUp(1, 100f, 100f, 120L) + r.onUp(2, 160f, 100f, 130L)
        assertEquals(listOf(MouseAction.Button("right", true), MouseAction.Button("right", false)), out)
    }

    @Test
    fun twoFingerDragEmitsWheelNotches() {
        val r = rec(MouseGestureConfig(hostPxPerViewPx = 1f, densityPxPerDp = 2f))
        // wheelStep = 24dp * 2 = 48px；双指平均位移累计到 48px 发一格
        r.onDown(1, 100f, 200f, 0L)
        r.onDown(2, 200f, 200f, 10L)
        val o1 = r.onMove(1, 100f, 180f, 20L) + r.onMove(2, 200f, 180f, 20L) // 平均 -20px
        assertTrue(o1.none { it is MouseAction.Wheel })
        val o2 = r.onMove(1, 100f, 140f, 30L) + r.onMove(2, 200f, 140f, 30L) // 再 -20 → 累计 -40；再移到 -60?
        val o3 = r.onMove(1, 100f, 120f, 40L) + r.onMove(2, 200f, 120f, 40L) // 累计平均 -50px? 单指 -60px/2=-30 + …
        val wheels = (o1 + o2 + o3).filterIsInstance<MouseAction.Wheel>()
        assertTrue("向上滑动应产生正 dy 滚轮: $wheels", wheels.any { it.dy == 120 })
        r.onUp(1, 100f, 120f, 50L)
        r.onUp(2, 200f, 120f, 60L)
    }

    @Test
    fun cancelReleasesDragWithoutClick() {
        val r = rec()
        r.onDown(1, 100f, 100f, 0L)
        r.onTick(700L)
        assertEquals(listOf(MouseAction.Button("left", false)), r.onCancel())
        assertTrue(r.onUp(1, 100f, 100f, 800L).isEmpty())
    }
}

class SwipeLookRecognizerTest {
    @Test
    fun emitsScaledDeltaAndTracksSinglePointer() {
        val r = SwipeLookRecognizer(MouseGestureConfig(hostPxPerViewPx = 2f, sensitivity = 0.5f))
        assertTrue(r.onDown(1, 10f, 10f))
        assertFalse(r.onDown(2, 20f, 20f))
        val m = r.onMove(1, 14f, 10f)!!
        assertEquals(4f, m.dx, 0.001f) // 4 * 2 * 0.5
        r.onUp(1)
        assertTrue(r.onDown(2, 0f, 0f))
    }
}
