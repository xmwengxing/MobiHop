package com.mobihop.android.remotedesktop.input

import kotlin.math.abs

/**
 * 虚拟手柄状态聚合：多元素共享按键位时用引用计数，摇杆/扳机按 slot 记录后合成。
 * 位定义与宿主 `gamepad.rs` 一致：A=0,B=1,X=2,Y=3,LB=4,RB=5,LT=6,RT=7,Back=8,Start=9,
 * LS=10,RS=11,DPadUp=12,Down=13,Left=14,Right=15,Guide=16。
 */
class GamepadStateAggregator {
    private val buttonRefs = IntArray(17)
    private val axes = mutableMapOf<String, MutableMap<String, Pair<Float, Float>>>()
    private val triggers = mutableMapOf<String, MutableMap<String, Int>>()

    private fun currentButtons(): Int {
        var mask = 0
        for (i in buttonRefs.indices) if (buttonRefs[i] > 0) mask = mask or (1 shl i)
        return mask
    }

    private fun axisValue(axis: String): Pair<Float, Float> {
        val map = axes[axis] ?: return 0f to 0f
        var sx = 0f
        var sy = 0f
        var best = -1f
        for ((_, v) in map) {
            val mag = maxOf(abs(v.first), abs(v.second))
            if (mag > best) {
                best = mag
                sx = v.first
                sy = v.second
            }
        }
        return sx to sy
    }

    private fun triggerValue(trigger: String): Int {
        val map = triggers[trigger] ?: return 0
        var best = 0
        for ((_, v) in map) if (v > best) best = v
        return best.coerceIn(0, 255)
    }

    /** 返回按键位状态是否发生变化（0→1 或 1→0）。 */
    fun pressButton(bit: Int): Boolean {
        if (bit !in 0..16) return false
        val before = buttonRefs[bit]
        buttonRefs[bit] = before + 1
        return before == 0
    }

    fun releaseButton(bit: Int): Boolean {
        if (bit !in 0..16) return false
        val before = buttonRefs[bit]
        if (before <= 0) return false
        buttonRefs[bit] = before - 1
        return before == 1
    }

    fun setAxis(axis: String, slot: String, x: Float, y: Float): Boolean {
        val map = axes.getOrPut(axis) { mutableMapOf() }
        val old = map[slot]
        val nx = x.coerceIn(-1f, 1f)
        val ny = y.coerceIn(-1f, 1f)
        if (nx == 0f && ny == 0f) map.remove(slot) else map[slot] = nx to ny
        return old != (if (nx == 0f && ny == 0f) null else nx to ny)
    }

    fun clearAxis(axis: String, slot: String): Boolean {
        val map = axes[axis] ?: return false
        val removed = map.remove(slot) != null
        if (map.isEmpty()) axes.remove(axis)
        return removed
    }

    fun setTrigger(trigger: String, slot: String, value: Int): Boolean {
        val map = triggers.getOrPut(trigger) { mutableMapOf() }
        val old = map[slot]
        val v = value.coerceIn(0, 255)
        if (v == 0) map.remove(slot) else map[slot] = v
        return old != (if (v == 0) null else v)
    }

    fun clearTrigger(trigger: String, slot: String): Boolean {
        val map = triggers[trigger] ?: return false
        val removed = map.remove(slot) != null
        if (map.isEmpty()) triggers.remove(trigger)
        return removed
    }

    fun snapshot(): WireGamepadState {
        val l = axisValue("left")
        val r = axisValue("right")
        return WireGamepadState(
            index = 0,
            buttons = currentButtons(),
            lx = (l.first * 32767f).toInt().coerceIn(-32768, 32767),
            ly = (l.second * 32767f).toInt().coerceIn(-32768, 32767),
            rx = (r.first * 32767f).toInt().coerceIn(-32768, 32767),
            ry = (r.second * 32767f).toInt().coerceIn(-32768, 32767),
            lt = triggerValue("lt"),
            rt = triggerValue("rt"),
        )
    }

    fun clear() {
        buttonRefs.fill(0)
        axes.clear()
        triggers.clear()
    }
}