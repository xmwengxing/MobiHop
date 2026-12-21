package com.mobihop.android.remotedesktop.input

/** 相对鼠标模式的本地光标模型：归一化到宿主显示器坐标并钳制到 [0,1]。 */
class CursorModel(displayWidth: Int = 1920, displayHeight: Int = 1080) {
    var displayWidth: Int = displayWidth.coerceAtLeast(1)
        private set
    var displayHeight: Int = displayHeight.coerceAtLeast(1)
        private set

    var xNorm: Float = 0.5f
        private set
    var yNorm: Float = 0.5f
        private set
    var visible: Boolean = false
        private set

    fun updateDisplay(width: Int, height: Int) {
        displayWidth = width.coerceAtLeast(1)
        displayHeight = height.coerceAtLeast(1)
        xNorm = xNorm.coerceIn(0f, 1f)
        yNorm = yNorm.coerceIn(0f, 1f)
    }

    fun moveAbs(nx: Float, ny: Float) {
        xNorm = nx.coerceIn(0f, 1f)
        yNorm = ny.coerceIn(0f, 1f)
        visible = true
    }

    fun moveRel(dxHostPx: Int, dyHostPx: Int) {
        xNorm = (xNorm + dxHostPx.toFloat() / displayWidth.toFloat()).coerceIn(0f, 1f)
        yNorm = (yNorm + dyHostPx.toFloat() / displayHeight.toFloat()).coerceIn(0f, 1f)
        visible = true
    }

    fun setVisible(value: Boolean) {
        visible = value
    }

    fun reset() {
        xNorm = 0.5f
        yNorm = 0.5f
        visible = false
    }
}