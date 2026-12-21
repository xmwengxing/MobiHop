package com.mobihop.android.remotedesktop.input
/** DOM `KeyboardEvent.code` 目录与 Android 物理键盘映射（供虚拟按键选择器与标签使用）。 */
object KeyCodeMap {
    data class KeyOption(val code: String, val label: String, val group: String)
    val catalog: List<KeyOption> = buildList {
        for (c in 'A'..'Z') add(KeyOption("Key$c", c.toString(), "字母"))
        for (d in 1..9) add(KeyOption("Digit$d", d.toString(), "数字"))
        add(KeyOption("Digit0", "0", "数字"))
        addAll(
            listOf(
                KeyOption("Space", "空格", "控制"),
                KeyOption("Enter", "回车", "控制"),
                KeyOption("Escape", "Esc", "控制"),
                KeyOption("Tab", "Tab", "控制"),
                KeyOption("Backspace", "退格", "控制"),
                KeyOption("ShiftLeft", "左Shift", "控制"),
                KeyOption("ControlLeft", "左Ctrl", "控制"),
                KeyOption("AltLeft", "左Alt", "控制"),
                KeyOption("ArrowUp", "↑", "方向"),
                KeyOption("ArrowDown", "↓", "方向"),
                KeyOption("ArrowLeft", "←", "方向"),
                KeyOption("ArrowRight", "→", "方向"),
            ),
        )
        for (i in 1..12) add(KeyOption("F$i", "F$i", "功能键"))
    }
    private val labelsByCode = catalog.associate { it.code to it.label }
    val mouseButtonLabels = mapOf("left" to "鼠标左键", "right" to "鼠标右键", "middle" to "鼠标中键")
    val wheelLabels = mapOf("up" to "滚轮上", "down" to "滚轮下")
    val gamepadButtonLabels = listOf(
        "A", "B", "X", "Y", "LB", "RB", "LT", "RT", "Back", "Start", "L3", "R3",
        "十字↑", "十字↓", "十字←", "十字→", "Guide",
    )
    fun label(code: String): String = labelsByCode[code] ?: code
}
