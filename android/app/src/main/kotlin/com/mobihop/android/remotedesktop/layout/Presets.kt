package com.mobihop.android.remotedesktop.layout

/** 随包只读内置预设；导出/导入与用户保存的布局使用同一 Schema。 */
object Presets {
    private fun btn(
        id: String,
        label: String,
        x: Float,
        y: Float,
        w: Float,
        h: Float,
        binding: ControlBinding,
        layer: Int = 1,
    ) = ControlElement(
        id = id,
        type = ElementType.BUTTON,
        label = label,
        rect = NormalizedRect(x, y, w, h),
        opacity = 0.55f,
        layer = layer,
        binding = binding,
    )

    private fun stickLike(
        id: String,
        label: String,
        x: Float,
        y: Float,
        w: Float,
        h: Float,
        binding: ControlBinding,
    ) = ControlElement(
        id = id,
        type = ElementType.STICK,
        label = label,
        rect = NormalizedRect(x, y, w, h),
        opacity = 0.45f,
        layer = 1,
        binding = binding,
    )

    val fpsSwipeKeyboard = ControlProfile(
        id = "fps_swipe_keyboard",
        name = "FPS · 滑屏键鼠",
        orientation = "landscape",
        elements = listOf(
            btn("w", "W", 0.115f, 0.50f, 0.075f, 0.13f, ControlBinding.Key("KeyW")),
            btn("a", "A", 0.035f, 0.63f, 0.075f, 0.13f, ControlBinding.Key("KeyA")),
            btn("s", "S", 0.115f, 0.63f, 0.075f, 0.13f, ControlBinding.Key("KeyS")),
            btn("d", "D", 0.195f, 0.63f, 0.075f, 0.13f, ControlBinding.Key("KeyD")),
            btn("space", "跳", 0.10f, 0.80f, 0.15f, 0.12f, ControlBinding.Key("Space")),
            btn("shift", "冲刺", 0.03f, 0.80f, 0.065f, 0.12f, ControlBinding.Key("ShiftLeft")),
            btn("ctrl", "蹲", 0.26f, 0.80f, 0.065f, 0.12f, ControlBinding.Key("ControlLeft")),
            btn("e", "E", 0.30f, 0.63f, 0.07f, 0.12f, ControlBinding.Key("KeyE")),
            btn("r", "R", 0.30f, 0.50f, 0.07f, 0.12f, ControlBinding.Key("KeyR")),
            btn("lmb", "左键", 0.88f, 0.66f, 0.085f, 0.16f, ControlBinding.MouseButton("left")),
            btn("rmb", "右键", 0.79f, 0.55f, 0.085f, 0.16f, ControlBinding.MouseButton("right")),
            btn("wheel", "滚轮", 0.88f, 0.47f, 0.085f, 0.12f, ControlBinding.MouseWheel("up")),
        ),
    )

    val fpsGamepad = ControlProfile(
        id = "fps_gamepad",
        name = "FPS · 手柄",
        orientation = "landscape",
        elements = listOf(
            stickLike("ls", "移动", 0.06f, 0.52f, 0.24f, 0.40f, ControlBinding.GamepadAxis("left")),
            stickLike("rs", "视角", 0.66f, 0.54f, 0.23f, 0.36f, ControlBinding.GamepadAxis("right")),
            btn("a", "A", 0.905f, 0.72f, 0.075f, 0.13f, ControlBinding.GamepadButton(0)),
            btn("b", "B", 0.91f, 0.56f, 0.075f, 0.12f, ControlBinding.GamepadButton(1)),
            btn("x", "X", 0.815f, 0.56f, 0.07f, 0.12f, ControlBinding.GamepadButton(2)),
            btn("y", "Y", 0.905f, 0.40f, 0.075f, 0.12f, ControlBinding.GamepadButton(3)),
            btn("lb", "LB", 0.56f, 0.06f, 0.11f, 0.11f, ControlBinding.GamepadButton(4)),
            btn("rb", "RB", 0.68f, 0.06f, 0.11f, 0.11f, ControlBinding.GamepadButton(5)),
            btn("start", "Start", 0.56f, 0.83f, 0.09f, 0.10f, ControlBinding.GamepadButton(9)),
            btn("back", "Back", 0.45f, 0.83f, 0.09f, 0.10f, ControlBinding.GamepadButton(8)),
        ),
    )

    val actionPlatform = ControlProfile(
        id = "action_platform",
        name = "动作 / 平台",
        orientation = "landscape",
        elements = listOf(
            ControlElement(
                id = "dpad",
                type = ElementType.DPAD,
                label = "方向",
                rect = NormalizedRect(0.06f, 0.52f, 0.24f, 0.40f),
                opacity = 0.5f,
                layer = 1,
                binding = ControlBinding.Dpad(output = "gamepad"),
            ),
            btn("a", "A", 0.86f, 0.65f, 0.10f, 0.17f, ControlBinding.GamepadButton(0)),
            btn("b", "B", 0.76f, 0.55f, 0.10f, 0.17f, ControlBinding.GamepadButton(1)),
            btn("start", "Start", 0.55f, 0.82f, 0.09f, 0.10f, ControlBinding.GamepadButton(9)),
            ControlElement(
                id = "rt",
                type = ElementType.TRIGGER,
                label = "RT",
                rect = NormalizedRect(0.84f, 0.12f, 0.10f, 0.26f),
                opacity = 0.5f,
                layer = 1,
                binding = ControlBinding.GamepadTrigger("rt"),
            ),
        ),
    )

    val empty = ControlProfile(
        id = "empty",
        name = "空布局（仅鼠标）",
        orientation = "landscape",
        elements = emptyList(),
    )

    val all: List<ControlProfile> = listOf(fpsSwipeKeyboard, fpsGamepad, actionPlatform, empty)

    val defaultFile = LayoutFile(schemaVersion = LayoutLimits.SCHEMA_VERSION, profiles = all)

    fun byId(id: String?): ControlProfile = all.firstOrNull { it.id == id } ?: fpsSwipeKeyboard
}
