package com.mobihop.android.remotedesktop.debug

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.mobihop.android.remotedesktop.input.InputCapabilities
import com.mobihop.android.remotedesktop.input.InputEngineListener
import com.mobihop.android.remotedesktop.input.KeyCodeMap
import com.mobihop.android.remotedesktop.input.LoopbackInputSink
import com.mobihop.android.remotedesktop.input.MouseMode
import com.mobihop.android.remotedesktop.input.VirtualInputEngine
import com.mobihop.android.remotedesktop.layout.ControlBinding
import com.mobihop.android.remotedesktop.layout.ControlElement
import com.mobihop.android.remotedesktop.layout.ControlProfile
import com.mobihop.android.remotedesktop.layout.ElementType
import com.mobihop.android.remotedesktop.layout.LayoutFile
import com.mobihop.android.remotedesktop.layout.LayoutStore
import com.mobihop.android.remotedesktop.layout.Presets
import com.mobihop.android.remotedesktop.overlay.VirtualInputOverlayView
import java.io.File

/**
 * 调试/验收壳（仅 debug manifest 暴露）：合成远端桌面背景 + 原生虚拟输入覆盖层 + 回环协议日志。
 * 不依赖远程桌面会话层即可在真机上验证虚拟鼠标四种模式、虚拟按键、布局编辑器与导入导出。
 */
class RemoteInputDebugActivity : ComponentActivity() {
    private lateinit var store: LayoutStore
    private lateinit var engine: VirtualInputEngine
    private lateinit var sink: LoopbackInputSink
    private lateinit var overlay: VirtualInputOverlayView
    private lateinit var presetButton: Button
    private lateinit var selInfo: TextView
    private lateinit var statsView: TextView
    private lateinit var logView: TextView
    private lateinit var modeButtons: Map<MouseMode, Button>
    private lateinit var editButton: Button
    private lateinit var capsButton: Button
    private lateinit var gamepadButton: Button

    private val profiles = mutableListOf<ControlProfile>()
    private val logLines = ArrayDeque<String>()
    private var caps = InputCapabilities(controlEnabled = true, watchOnly = false, gamepadSupported = true)

    private val exportLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) exportTo(uri)
    }
    private val importLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importFrom(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = LayoutStore(File(filesDir, "remote_desktop/layouts.json"))
        val saved = store.load()
        profiles += saved.profiles
        for (p in Presets.all) if (profiles.none { it.id == p.id }) profiles += p
        if (profiles.isEmpty()) profiles += Presets.fpsSwipeKeyboard

        sink = LoopbackInputSink { msg, _ ->
            runOnUiThread { appendLog(msg) }
        }
        engine = VirtualInputEngine(
            initialProfile = profiles.first(),
            capabilities = caps,
            sink = sink,
            listener = object : InputEngineListener {
                override fun onProfileChanged(profile: ControlProfile) {
                    val idx = profiles.indexOfFirst { it.id == profile.id }
                    if (idx >= 0) profiles[idx] = profile else profiles += profile
                    refreshUi()
                }

                override fun onStateChanged() = Unit
            },
            mouseMode = MouseMode.SWIPE_REL,
            clockMs = { SystemClock.uptimeMillis() },
        )
        overlay = VirtualInputOverlayView(this)
        overlay.bind(engine)
        setContentView(buildUi())
        refreshUi()
    }

    override fun onPause() {
        super.onPause()
        overlay.onHostPause()
        refreshUi()
    }

    override fun onResume() {
        super.onResume()
        overlay.refreshViewport()
        refreshUi()
    }

    override fun onDestroy() {
        overlay.onHostPause()
        super.onDestroy()
    }

    private fun buildUi(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF0B1220.toInt())
        }

        // 顶部工具栏
        val topScroll = HorizontalScrollView(this)
        val topRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(8, 4, 8, 4)
        }
        topScroll.addView(topRow)

        fun addBtn(text: String, onClick: () -> Unit): Button {
            val b = Button(this).apply {
                this.text = text
                textSize = 12f
                isAllCaps = false
                minWidth = 0
                minimumWidth = 0
                setPadding(18, 4, 18, 4)
                setOnClickListener { onClick(); refreshUi() }
            }
            topRow.addView(b)
            return b
        }

        val modeMap = linkedMapOf<MouseMode, Button>()
        for (m in listOf(MouseMode.DIRECT, MouseMode.TRACKPAD, MouseMode.JOYSTICK, MouseMode.SWIPE_REL)) {
            val label = when (m) {
                MouseMode.DIRECT -> "直接"
                MouseMode.TRACKPAD -> "触控板"
                MouseMode.JOYSTICK -> "摇杆"
                MouseMode.SWIPE_REL -> "滑屏"
            }
            modeMap[m] = addBtn(label) { engine.switchMouseMode(m) }
        }
        modeButtons = modeMap

        presetButton = addBtn("预设") {
            val idx = profiles.indexOfFirst { it.id == engine.profile.id }
            val next = profiles[(idx + 1).mod(profiles.size)]
            engine.updateProfile(next)
        }
        editButton = addBtn("编辑") { engine.setEditMode(!engine.editMode) }
        addBtn("+键") { if (engine.editMode) engine.addElement(ElementType.BUTTON) }
        addBtn("+方向") { if (engine.editMode) engine.addElement(ElementType.DPAD) }
        addBtn("+摇杆") { if (engine.editMode) engine.addElement(ElementType.STICK) }
        addBtn("+扳机") { if (engine.editMode) engine.addElement(ElementType.TRIGGER) }
        addBtn("绑定") { showBindingMenu() }
        addBtn("标签") { cycleSelectedLabel() }
        addBtn("透明") { cycleOpacity() }
        addBtn("删除") { engine.deleteSelected() }
        addBtn("保存") { saveProfiles() }
        addBtn("导出") { exportLauncher.launch("mobihop_rd_layout.json") }
        addBtn("导入") { importLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) }
        addBtn("重置预设") { resetPresets() }
        capsButton = addBtn("可控") {
            val next = caps.copy(controlEnabled = !caps.controlEnabled)
            caps = next
            engine.updateCapabilities(next)
        }
        gamepadButton = addBtn("手柄") {
            val next = caps.copy(gamepadSupported = !caps.gamepadSupported)
            caps = next
            engine.updateCapabilities(next)
        }
        root.addView(topScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)))

        // 中部：合成远端画面 + 覆盖层
        val stage = FrameLayout(this)
        stage.addView(BackdropView(this), FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        stage.addView(overlay, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        root.addView(stage, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        // 底部：状态 + 协议日志
        val bottom = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xEE111827.toInt())
            setPadding(12, 4, 12, 6)
        }
        selInfo = TextView(this).apply {
            setTextColor(0xFFFFC857.toInt())
            textSize = 12f
            typeface = Typeface.MONOSPACE
            maxLines = 1
        }
        statsView = TextView(this).apply {
            setTextColor(0xFF9CC8FF.toInt())
            textSize = 11f
            typeface = Typeface.MONOSPACE
            maxLines = 1
        }
        logView = TextView(this).apply {
            setTextColor(0xFFE5E7EB.toInt())
            textSize = 10f
            typeface = Typeface.MONOSPACE
            minLines = 6
            maxLines = 6
        }
        bottom.addView(selInfo)
        bottom.addView(statsView)
        bottom.addView(logView)
        root.addView(bottom, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        return root
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun refreshUi() {
        modeButtons.forEach { (mode, b) ->
            b.text = (if (engine.mouseMode == mode) "●" else "") + when (mode) {
                MouseMode.DIRECT -> "直接"
                MouseMode.TRACKPAD -> "触控板"
                MouseMode.JOYSTICK -> "摇杆"
                MouseMode.SWIPE_REL -> "滑屏"
            }
        }
        presetButton.text = "预设:${engine.profile.name}"
        editButton.text = if (engine.editMode) "●编辑" else "编辑"
        capsButton.text = if (caps.controlEnabled) "●可控" else "只读"
        gamepadButton.text = if (caps.gamepadSupported) "●手柄" else "无手柄"
        val sel = engine.profile.elements.firstOrNull { it.id == engine.selectedElementId }
        selInfo.text = if (engine.editMode) {
            if (sel == null) "编辑: 点选元素；添加:+键/+方向/+摇杆/+扳机"
            else "选中 ${sel.id} [${sel.type}] '${sel.label}' ${bindingSummary(sel)} opacity=${"%.2f".format(sel.opacity)} rect=${"%.2f,%.2f,%.2f,%.2f".format(sel.rect.x, sel.rect.y, sel.rect.w, sel.rect.h)}"
        } else {
            "非编辑: 空白区=当前鼠标模式；底部为回环协议输出"
        }
        val r = engine.contentRect
        statsView.text = "mode=${engine.mouseMode} cursor=(${"%.2f".format(engine.cursor.xNorm)},${"%.2f".format(engine.cursor.yNorm)}) " +
            "msgs=${sink.messages.size} relAll=${sink.releaseAllCount} gamepad=${sink.gamepadFrames} " +
            "area=(${"%.0f".format(r.left)},${"%.0f".format(r.top)} ${"%.0f".format(r.width)}x${"%.0f".format(r.height)})"
        logView.text = logLines.joinToString("\n")
    }

    private fun bindingSummary(el: ControlElement): String = when (val b = el.binding) {
        is ControlBinding.Key -> "key=${b.code}"
        is ControlBinding.Combo -> "combo=${b.mods.joinToString("+")}+${b.code}"
        is ControlBinding.MouseButton -> "mouse=${b.button}"
        is ControlBinding.MouseWheel -> "wheel=${b.direction}"
        is ControlBinding.GamepadButton -> "gp.bit=${b.bit}"
        is ControlBinding.GamepadAxis -> "gp.axis=${b.axis}"
        is ControlBinding.GamepadTrigger -> "gp.trig=${b.trigger}"
        is ControlBinding.Dpad -> "dpad=${b.output}"
        is ControlBinding.MouseLook -> "mouse_look=${b.sensitivity}"
    }

    private fun appendLog(line: String) {
        logLines.addFirst(line.take(220))
        while (logLines.size > 6) logLines.removeLast()
        if (::logView.isInitialized) logView.text = logLines.joinToString("\n")
    }

    private fun cycleSelectedLabel() {
        val el = engine.profile.elements.firstOrNull { it.id == engine.selectedElementId } ?: return
        val choices = when (el.binding) {
            is ControlBinding.Key -> listOf(KeyCodeMap.label((el.binding as ControlBinding.Key).code), "键")
            is ControlBinding.GamepadButton -> listOf("A", "B", "X", "Y", "LB", "RB", "Start", "键")
            is ControlBinding.MouseButton -> listOf("左键", "右键", "键")
            is ControlBinding.MouseWheel -> listOf("滚轮", "键")
            else -> listOf(el.label, "键")
        }
        val next = choices[(choices.indexOf(el.label) + 1).mod(choices.size)]
        engine.updateSelectedLabel(next)
    }

    private fun cycleOpacity() {
        val el = engine.profile.elements.firstOrNull { it.id == engine.selectedElementId } ?: return
        val next = when {
            el.opacity > 0.9f -> 0.35f
            el.opacity > 0.65f -> 1.0f
            else -> 0.75f
        }
        engine.updateSelectedOpacity(next)
    }

    private fun showBindingMenu() {
        val el = engine.profile.elements.firstOrNull { it.id == engine.selectedElementId }
        if (el == null) {
            appendLog("先在编辑模式选中一个元素")
            refreshUi()
            return
        }
        val options: List<Pair<String, ControlBinding>> = when (el.type) {
            ElementType.BUTTON -> listOf(
                "W" to ControlBinding.Key("KeyW"),
                "A" to ControlBinding.Key("KeyA"),
                "S" to ControlBinding.Key("KeyS"),
                "D" to ControlBinding.Key("KeyD"),
                "空格" to ControlBinding.Key("Space"),
                "左Shift" to ControlBinding.Key("ShiftLeft"),
                "左Ctrl" to ControlBinding.Key("ControlLeft"),
                "E" to ControlBinding.Key("KeyE"),
                "R" to ControlBinding.Key("KeyR"),
                "F" to ControlBinding.Key("KeyF"),
                "鼠标左键" to ControlBinding.MouseButton("left"),
                "鼠标右键" to ControlBinding.MouseButton("right"),
                "滚轮上" to ControlBinding.MouseWheel("up"),
                "滚轮下" to ControlBinding.MouseWheel("down"),
                "手柄A" to ControlBinding.GamepadButton(0),
                "手柄B" to ControlBinding.GamepadButton(1),
                "手柄X" to ControlBinding.GamepadButton(2),
                "手柄Y" to ControlBinding.GamepadButton(3),
                "手柄LB" to ControlBinding.GamepadButton(4),
                "手柄RB" to ControlBinding.GamepadButton(5),
                "手柄Start" to ControlBinding.GamepadButton(9),
                "组合键 Ctrl+E" to ControlBinding.Combo(listOf("ControlLeft"), "KeyE"),
            )
            ElementType.STICK -> listOf(
                "左摇杆" to ControlBinding.GamepadAxis("left"),
                "右摇杆" to ControlBinding.GamepadAxis("right"),
                "鼠标视角" to ControlBinding.MouseLook(1.0f),
            )
            ElementType.DPAD -> listOf(
                "手柄方向" to ControlBinding.Dpad(output = "gamepad"),
                "键盘WASD" to ControlBinding.Dpad(output = "key"),
            )
            ElementType.TRIGGER -> listOf(
                "LT" to ControlBinding.GamepadTrigger("lt"),
                "RT" to ControlBinding.GamepadTrigger("rt"),
            )
        }
        val popup = PopupMenu(this, topAnchor())
        options.forEachIndexed { i, (label, _) -> popup.menu.add(0, i, i, label) }
        popup.setOnMenuItemClickListener { item ->
            val (label, binding) = options[item.itemId]
            engine.updateSelectedBinding(binding)
            val short = label.take(16)
            engine.updateSelectedLabel(short)
            appendLog("绑定 ${el.id} -> $label")
            refreshUi()
            true
        }
        popup.show()
    }

    private fun topAnchor(): View = (presetButton.parent as? View) ?: presetButton

    private fun saveProfiles() {
        val result = store.save(LayoutFile(schemaVersion = 1, profiles = profiles.toList()))
        appendLog(if (result.isSuccess) "已保存 ${profiles.size} 个布局配置" else "保存失败: ${result.exceptionOrNull()?.message}")
        refreshUi()
    }

    private fun exportTo(uri: Uri) {
        val r = runCatching {
            contentResolver.openOutputStream(uri)?.use { it.write(store.export(LayoutFile(1, profiles.toList())).toByteArray(Charsets.UTF_8)) }
                ?: error("无法打开输出流")
        }
        appendLog(if (r.isSuccess) "导出成功" else "导出失败: ${r.exceptionOrNull()?.message}")
    }

    private fun importFrom(uri: Uri) {
        val r = runCatching {
            val text = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: error("无法读取文件")
            store.import(text).getOrThrow()
        }
        r.onSuccess { file ->
            for (p in file.profiles) {
                val idx = profiles.indexOfFirst { it.id == p.id }
                if (idx >= 0) profiles[idx] = p else profiles += p
            }
            val first = file.profiles.firstOrNull()
            if (first != null) engine.updateProfile(first)
            appendLog("导入成功: ${file.profiles.size} 个配置")
        }.onFailure { appendLog("导入失败: ${it.message}") }
        refreshUi()
    }

    private fun resetPresets() {
        profiles.clear()
        profiles += Presets.all
        store.save(Presets.defaultFile)
        engine.updateProfile(Presets.fpsSwipeKeyboard)
        appendLog("已恢复内置预设")
        refreshUi()
    }

    /** 合成远端桌面占位画面（16:9 网格 + 标签），本身不接收触摸。 */
    private class BackdropView(context: android.content.Context) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        override fun onDraw(canvas: Canvas) {
            canvas.drawColor(0xFF101826.toInt())
            val w = width.toFloat()
            val h = height.toFloat()
            val grid = paint.apply {
                color = 0x223B82F6
                strokeWidth = resources.displayMetrics.density
                style = Paint.Style.STROKE
            }
            val step = 48f * resources.displayMetrics.density
            var x = 0f
            while (x < w) { canvas.drawLine(x, 0f, x, h, grid); x += step }
            var y = 0f
            while (y < h) { canvas.drawLine(0f, y, w, y, grid); y += step }
            paint.style = Paint.Style.FILL
            paint.color = 0x8848A3FF.toInt()
            canvas.drawCircle(w * 0.5f, h * 0.5f, 44f * resources.displayMetrics.density, paint)
            paint.color = Color.WHITE
            paint.textSize = 20f * resources.displayMetrics.density
            paint.textAlign = Paint.Align.CENTER
            canvas.drawText("模拟远端桌面 1920×1080", w * 0.5f, h * 0.16f, paint)
            paint.textSize = 13f * resources.displayMetrics.density
            paint.color = 0xAAFFFFFF.toInt()
            canvas.drawText("此层不接收触摸，操作层在上方", w * 0.5f, h * 0.16f + 30f * resources.displayMetrics.density, paint)
        }
    }
}
