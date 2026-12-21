package com.mobihop.android.remotedesktop.session

import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import com.mobihop.android.remotedesktop.input.InputCapabilities
import com.mobihop.android.remotedesktop.input.InputEngineListener
import com.mobihop.android.remotedesktop.input.KeyCodeMap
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
import java.util.concurrent.atomic.AtomicLong

/**
 * Android 远程桌面会话页：
 * - 连接页：支持协助码（mrd1.…，SPKI pin + token；QUIC / TCP）与同网直连（QUIC 推荐、TCP 回退；密码 + TOFU）；
 * - 会话页：SurfaceView 渲染 Host H.264 视频流，上层覆盖 [VirtualInputOverlayView]，
 *   复用虚拟鼠标/虚拟按键/布局编辑器，并把输入经 [RemoteDesktopClient] 回传 Host；
 * - 权限与手柄能力由 Welcome / PermissionsUpdated / HostCapabilities 驱动。
 *
 * 传输支持 QUIC（默认，与 Host `TransportMode::Quic` 对应）与 TCP/TLS 回退；
 * QUIC 的 UDP socket 发送前经 `VpnService.protect(fd)` 绕过 MobiHop VPN。
 */
class RemoteDesktopActivity : ComponentActivity() {
    private lateinit var store: LayoutStore
    private val profiles = mutableListOf<ControlProfile>()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var client: RemoteDesktopClient? = null
    @Volatile private var decoder: H264Decoder? = null
    private var engine: VirtualInputEngine? = null
    private var overlay: VirtualInputOverlayView? = null
    private var stage: VideoStageLayout? = null

    private var caps = InputCapabilities(
        controlEnabled = false,
        watchOnly = false,
        gamepadSupported = false,
        displayWidth = 1920,
        displayHeight = 1080,
    )
    private var connectedInfo: RemoteSessionInfo? = null
    private var currentSurface: Surface? = null

    // 连接页控件（保留在 Activity 内，断开后回到连接页时可恢复非敏感字段）。
    private var inviteInput: EditText? = null
    private var hostInput: EditText? = null
    private var portInput: EditText? = null
    private var passwordInput: EditText? = null
    private var connectStatus: TextView? = null
    private var directTransportButton: Button? = null
    private var directTransport = "quic"
    private var savedInvite = ""
    private var savedHost = ""
    private var savedPort = "47900"

    // 会话页控件。
    private var statusView: TextView? = null
    private var modeButton: Button? = null
    private var presetButton: Button? = null
    private var editButton: Button? = null
    private var overlayButton: Button? = null
    private var bindButton: Button? = null
    private var toolbarButtons: MutableList<Button> = mutableListOf()
    private val frameCounter = AtomicLong(0)
    private var lastStatsFrameCount = 0L
    private var lastStatsAtMs = 0L
    private var statsRunnable: Runnable? = null
    private var lastLogLine = ""
    private var activityDestroyed = false

    private val exportLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) exportTo(uri)
    }
    private val importLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importFrom(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        store = LayoutStore(File(filesDir, "remote_desktop/layouts.json"))
        val saved = store.load()
        profiles += saved.profiles
        for (p in Presets.all) if (profiles.none { it.id == p.id }) profiles += p
        if (profiles.isEmpty()) profiles += Presets.fpsSwipeKeyboard

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (client != null) {
                    disconnectAndShowConnect(null)
                } else {
                    finish()
                }
            }
        })

        savedInvite = intent.getStringExtra(EXTRA_INVITE).orEmpty()
        showConnectScreen(null)
        if (savedInvite.isNotBlank()) {
            inviteInput?.setText(savedInvite)
            if (intent.getBooleanExtra(EXTRA_AUTO_CONNECT, false)) {
                mainHandler.post { connectWithInvite() }
            }
        }
    }

    override fun onPause() {
        super.onPause()
        overlay?.onHostPause()
    }

    override fun onDestroy() {
        activityDestroyed = true
        statsRunnable?.let { mainHandler.removeCallbacks(it) }
        cleanupSession(sendRelease = true)
        super.onDestroy()
    }

    // ───────────────────────────── 连接页 ─────────────────────────────

    private fun showConnectScreen(error: String?) {
        cleanupStats()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF0B1220.toInt())
            setPadding(dp(20), dp(14), dp(20), dp(14))
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        scroll.addView(content, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        content.addView(TextView(this).apply {
            text = "远程桌面"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            setPadding(0, 0, 0, dp(4))
        })
        content.addView(TextView(this).apply {
            text = "用协助码连接远端 PC（QUIC / TCP + 证书指纹校验）。"
            setTextColor(0xFF94A3B8.toInt())
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, 0, 0, dp(10))
        })

        connectStatus = TextView(this).apply {
            setTextColor(0xFFFF8A80.toInt())
            textSize = 13f
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = GradientDrawable().apply {
                cornerRadius = dp(6).toFloat()
                setColor(0xFF2A1A1A.toInt())
                setStroke(dp(1), 0xFF7F1D1D.toInt())
            }
            text = error ?: ""
            visibility = if (error.isNullOrBlank()) View.GONE else View.VISIBLE
        }
        content.addView(connectStatus, matchWidth().apply { bottomMargin = dp(8) })

        inviteInput = EditText(this).apply {
            hint = "协助码 mrd1...."
            setHintTextColor(0xFF94A3B8.toInt())
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 2
            maxLines = 4
            background = inputBackground()
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setText(savedInvite)
        }
        content.addView(inviteInput, matchWidth().apply { bottomMargin = dp(6) })

        val inviteRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        inviteRow.addView(makeActionButton("粘贴协助码") {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val text = cm?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
            if (text.isNotBlank()) inviteInput?.setText(text.trim()) else setConnectStatus("剪贴板为空", true)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { rightMargin = dp(8) })
        inviteRow.addView(makePrimaryButton("用协助码连接") { connectWithInvite() }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        content.addView(inviteRow, matchWidth())

        content.addView(dividerLabel("或同网直连（QUIC 推荐，TCP 可回退；密码模式/TOFU）"))

        val hostRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        hostInput = EditText(this).apply {
            hint = "主机地址（如 192.168.1.10）"
            setHintTextColor(0xFF94A3B8.toInt())
            setTextColor(Color.WHITE)
            textSize = 13f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            background = inputBackground()
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setText(savedHost)
        }
        portInput = EditText(this).apply {
            hint = "端口"
            setHintTextColor(0xFF94A3B8.toInt())
            setTextColor(Color.WHITE)
            textSize = 13f
            inputType = InputType.TYPE_CLASS_NUMBER
            background = inputBackground()
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setText(savedPort)
        }
        hostRow.addView(hostInput, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(8) })
        hostRow.addView(portInput, LinearLayout.LayoutParams(dp(84), ViewGroup.LayoutParams.WRAP_CONTENT))
        content.addView(hostRow, matchWidth().apply { bottomMargin = dp(6) })

        passwordInput = EditText(this).apply {
            hint = "访问密码（Host 未设置可留空）"
            setHintTextColor(0xFF94A3B8.toInt())
            setTextColor(Color.WHITE)
            textSize = 13f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            background = inputBackground()
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        content.addView(passwordInput, matchWidth().apply { bottomMargin = dp(8) })

        directTransportButton = makeActionButton(directTransportLabel()) {
            directTransport = if (directTransport == "quic") "tcp" else "quic"
            directTransportButton?.text = directTransportLabel()
        }
        content.addView(directTransportButton, matchWidth().apply { bottomMargin = dp(6) })

        val directBtn = makePrimaryButton("直连") { connectDirect() }
        content.addView(directBtn, matchWidth())

        content.addView(TextView(this).apply {
            text = "说明：Android 查看器直接连接 Host，不使用浏览器中转；QUIC 默认使用 UDP（需手机与 PC 同网可达），TCP 作为回退。连接后可在会话页切换鼠标模式、选择/编辑虚拟按键布局。"
            setTextColor(0xFF64748B.toInt())
            textSize = 11f
            setPadding(0, dp(12), 0, 0)
        }, matchWidth())

        setContentView(root)
    }

    private fun connectWithInvite() {
        val raw = inviteInput?.text?.toString()?.trim().orEmpty()
        savedInvite = raw
        if (raw.isBlank()) {
            setConnectStatus("请先粘贴或输入协助码", true)
            return
        }
        val invite = try {
            InviteCodec.decode(raw)
        } catch (e: Exception) {
            setConnectStatus("协助码无效: ${e.message}", true)
            return
        }
        val transport = invite.transport.lowercase()
        if (transport != "quic" && transport != "tcp") {
            setConnectStatus("该协助码使用不支持的传输 ${invite.transport.uppercase()}（仅支持 QUIC / TCP）", true)
            return
        }
        startSession(InviteCodec.toTarget(invite))
    }

    private fun connectDirect() {
        val host = hostInput?.text?.toString()?.trim().orEmpty()
        val portText = portInput?.text?.toString()?.trim().orEmpty()
        val port = portText.toIntOrNull()
        savedHost = host
        savedPort = if (portText.isBlank()) "47900" else portText
        if (host.isBlank()) {
            setConnectStatus("请填写主机地址", true)
            return
        }
        if (port == null || port !in 1..65535) {
            setConnectStatus("端口不合法（1–65535）", true)
            return
        }
        val pw = passwordInput?.text?.toString()?.takeIf { it.isNotEmpty() }
        val target = RemoteDesktopTarget(
            host = host,
            port = port,
            transport = directTransport,
            password = pw,
            authMode = if (pw != null) "access_password" else null,
            pinHex = null, // 直连模式使用 TOFU；会话日志会显示首次看到的 SPKI 指纹。
            label = host,
        )
        startSession(target)
    }

    private fun directTransportLabel(): String =
        "直连传输：${directTransport.uppercase()}（点击切换${if (directTransport == "quic") " TCP" else " QUIC"}）"

    private fun setConnectStatus(message: String, error: Boolean) {
        val tv = connectStatus ?: return
        tv.visibility = View.VISIBLE
        tv.text = message
        tv.setTextColor(if (error) 0xFFFF8A80.toInt() else 0xFFA7F3D0.toInt())
        tv.background = GradientDrawable().apply {
            cornerRadius = dp(6).toFloat()
            setColor(if (error) 0xFF2A1A1A.toInt() else 0xFF0F2A22.toInt())
            setStroke(dp(1), if (error) 0xFF7F1D1D.toInt() else 0xFF166534.toInt())
        }
    }

    // ───────────────────────────── 会话生命周期 ─────────────────────────────

    private fun startSession(target: RemoteDesktopTarget) {
        cleanupSession(sendRelease = true)
        caps = InputCapabilities(
            controlEnabled = false,
            watchOnly = false,
            gamepadSupported = false,
            displayWidth = 1920,
            displayHeight = 1080,
        )
        connectedInfo = null
        lastLogLine = ""
        frameCounter.set(0)

        val listener = object : RemoteDesktopListener {
            override fun onConnected(info: RemoteSessionInfo) {
                mainHandler.post { handleConnected(info) }
            }

            override fun onPermissions(permissions: List<String>) {
                mainHandler.post { handlePermissions(permissions) }
            }

            override fun onHostCapabilities(capabilities: HostControlMessage.HostCapabilities) {
                mainHandler.post { handleHostCapabilities(capabilities) }
            }

            override fun onCursorShape(shape: HostControlMessage.CursorShape) {
                // v1 本地光标使用覆盖层默认箭头；仅记录可见性变化日志，不阻塞视频链路。
            }

            override fun onVideoFrame(frame: WireFraming.WireVideoFrame) {
                frameCounter.incrementAndGet()
                decoder?.submit(frame)
            }

            override fun onLog(message: String) {
                mainHandler.post { appendSessionLog(message) }
            }

            override fun onDisconnected(reason: String) {
                mainHandler.post { handleRemoteDisconnected(reason) }
            }
        }
        val newClient = RemoteDesktopClient(listener)
        client = newClient

        val newEngine = VirtualInputEngine(
            initialProfile = profiles.first(),
            capabilities = caps,
            sink = newClient,
            listener = object : InputEngineListener {
                override fun onProfileChanged(profile: ControlProfile) {
                    val idx = profiles.indexOfFirst { it.id == profile.id }
                    if (idx >= 0) profiles[idx] = profile else profiles += profile
                    mainHandler.post { refreshToolbar() }
                }

                override fun onStateChanged() {
                    mainHandler.post { refreshToolbar() }
                }
            },
            mouseMode = MouseMode.SWIPE_REL,
            clockMs = { SystemClock.uptimeMillis() },
        )
        engine = newEngine

        val newDecoder = H264Decoder(
            onError = { message ->
                mainHandler.post {
                    appendSessionLog(message)
                    statusView?.text = "解码错误: $message"
                    statusView?.setTextColor(0xFFFF8A80.toInt())
                }
            },
            onNeedKeyframe = { newClient.requestKeyframe() },
        )
        decoder = newDecoder
        newDecoder.start()

        showSessionUi(newEngine)
        newClient.connect(target)
    }

    private fun handleConnected(info: RemoteSessionInfo) {
        if (client == null) return
        connectedInfo = info
        caps = caps.copy(
            controlEnabled = info.canControl,
            watchOnly = false,
            gamepadSupported = false,
            displayWidth = info.width.coerceAtLeast(1),
            displayHeight = info.height.coerceAtLeast(1),
        )
        engine?.updateCapabilities(caps)
        overlay?.refreshViewport()
        stage?.setVideoAspect(info.width.coerceAtLeast(16), info.height.coerceAtLeast(9))
        decoder?.updateDisplaySize(info.width, info.height)
        stage?.requestLayout()
        appendSessionLog("已连接 ${info.width}×${info.height}@${info.fps} ${info.codec} session=${info.sessionId.take(8)} 权限=${info.permissions.joinToString(",")}")
        // 握手完成后 Host 才开始推流/可能已在推流，主动请求首个关键帧。
        client?.requestKeyframe()
        refreshToolbar()
    }

    private fun handlePermissions(permissions: List<String>) {
        val canControl = permissions.contains("control")
        caps = caps.copy(controlEnabled = canControl)
        engine?.updateCapabilities(caps)
        appendSessionLog(if (canControl) "远端已授予控制权" else "远端已收回控制权（仅查看）")
        refreshToolbar()
    }

    private fun handleHostCapabilities(capabilities: HostControlMessage.HostCapabilities) {
        caps = caps.copy(gamepadSupported = capabilities.gamepadInjectionSupported)
        engine?.updateCapabilities(caps)
        appendSessionLog(
            "宿主能力: 手柄注入=${if (capabilities.gamepadInjectionSupported) "支持" else "不支持"}" +
                (capabilities.gamepadDriverName?.let { " ($it)" } ?: "") +
                " 虚拟显示=${if (capabilities.virtualDisplayDetected) "是" else "否"}",
        )
        refreshToolbar()
    }

    private fun handleRemoteDisconnected(reason: String) {
        if (activityDestroyed) return
        cleanupSession(sendRelease = false)
        showConnectScreen(reason)
    }

    private fun disconnectAndShowConnect(error: String?) {
        val c = client
        client = null
        cleanupSession(sendRelease = true, alreadyDetachedClient = c)
        showConnectScreen(error)
    }

    private fun cleanupSession(
        sendRelease: Boolean,
        alreadyDetachedClient: RemoteDesktopClient? = null,
    ) {
        cleanupStats()
        overlay?.let { ov ->
            // 覆盖层会通过 engine 发送 release_all（如果连接仍在）。
            runCatching { ov.onHostPause() }
        }
        if (sendRelease) {
            runCatching { engine?.releaseAll(sendToHost = true, reason = "session_cleanup") }
        }
        val dec = decoder
        decoder = null
        runCatching {
            dec?.setSurface(null)
            dec?.stop()
        }
        currentSurface = null
        val tr = client ?: alreadyDetachedClient
        client = null
        runCatching { tr?.disconnect() }
        engine = null
        overlay = null
        stage = null
        connectedInfo = null
        statusView = null
        modeButton = null
        presetButton = null
        editButton = null
        overlayButton = null
        bindButton = null
        toolbarButtons.clear()
    }

    // ───────────────────────────── 会话页 UI ─────────────────────────────

    private fun showSessionUi(newEngine: VirtualInputEngine) {
        toolbarButtons = mutableListOf()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
        }

        // 顶部工具栏（横向滚动，不遮挡/不拦截 stage 触控）。
        val topScroll = HorizontalScrollView(this).apply {
            setBackgroundColor(0xF0111827.toInt())
            isHorizontalScrollBarEnabled = false
        }
        val topRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(6), dp(3), dp(6), dp(3))
        }
        topScroll.addView(topRow, ViewGroup.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        fun addToolbarButton(text: String, onClick: () -> Unit): Button {
            val b = Button(this).apply {
                this.text = text
                textSize = 12f
                isAllCaps = false
                minWidth = 0
                minimumWidth = 0
                setPadding(dp(10), 0, dp(10), 0)
                setOnClickListener {
                    onClick()
                    refreshToolbar()
                }
            }
            topRow.addView(b, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(38)))
            toolbarButtons += b
            return b
        }

        modeButton = addToolbarButton("模式:滑屏") {
            engine?.let { e ->
                val modes = listOf(MouseMode.SWIPE_REL, MouseMode.TRACKPAD, MouseMode.DIRECT, MouseMode.JOYSTICK)
                val next = modes[(modes.indexOf(e.mouseMode) + 1).mod(modes.size)]
                e.switchMouseMode(next)
            }
        }
        presetButton = addToolbarButton("预设") {
            val e = engine ?: return@addToolbarButton
            val idx = profiles.indexOfFirst { it.id == e.profile.id }
            val next = profiles[(idx + 1).mod(profiles.size)]
            e.updateProfile(next)
        }
        editButton = addToolbarButton("编辑") { engine?.setEditMode(!(engine?.editMode ?: false)) }
        addToolbarButton("+键") { if (engine?.editMode == true) engine?.addElement(ElementType.BUTTON) }
        addToolbarButton("+方向") { if (engine?.editMode == true) engine?.addElement(ElementType.DPAD) }
        addToolbarButton("+摇杆") { if (engine?.editMode == true) engine?.addElement(ElementType.STICK) }
        addToolbarButton("+扳机") { if (engine?.editMode == true) engine?.addElement(ElementType.TRIGGER) }
        bindButton = addToolbarButton("绑定") { showBindingMenu(bindButton) }
        addToolbarButton("标签") { cycleSelectedLabel() }
        addToolbarButton("透明") { cycleOpacity() }
        addToolbarButton("删除") { engine?.deleteSelected() }
        addToolbarButton("保存") { saveProfiles() }
        addToolbarButton("导出") { exportLauncher.launch("mobihop_rd_layout.json") }
        addToolbarButton("导入") { importLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) }
        addToolbarButton("重置预设") { resetPresets() }
        overlayButton = addToolbarButton("隐藏按键") {
            val ov = overlay ?: return@addToolbarButton
            if (ov.visibility == View.VISIBLE) {
                engine?.releaseAll(sendToHost = true, reason = "overlay_hidden")
                ov.onHostPause()
                ov.visibility = View.GONE
            } else {
                ov.visibility = View.VISIBLE
                ov.refreshViewport()
            }
            stage?.requestLayout()
        }
        addToolbarButton("断开") { disconnectAndShowConnect(null) }

        root.addView(topScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(44)))

        // 中部：SurfaceView（视频）+ 透明覆盖层（虚拟输入）。
        val newStage = VideoStageLayout(this)
        stage = newStage
        val newOverlay = VirtualInputOverlayView(this)
        newOverlay.bind(newEngine)
        newOverlay.onOverlayStateChanged = { refreshToolbar() }
        overlay = newOverlay
        newStage.addLayer(newOverlay, isOverlay = true)
        newStage.setOnSurfaceCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) {
                currentSurface = holder.surface
                decoder?.setSurface(holder.surface)
            }

            override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
                if (currentSurface !== holder.surface) {
                    currentSurface = holder.surface
                    decoder?.setSurface(holder.surface)
                }
            }

            override fun surfaceDestroyed(holder: SurfaceHolder) {
                decoder?.setSurface(null)
                if (currentSurface === holder.surface) currentSurface = null
            }
        })
        root.addView(newStage, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        // 底部状态行（非编辑模式：连接/帧率/延迟；编辑模式：选中元素信息）。
        val status = TextView(this).apply {
            setBackgroundColor(0xD9111827.toInt())
            setTextColor(0xFFBFDBFE.toInt())
            textSize = 11f
            maxLines = 1
            setPadding(dp(8), dp(2), dp(8), dp(2))
            text = "正在连接…"
        }
        statusView = status
        root.addView(status, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(24)))

        setContentView(root)
        refreshToolbar()
        startStatsLoop()
    }

    private fun startStatsLoop() {
        cleanupStats()
        lastStatsFrameCount = frameCounter.get()
        lastStatsAtMs = SystemClock.uptimeMillis()
        val r = object : Runnable {
            override fun run() {
                if (activityDestroyed || statusView == null) return
                val now = SystemClock.uptimeMillis()
                val frames = frameCounter.get()
                val dt = (now - lastStatsAtMs).coerceAtLeast(1L)
                val fps = ((frames - lastStatsFrameCount) * 1000f / dt)
                lastStatsFrameCount = frames
                lastStatsAtMs = now
                val e = engine
                val info = connectedInfo
                if (e != null && e.editMode) {
                    val sel = e.profile.elements.firstOrNull { it.id == e.selectedElementId }
                    statusView?.setTextColor(0xFFFFC857.toInt())
                    statusView?.text = if (sel == null) {
                        "编辑: 点选元素；+键/+方向/+摇杆/+扳机 添加，拖动移动，右下角缩放"
                    } else {
                        "选中 ${sel.id} [${sel.type}] '${sel.label}' ${bindingSummary(sel)} opacity=${"%.2f".format(sel.opacity)}"
                    }
                } else if (info != null) {
                    statusView?.setTextColor(0xFFBFDBFE.toInt())
                    val rtt = client?.latencyMs()?.takeIf { it >= 0 }?.let { "${it}ms" } ?: "--"
                    statusView?.text = buildString {
                        append("${info.width}×${info.height}@${info.fps} ")
                        append("fps=${"%.1f".format(fps)} RTT=$rtt ")
                        append(if (caps.canControl) "可控" else "只读")
                        append(" 手柄=${if (caps.gamepadSupported) "开" else "关"}")
                        if (lastLogLine.isNotBlank()) append(" | ").append(lastLogLine)
                    }
                }
                statusView?.let { mainHandler.postDelayed(this, 500) }
            }
        }
        statsRunnable = r
        mainHandler.postDelayed(r, 500)
    }

    private fun cleanupStats() {
        statsRunnable?.let { mainHandler.removeCallbacks(it) }
        statsRunnable = null
    }

    private fun refreshToolbar() {
        val e = engine ?: return
        modeButton?.text = "模式:" + when (e.mouseMode) {
            MouseMode.DIRECT -> "直接"
            MouseMode.TRACKPAD -> "触控板"
            MouseMode.SWIPE_REL -> "滑屏"
            MouseMode.JOYSTICK -> "摇杆"
        }
        presetButton?.text = "预设:${e.profile.name}"
        editButton?.text = if (e.editMode) "●编辑" else "编辑"
        overlayButton?.text = if (overlay?.visibility == View.GONE) "显示按键" else "隐藏按键"
        val connected = connectedInfo != null
        toolbarButtons.forEach { b ->
            b.isEnabled = connected || b === modeButton || b === presetButton || b === editButton || b === overlayButton || b.text == "断开"
            b.alpha = if (b.isEnabled) 1f else 0.45f
        }
    }

    private fun appendSessionLog(line: String) {
        lastLogLine = line.take(90)
        statusView?.text = lastLogLine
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

    private fun cycleSelectedLabel() {
        val e = engine ?: return
        val el = e.profile.elements.firstOrNull { it.id == e.selectedElementId } ?: return
        val choices = when (el.binding) {
            is ControlBinding.Key -> listOf(KeyCodeMap.label((el.binding as ControlBinding.Key).code), "键")
            is ControlBinding.GamepadButton -> listOf("A", "B", "X", "Y", "LB", "RB", "Start", "键")
            is ControlBinding.MouseButton -> listOf("左键", "右键", "键")
            is ControlBinding.MouseWheel -> listOf("滚轮", "键")
            else -> listOf(el.label, "键")
        }
        val next = choices[(choices.indexOf(el.label) + 1).mod(choices.size)]
        e.updateSelectedLabel(next)
    }

    private fun cycleOpacity() {
        val e = engine ?: return
        val el = e.profile.elements.firstOrNull { it.id == e.selectedElementId } ?: return
        val next = when {
            el.opacity > 0.9f -> 0.35f
            el.opacity > 0.65f -> 1.0f
            else -> 0.75f
        }
        e.updateSelectedOpacity(next)
    }

    private fun showBindingMenu(anchorView: View?) {
        val e = engine ?: return
        val el = e.profile.elements.firstOrNull { it.id == e.selectedElementId }
        if (el == null) {
            appendSessionLog("先在编辑模式选中一个元素")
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
        val anchor = anchorView ?: presetButton ?: return
        val popup = PopupMenu(this, anchor)
        options.forEachIndexed { i, (label, _) -> popup.menu.add(0, i, i, label) }
        popup.setOnMenuItemClickListener { item ->
            val (label, binding) = options[item.itemId]
            e.updateSelectedBinding(binding)
            e.updateSelectedLabel(label.take(16))
            appendSessionLog("绑定 ${el.id} -> $label")
            refreshToolbar()
            true
        }
        popup.show()
    }

    private fun saveProfiles() {
        val result = store.save(LayoutFile(schemaVersion = 1, profiles = profiles.toList()))
        appendSessionLog(if (result.isSuccess) "已保存 ${profiles.size} 个布局配置" else "保存失败: ${result.exceptionOrNull()?.message}")
        refreshToolbar()
    }

    private fun exportTo(uri: Uri) {
        val r = runCatching {
            contentResolver.openOutputStream(uri)?.use {
                it.write(store.export(LayoutFile(1, profiles.toList())).toByteArray(Charsets.UTF_8))
            } ?: error("无法打开输出流")
        }
        appendSessionLog(if (r.isSuccess) "导出成功" else "导出失败: ${r.exceptionOrNull()?.message}")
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
            file.profiles.firstOrNull()?.let { engine?.updateProfile(it) }
            appendSessionLog("导入成功: ${file.profiles.size} 个配置")
        }.onFailure { appendSessionLog("导入失败: ${it.message}") }
        refreshToolbar()
    }

    private fun resetPresets() {
        profiles.clear()
        profiles += Presets.all
        store.save(Presets.defaultFile)
        engine?.updateProfile(Presets.fpsSwipeKeyboard)
        appendSessionLog("已恢复内置预设")
        refreshToolbar()
    }

    // ───────────────────────────── 视图辅助 ─────────────────────────────

    private fun matchWidth(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun inputBackground(): GradientDrawable = GradientDrawable().apply {
        cornerRadius = dp(6).toFloat()
        setColor(0xFF1E293B.toInt())
        setStroke(dp(1), 0xFF334155.toInt())
    }

    private fun makePrimaryButton(text: String, onClick: () -> Unit): Button = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 14f
        minHeight = dp(44)
        setOnClickListener { onClick() }
    }

    private fun makeActionButton(text: String, onClick: () -> Unit): Button = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 13f
        minHeight = dp(44)
        setOnClickListener { onClick() }
    }

    private fun dividerLabel(text: String): TextView = TextView(this).apply {
        this.text = text
        setTextColor(0xFF94A3B8.toInt())
        textSize = 12f
        setPadding(0, dp(14), 0, dp(6))
    }

    /**
     * 视频舞台：SurfaceView 按 Host 宽高比居中铺放，覆盖层铺满整个 stage；
     * 覆盖层自身的 contentRect 也按同一显示宽高比居中，因此坐标完全对齐。
     */
    private class VideoStageLayout(context: Context) : FrameLayout(context) {
        private val surfaceView = SurfaceView(context)
        private var overlayView: View? = null
        private var aspect = 16f / 9f
        private var videoLeft = 0
        private var videoTop = 0
        private var videoWidth = 0
        private var videoHeight = 0

        init {
            setBackgroundColor(Color.BLACK)
            addView(surfaceView, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
        }

        fun addLayer(view: View, isOverlay: Boolean) {
            addView(view, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
            if (isOverlay) overlayView = view
        }

        fun setVideoAspect(width: Int, height: Int) {
            if (width > 0 && height > 0) {
                aspect = width.toFloat() / height.toFloat()
                requestLayout()
            }
        }

        fun setOnSurfaceCallback(cb: SurfaceHolder.Callback) {
            surfaceView.holder.addCallback(cb)
        }

        private fun fit(w: Int, h: Int): IntArray {
            if (w <= 0 || h <= 0) return intArrayOf(0, 0, 0, 0)
            var cw = w
            var ch = (cw / aspect).toInt()
            if (ch > h) {
                ch = h
                cw = (ch * aspect).toInt()
            }
            val left = ((w - cw) / 2f).toInt().coerceAtLeast(0)
            val top = ((h - ch) / 2f).toInt().coerceAtLeast(0)
            return intArrayOf(left, top, cw, ch)
        }

        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            val w = MeasureSpec.getSize(widthMeasureSpec)
            val h = MeasureSpec.getSize(heightMeasureSpec)
            setMeasuredDimension(w, h)
            val fit = fit(w, h)
            surfaceView.measure(
                MeasureSpec.makeMeasureSpec(fit[2], MeasureSpec.EXACTLY),
                MeasureSpec.makeMeasureSpec(fit[3], MeasureSpec.EXACTLY),
            )
            overlayView?.let { ov ->
                if (ov.visibility == View.VISIBLE) {
                    ov.measure(
                        MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY),
                        MeasureSpec.makeMeasureSpec(h, MeasureSpec.EXACTLY),
                    )
                }
            }
        }

        override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
            val w = right - left
            val h = bottom - top
            val fit = fit(w, h)
            videoLeft = fit[0]
            videoTop = fit[1]
            videoWidth = fit[2]
            videoHeight = fit[3]
            surfaceView.layout(videoLeft, videoTop, videoLeft + videoWidth, videoTop + videoHeight)
            overlayView?.let { ov ->
                if (ov.visibility == View.VISIBLE) ov.layout(0, 0, w, h) else ov.layout(0, 0, 0, 0)
            }
        }
    }

    companion object {
        const val EXTRA_INVITE = "invite"
        const val EXTRA_AUTO_CONNECT = "auto_connect"
    }
}