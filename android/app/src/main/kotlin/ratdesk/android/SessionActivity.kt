package ratdesk.android

import android.annotation.SuppressLint
import android.graphics.Color
import android.hardware.input.InputManager
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import ratdesk.protocol.DesktopSession
import ratdesk.protocol.RatClient

/** 会话页：连接 → 远程画面 + 工具栏 + 快捷键面板 + 外接键鼠/指针捕获/Xbox 手柄。 */
class SessionActivity : AppCompatActivity(), DeskView.Sink, GamepadHandler.Sink {

    private var client: RatClient? = null
    private var ds: DesktopSession? = null
    private lateinit var deskView: DeskView
    private lateinit var statusText: TextView
    private lateinit var keysPanel: LinearLayout
    private lateinit var hiddenInput: EditText
    private val qualities = listOf("auto", "fluent", "hd", "eco")
    private val stickyMods = HashMap<String, Button>()   // Win/Ctrl/Alt/Shift
    private val pressedPhysicalKeys = HashSet<Int>()     // 物理键盘当前按住的 VK（失焦时统一释放）
    private var backAt = 0L
    private var framesAtT = 0L
    private var t0 = 0L
    private var lastFps = 0.0

    // ---- 悬浮球导航 / 悬浮菜单 / 鼠标模式按键 / 外设状态 / 右上角网络质量 HUD ----
    private lateinit var floatBall: TextView
    private lateinit var floatMenu: LinearLayout
    private lateinit var mouseBar: LinearLayout
    private lateinit var netHud: NetHudView
    private lateinit var leftBtn: Button
    private lateinit var wheelBtn: Button
    private var scrollBtn: Button? = null
    private var captureBtn: Button? = null
    private var ballDimRun: Runnable? = null
    private var menuOpen = false
    private var leftLocked = false          // 左键长按锁定（拖拽用）
    private var lastStatusAt = 0L           // 状态栏上次刷新时刻
    private var firstFrameAt = 0L           // 本会话第一帧到达时刻（0=还没到）

    private var inputManager: InputManager? = null
    private var extMouseCount = 0
    private var extKeyboardCount = 0
    private val gamepadHandler = GamepadHandler(this)
    /** JPEG 解码临时缓冲（reader 线程专用，按需增长，避免每帧分配）。 */
    private var tmpJpegPixels = IntArray(0)

    private val inputDeviceListener = object : InputManager.InputDeviceListener {
        override fun onInputDeviceAdded(deviceId: Int) {
            val prevM = extMouseCount
            val prevK = extKeyboardCount
            val gpDiff = refreshPeripherals()
            if (gpDiff != null && gpDiff.addedNames.isNotEmpty()) {
                Toast.makeText(
                    this@SessionActivity,
                    "已接入游戏手柄：${gpDiff.addedNames.joinToString(" / ")}",
                    Toast.LENGTH_SHORT
                ).show()
            } else if (extMouseCount > prevM) {
                Toast.makeText(
                    this@SessionActivity,
                    "已连接外接鼠标（支持悬停/右键/滚轮，点「锁鼠」可开启相对模式）",
                    Toast.LENGTH_SHORT
                ).show()
            } else if (extKeyboardCount > prevK) {
                Toast.makeText(this@SessionActivity, "已连接外接键盘", Toast.LENGTH_SHORT).show()
            }
            updateStatus(force = true)
        }

        override fun onInputDeviceRemoved(deviceId: Int) {
            val prevM = extMouseCount
            val gpDiff = refreshPeripherals()
            if (gpDiff != null && gpDiff.removedCount > 0) {
                Toast.makeText(this@SessionActivity, "游戏手柄已断开", Toast.LENGTH_SHORT).show()
            }
            if (extMouseCount == 0 && prevM > 0 && deskView.pointerCaptured) {
                deskView.setPointerCaptureEnabled(false)
            }
            updateStatus(force = true)
        }

        override fun onInputDeviceChanged(deviceId: Int) {
            refreshPeripherals()
            updateStatus(force = true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        @Suppress("DEPRECATION")
        window.addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN)
        // 边到边必须在 setContentView 之前设置：AppCompat 的内容视图在 setContentView
        // 时就按系统栏内边距布局，之后再改 decor 不生效（实测 ColorOS 仍留 115px 导航栏）
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            window.attributes.layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
        }

        val host = intent.getStringExtra("host") ?: run { finish(); return }
        val port = intent.getIntExtra("port", 47777)
        val pw = intent.getStringExtra("password") ?: ""
        val quality = intent.getStringExtra("quality") ?: "auto"

        val pad = (10 * resources.displayMetrics.density).toInt()
        val btnPad = (7 * resources.displayMetrics.density).toInt()
        val root = FrameLayout(this)
        root.setBackgroundColor(Color.BLACK)

        // ---- 远程画面：始终占满整个窗口，悬浮球/菜单/HUD 浮在它上面 ----
        deskView = DeskView(this)
        deskView.sink = this
        deskView.onTopEdgeHover = null
        deskView.onExternalMouseChanged = { updateMouseBarVisibility() }
        deskView.onPointerCaptureChanged = { captured ->
            updateCaptureButton(captured)
            updateMouseBarVisibility()
            updateStatus(force = true)
            if (captured) {
                Toast.makeText(
                    this,
                    "已锁鼠（相对模式）：支持3D视角与侧键；按返回键或 Ctrl+Alt+Shift+G 解锁",
                    Toast.LENGTH_LONG
                ).show()
            } else {
                Toast.makeText(this, "已退出锁鼠", Toast.LENGTH_SHORT).show()
            }
        }
        root.addView(deskView, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        // ---- 悬浮菜单面板（点悬浮球展开，居中偏上悬浮，绝不遮挡右上角最小化/关闭键） ----
        val menuBg = android.graphics.drawable.GradientDrawable().apply {
            setColor(0xEB10151F.toInt())
            cornerRadius = dp(12).toFloat()
            setStroke(dp(1).coerceAtLeast(1), 0x884E7CFF.toInt())
        }
        val menu = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = menuBg
            setPadding(pad, dp(6), pad, dp(8))
            visibility = View.GONE
            elevation = dp(8).toFloat()
        }
        // 第一行：会话状态 + 收起按钮
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusText = TextView(this).apply {
            text = "连接中…"; textSize = 11.5f; setTextColor(0xFFC6D0E0.toInt())
            maxLines = 1
        }
        headerRow.addView(statusText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        headerRow.addView(Button(this).apply {
            text = "✕"; textSize = 12f; minWidth = 0; minimumWidth = 0; minHeight = 0; minimumHeight = 0
            setPadding(dp(8), dp(2), dp(4), dp(2))
            setBackgroundColor(0x00000000); setTextColor(0xFF94A3B8.toInt())
            setOnClickListener { setMenuOpen(false) }
        })
        menu.addView(headerRow)

        // 第二行：画质 + 模式 + 功能按钮
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, 0)
        }
        val spinQuality = Spinner(this).apply {
            adapter = ArrayAdapter(this@SessionActivity,
                android.R.layout.simple_spinner_dropdown_item, qualities)
            setSelection(qualities.indexOf(quality).coerceAtLeast(0))
        }
        btnRow.addView(spinQuality)
        spinQuality.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: android.widget.AdapterView<*>?, v: View?, pos: Int, id: Long) {
                ds?.setQuality(qualities[pos])
            }
            override fun onNothingSelected(p: android.widget.AdapterView<*>?) {}
        }

        fun barBtn(s: String, textColor: Int = 0xFF9FB4FF.toInt(), onClick: (View) -> Unit) =
            Button(this).apply {
                text = s; textSize = 12f; setPadding(btnPad, dp(4), btnPad, dp(4))
                minWidth = 0; minimumWidth = 0; minHeight = 0; minimumHeight = 0; isAllCaps = false
                setBackgroundColor(0x00000000); setTextColor(textColor)
                setOnClickListener(onClick)
            }
        val modeBtn = barBtn("模式:鼠标") { v ->
            val next = if (deskView.mode == DeskView.Mode.MOUSE) DeskView.Mode.TOUCH else DeskView.Mode.MOUSE
            deskView.mode = next
            if (next == DeskView.Mode.TOUCH) {
                deskView.scrollMode = false
                updateScrollButton()
            }
            (v as Button).text = if (next == DeskView.Mode.MOUSE) "模式:鼠标" else "模式:触控"
            updateMouseBarVisibility()
            Toast.makeText(
                this,
                if (next == DeskView.Mode.MOUSE) "鼠标模式：拖动移光标，轻点左键，双指或点「滑滚」滚屏"
                else "触控模式：轻点左键，单指滑动=滚轮，双击拖=拖拽，长按=右键",
                Toast.LENGTH_SHORT
            ).show()
            setMenuOpen(false)
        }
        btnRow.addView(modeBtn)

        if (deskView.canCapturePointer()) {
            val cap = barBtn("锁鼠") {
                val want = !deskView.pointerCaptured
                if (want) {
                    hideSoftKeyboard()
                    keysPanel.visibility = View.GONE
                }
                deskView.setPointerCaptureEnabled(want)
                setMenuOpen(false)
            }
            captureBtn = cap
            btnRow.addView(cap)
        }

        btnRow.addView(barBtn("键盘") { setMenuOpen(false); toggleKeyboard() })
        btnRow.addView(barBtn("按键") {
            setMenuOpen(false)
            keysPanel.visibility = if (keysPanel.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            if (keysPanel.visibility == View.VISIBLE) keysPanel.bringToFront()
            updateFloatBallVisibility()
        })
        btnRow.addView(barBtn("归位") { deskView.requestRender(); deskView.zoomReset(); setMenuOpen(false) })
        btnRow.addView(barBtn("断开", 0xFFFF8A8A.toInt()) { disconnect() })
        menu.addView(btnRow)

        root.addView(menu, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            Gravity.TOP or Gravity.CENTER_HORIZONTAL).apply {
            setMargins(dp(12), dp(10), dp(12), 0)
        })
        floatMenu = menu

        // ---- 可拖动悬浮球（默认停靠左侧中上，完全避开右上角最小化/最大化/关闭键） ----
        val ballSize = dp(38)
        val ballBg = android.graphics.drawable.GradientDrawable().apply {
            shape = android.graphics.drawable.GradientDrawable.OVAL
            setColor(0xCC141B29.toInt())
            setStroke(dp(1).coerceAtLeast(1), 0xCC5B8CFF.toInt())
        }
        floatBall = TextView(this).apply {
            text = "☰"
            textSize = 15f
            setTextColor(0xFFE9EDF5.toInt())
            gravity = Gravity.CENTER
            background = ballBg
            elevation = dp(9).toFloat()
            x = dp(10).toFloat()
            y = (resources.displayMetrics.heightPixels * 0.22f).coerceAtLeast(dp(24).toFloat())
        }
        setupFloatBallDrag(root, ballSize)
        root.addView(floatBall, FrameLayout.LayoutParams(ballSize, ballSize))

        // ---- 右上角实时延迟与网络质量 HUD（完全点击穿透，自适应尺寸） ----
        val hudMargin = dp(6)
        netHud = NetHudView(this)
        root.addView(netHud, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            Gravity.TOP or Gravity.END).apply {
            setMargins(0, hudMargin, hudMargin, 0)
        })

        // ---- 鼠标模式悬浮键（屏幕右侧竖排，半透明；外接鼠标活跃或锁鼠时自动隐藏） ----
        mouseBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0x6610151F.toInt())
            setPadding(pad / 2, pad / 2, pad / 2, pad / 2)
        }
        fun mouseKey(label: String, onClick: (View) -> Unit) = Button(this).apply {
            text = label; textSize = 11f
            setPadding(dp(3), 0, dp(3), 0)
            minWidth = 0; minimumWidth = 0; minHeight = 0; minimumHeight = 0
            isAllCaps = false
            gravity = Gravity.CENTER
            setBackgroundColor(0x991B2233.toInt()); setTextColor(0xFFE9EDF5.toInt())
            setOnClickListener(onClick)
        }
        // 固定尺寸：WRAP_CONTENT 在 Button 样式下会量成极窄的一条，文字溢出按钮边界（实测 68x144）
        fun keyLp() = LinearLayout.LayoutParams(dp(56), dp(44)).apply { setMargins(0, 0, 0, dp(4)) }
        leftBtn = mouseKey("左键") { onLeftKey() }
        leftBtn.setOnLongClickListener { onLeftKeyLong(); true }
        mouseBar.addView(leftBtn, keyLp())
        mouseBar.addView(mouseKey("右键") {
            deskView.syncRemoteCursor()
            ds?.mouseDown(2); ds?.mouseUp(2)
        }, keyLp())
        scrollBtn = mouseKey("滑滚") {
            deskView.scrollMode = !deskView.scrollMode
            updateScrollButton()
            Toast.makeText(
                this,
                if (deskView.scrollMode) "滑滚已开启：单指上下滑动直接滚屏" else "滑滚已关闭：恢复移动光标",
                Toast.LENGTH_SHORT
            ).show()
        }
        mouseBar.addView(scrollBtn, keyLp())
        wheelBtn = mouseKey("滚轮↑") {
            deskView.syncRemoteCursor()
            repeat(3) { ds?.wheel(1) }
        }
        mouseBar.addView(wheelBtn, keyLp())
        mouseBar.addView(mouseKey("滚轮↓") {
            deskView.syncRemoteCursor()
            repeat(3) { ds?.wheel(-1) }
        }, keyLp())
        root.addView(mouseBar, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            Gravity.END or Gravity.CENTER_VERTICAL).apply { setMargins(0, 0, pad, 0) })

        // ---- 快捷键面板（底部抽屉，悬浮半透明，默认收起） ----
        keysPanel = buildKeysPanel(pad)
        root.addView(keysPanel, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
        keysPanel.visibility = View.GONE

        // ---- 隐藏输入框：承载软键盘 ----
        hiddenInput = EditText(this).apply {
            alpha = 0.03f; textSize = 1f
            visibility = View.GONE
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun afterTextChanged(s: Editable?) {
                    val txt = s?.toString() ?: return
                    if (txt.isEmpty()) return
                    for (ch in txt) {
                        if (ch == '\u0000') continue
                        Vk.fromCharSpec(ch)?.let { spec ->
                            if (spec.shift) ds?.keyDown(0xA0)
                            ds?.keyDown(spec.vk)
                            ds?.keyUp(spec.vk)
                            if (spec.shift) ds?.keyUp(0xA0)
                        }
                    }
                    s.clear()
                }
            })
        }
        root.addView(hiddenInput, FrameLayout.LayoutParams(1, 1, Gravity.BOTTOM or Gravity.START))

        setContentView(root)
        deskView.requestFocus()
        applyImmersive()
        scheduleBallDim()
        mainHandler.postDelayed(hudTick, 500)

        // 监听 USB-OTG / 蓝牙键鼠热插拔
        inputManager = getSystemService(INPUT_SERVICE) as? InputManager
        refreshPeripherals()
        inputManager?.registerInputDeviceListener(inputDeviceListener, mainHandler)
        updateMouseBarVisibility()

        // 连接参数存下来，断线重连要用
        connHost = host; connPort = port; connPw = pw; connQuality = quality

        // 连接状态覆盖层（断开/重连中/失败时盖在画面上）
        buildOverlay(root)
        startSession()
    }

    // ============================ 外设检测 ============================

    private fun refreshPeripherals(): GamepadHandler.SyncDiff? {
        val im = inputManager ?: return null
        var mice = 0
        var kbs = 0
        for (id in im.inputDeviceIds) {
            val dev = im.getInputDevice(id) ?: continue
            if (dev.isVirtual) continue
            val src = dev.sources
            val isMouse = (src and InputDevice.SOURCE_MOUSE) == InputDevice.SOURCE_MOUSE ||
                ((src and InputDevice.SOURCE_TOUCHPAD) == InputDevice.SOURCE_TOUCHPAD &&
                    (src and InputDevice.SOURCE_TOUCHSCREEN) != InputDevice.SOURCE_TOUCHSCREEN &&
                    !GamepadHandler.isGamepadDevice(dev))
            if (isMouse) mice++
            if (dev.keyboardType == InputDevice.KEYBOARD_TYPE_ALPHABETIC) kbs++
        }
        extMouseCount = mice
        extKeyboardCount = kbs
        return gamepadHandler.syncDevices(im)
    }

    private fun peripheralBadge(): String {
        val parts = ArrayList<String>(3)
        if (extMouseCount > 0) parts.add("鼠")
        if (extKeyboardCount > 0) parts.add("键")
        val pads = gamepadHandler.connectedCount
        if (pads == 1) parts.add("手柄")
        else if (pads > 1) parts.add("手柄×$pads")
        val devTag = if (parts.isEmpty()) "" else " [外设:${parts.joinToString("+")}]"
        val capTag = if (deskView.pointerCaptured) " [锁鼠]" else ""
        return devTag + capTag
    }

    private fun updateCaptureButton(captured: Boolean) {
        val b = captureBtn ?: return
        b.text = if (captured) "锁鼠:开" else "锁鼠"
        b.setBackgroundColor(if (captured) 0xFF4E7CFF.toInt() else 0x00000000)
        b.setTextColor(if (captured) 0xFFFFFFFF.toInt() else 0xFF9FB4FF.toInt())
    }

    private fun updateMouseBarVisibility() {
        // 外接鼠标/锁鼠时隐藏悬浮键；其余情况两种模式都显示（触控模式只留右键与滚轮）
        val show = !deskView.externalMouseActive && !deskView.pointerCaptured
        mouseBar.visibility = if (show) View.VISIBLE else View.GONE
        val mouseMode = deskView.mode == DeskView.Mode.MOUSE
        leftBtn.visibility = if (mouseMode) View.VISIBLE else View.GONE
        scrollBtn?.visibility = if (mouseMode) View.VISIBLE else View.GONE
    }

    // ============================ 连接 / 断线重连 ============================

    private var connHost = ""
    private var connPort = 47777
    private var connPw = ""
    private var connQuality = "auto"
    private var reconnectAttempt = 0
    private var userQuit = false                 // 用户主动断开：不再重连
    private var connecting = false
    private lateinit var overlay: LinearLayout
    private lateinit var overlayTitle: TextView
    private lateinit var overlayMsg: TextView
    private lateinit var overlayRetry: Button

    /** 建立会话（首次连接和重连都走这里）。在后台线程调用。 */
    private fun startSession() {
        if (connecting || userQuit) return
        connecting = true
        Thread {
            try {
                val c = RatClient(connHost, connPort, connPw, "android-" + BuildConfig.VERSION_NAME)
                c.connect()
                val vw = (resources.displayMetrics.heightPixels * 16 / 10)
                    .coerceAtLeast(800)
                // 原生 JPEG 解码：Android BitmapFactory 走 libjpeg-turbo(NEON)，单矩形直接写进像素缓冲
                val jpegDec = { jpg: ByteArray, len: Int, dst: IntArray, sw: Int,
                                x: Int, y: Int, rw: Int, rh: Int ->
                    val bmp = android.graphics.BitmapFactory.decodeByteArray(jpg, 0, len)
                    if (bmp == null) {
                        false
                    } else {
                        try {
                            if (bmp.width != rw || bmp.height != rh) {
                                false
                            } else {
                                if (tmpJpegPixels.size < rw * rh) tmpJpegPixels = IntArray(rw * rh)
                                bmp.getPixels(tmpJpegPixels, 0, rw, 0, 0, rw, rh)
                                for (row in 0 until rh) {
                                    System.arraycopy(tmpJpegPixels, row * rw, dst, (y + row) * sw + x, rw)
                                }
                                true
                            }
                        } finally {
                            bmp.recycle()
                        }
                    }
                }
                val session = DesktopSession(c, connQuality, false, object : DesktopSession.Listener {
                    override fun onFrame(s: DesktopSession) {
                        if (firstFrameAt == 0L) {
                            firstFrameAt = System.currentTimeMillis()
                            runOnUiThread { hideOverlay() }
                        }
                        // 像素直接交给渲染线程，不经过 UI 线程（30fps 下每秒 30 个 UI 任务没意义，
                        // 还会和读线程抢 frameLock）。HUD 和状态栏由 hudTick 定时刷新。
                        deskView.setSnapshot(s.snapshot(), s)
                    }

                    override fun onCursor(s: DesktopSession, shape: String) {
                        deskView.setRemoteCursorShape(shape)
                    }

                    override fun onCursorState(
                        s: DesktopSession, shape: String, x: Int, y: Int, visible: Boolean
                    ) {
                        deskView.updateRemoteCursor(x, y, visible)
                    }

                    override fun onGamepadStatus(
                        s: DesktopSession, slot: Int, ok: Boolean, backend: String, msg: String
                    ) {
                        runOnUiThread {
                            val text = if (ok) msg else "手柄未映射：$msg"
                            Toast.makeText(
                                this@SessionActivity, text,
                                if (ok) Toast.LENGTH_SHORT else Toast.LENGTH_LONG
                            ).show()
                        }
                    }

                    override fun onRumble(
                        s: DesktopSession, slot: Int, largeMotor: Int, smallMotor: Int
                    ) {
                        gamepadHandler.applyRumble(slot, largeMotor, smallMotor)
                    }

                    override fun onPaused(s: DesktopSession, reason: String, msg: String) {
                        runOnUiThread {
                            statusText.text = "已暂停：$msg"
                            val why = when (reason) {
                                "locked" -> "被控端已锁屏（锁屏时无法截屏，也无法注入键鼠）"
                                "disconnected" -> "被控端的远程桌面会话已断开（RDP 未显示时会自动锁屏）"
                                else -> msg.ifEmpty { "被控端暂时无法提供画面" }
                            }
                            showOverlay("已暂停", why + "\n\n" +
                                    "被控端解锁 / 让 RDP 窗口可见后会自动恢复，不用重新连接。",
                                    retry = false)
                        }
                    }

                    override fun onResumed(s: DesktopSession) {
                        runOnUiThread {
                            statusText.text = "已恢复"
                            hideOverlay()
                        }
                    }

                    override fun onEnded(s: DesktopSession, msg: String) {
                        runOnUiThread {
                            showOverlay("会话已结束", msg, retry = true)
                        }
                    }

                    override fun onError(s: DesktopSession, err: String) {
                        runOnUiThread { onDisconnected(err) }
                    }
                }, viewW = vw, jpegDecoder = jpegDec)
                client = c
                ds = session
                runOnUiThread {
                    deskView.session = session
                    deskView.zoomReset()
                    refreshPeripherals()
                    gamepadHandler.announceAll()
                    statusText.text = "已连接 ${c.peerUser}@${c.peerHost}${peripheralBadge()}"
                    t0 = System.currentTimeMillis()
                    firstFrameAt = 0L
                    showOverlay("已连接", "正在等待被控端画面…", retry = false)
                    mainHandler.postDelayed({
                        if (firstFrameAt == 0L && !isFinishing) {
                            showOverlay("已连接，但没有画面",
                                "被控端抓不到屏幕。\n常见原因：\n" +
                                "· 被控端是 RDP 会话且窗口未显示（最小化/被遮挡）\n" +
                                "· 被控端已锁屏\n" +
                                "· 被控端没有连接显示器\n\n" +
                                "在被控端解锁 / 让 RDP 窗口可见后会自动出现画面。",
                                retry = false)
                        }
                    }, 10_000)
                    if (reconnectAttempt > 0) Toast.makeText(this, "已重新连接", Toast.LENGTH_SHORT).show()
                    reconnectAttempt = 0
                    hideOverlay()
                }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                runOnUiThread {
                    if (reconnectAttempt == 0) {
                        showOverlay("连接失败", msg, retry = true)
                    } else {
                        scheduleReconnect(msg)
                    }
                }
            } finally {
                connecting = false
            }
        }.start()
    }

    /** 断线了：清掉旧会话，安排重连。 */
    private fun onDisconnected(reason: String) {
        if (userQuit) return
        try { ds?.close() } catch (_: Exception) {}
        try { client?.close() } catch (_: Exception) {}
        ds = null
        client = null
        scheduleReconnect(reason)
    }

    private fun scheduleReconnect(reason: String) {
        if (userQuit || reconnectAttempt >= 6) {
            showOverlay("连接已断开", reason + "\n自动重连失败，请检查网络后重试。", retry = true)
            return
        }
        reconnectAttempt++
        val delay = (600L * reconnectAttempt).coerceAtMost(4000L)
        showOverlay("连接已断开", "正在重连（第 $reconnectAttempt 次）…\n$reason", retry = false)
        mainHandler.postDelayed({ if (!userQuit && !isFinishing) startSession() }, delay)
    }

    private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())

    private fun buildOverlay(root: FrameLayout) {
        val pad = (20 * resources.displayMetrics.density).toInt()
        overlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xE60F1420.toInt())
            gravity = Gravity.CENTER
            setPadding(pad, pad, pad, pad)
            visibility = View.GONE
        }
        overlayTitle = TextView(this).apply {
            textSize = 18f; setTextColor(0xFFE9EDF5.toInt()); gravity = Gravity.CENTER
        }
        overlayMsg = TextView(this).apply {
            textSize = 13f; setTextColor(0xFF9FB4FF.toInt()); gravity = Gravity.CENTER
            setPadding(0, pad / 2, 0, pad)
        }
        overlayRetry = Button(this).apply {
            text = "重试"; textSize = 14f
            setBackgroundColor(0xFF4E7CFF.toInt()); setTextColor(0xFFFFFFFF.toInt())
            setOnClickListener {
                reconnectAttempt = 0
                hideOverlay()
                startSession()
            }
        }
        overlay.addView(overlayTitle)
        overlay.addView(overlayMsg)
        overlay.addView(overlayRetry)
        root.addView(overlay, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }

    private fun showOverlay(title: String, msg: String, retry: Boolean) {
        if (!::overlay.isInitialized) return
        overlayTitle.text = title
        overlayMsg.text = msg
        overlayRetry.visibility = if (retry) View.VISIBLE else View.GONE
        overlay.visibility = View.VISIBLE
        overlay.bringToFront()
    }

    private fun hideOverlay() {
        if (!::overlay.isInitialized) return
        overlay.visibility = View.GONE
    }

    // ============================ 生命周期 ============================

    private var bgAt = 0L

    override fun onResume() {
        super.onResume()
        applyImmersive()
        refreshPeripherals()
        if (bgAt > 0 && System.currentTimeMillis() - bgAt > 20_000 && !userQuit && !connecting && ds != null) {
            onDisconnected("从后台恢复")
        }
        bgAt = 0
    }

    override fun onPause() {
        super.onPause()
        releaseAllInputs()
        if (::deskView.isInitialized && deskView.pointerCaptured) {
            deskView.setPointerCaptureEnabled(false)
        }
        bgAt = System.currentTimeMillis()
    }

    /** 释放所有按住的物理按键、粘滞修饰键与外接鼠标键，防止切后台/失焦粘键。 */
    private fun releaseAllInputs() {
        if (pressedPhysicalKeys.isNotEmpty()) {
            for (vk in pressedPhysicalKeys.toList()) {
                ds?.keyUp(vk)
            }
            pressedPhysicalKeys.clear()
        }
        releaseSticky()
        gamepadHandler.resetAll()
        if (::deskView.isInitialized) deskView.releaseAllMouseButtons()
        if (leftLocked) {
            leftLocked = false
            if (::leftBtn.isInitialized) {
                leftBtn.text = "左键"
                leftBtn.setBackgroundColor(0x991B2233.toInt())
            }
        }
        ds?.releaseAll()
    }

    // ============================ DeskView.Sink ============================

    override fun onMove(x: Int, y: Int) {
        ds?.mouseMove(x, y)
    }

    override fun onRelMove(dx: Int, dy: Int) {
        ds?.mouseMoveRel(dx, dy)
    }

    override fun onButton(btn: Int, down: Boolean) {
        if (down) ds?.mouseDown(btn) else ds?.mouseUp(btn)
    }

    override fun onWheel(d: Int) {
        ds?.wheel(d)
    }

    override fun onWheelH(d: Int) {
        ds?.wheelH(d)
    }

    // ============================ GamepadHandler.Sink ============================

    override fun onGamepadAdd(slot: Int, name: String) {
        ds?.gamepadAdd(slot, name)
    }

    override fun onGamepadRemove(slot: Int) {
        ds?.gamepadRemove(slot)
    }

    override fun onGamepadState(
        slot: Int, buttons: Int, lt: Int, rt: Int, lx: Int, ly: Int, rx: Int, ry: Int
    ) {
        ds?.gamepadState(slot, buttons, lt, rt, lx, ly, rx, ry)
    }

    // ============================ 快捷键面板 ============================

    @SuppressLint("SetTextI18n")
    private fun buildKeysPanel(pad: Int): LinearLayout {
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xE610151F.toInt())
            setPadding(pad, pad, pad, pad)
        }

        fun keyBtn(label: String, vk: Int): Button =
            Button(this).apply {
                text = label; textSize = 12f
                isAllCaps = false
                minWidth = 0; minimumWidth = 0
                setPadding(pad, 0, pad, 0)
                setBackgroundColor(0xFF1B2233.toInt()); setTextColor(0xFFE9EDF5.toInt())
                setOnClickListener {
                    ds?.keyDown(vk)
                    ds?.keyUp(vk)
                }
            }

        // 第一排：粘滞修饰键（用左修饰键 VK：同时兼容 Windows 与各版本 Linux X11 服务端）
        val rowMods = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((label, vk) in listOf("Win" to 0x5B, "Ctrl" to 0xA2, "Alt" to 0xA4, "Shift" to 0xA0)) {
            val b = Button(this).apply {
                text = label; textSize = 12f; isAllCaps = false; minWidth = 0; minimumWidth = 0
                setPadding(pad / 2, 0, pad / 2, 0)
                setBackgroundColor(0xFF1B2233.toInt()); setTextColor(0xFFE9EDF5.toInt())
                setOnClickListener {
                    val on = tag == true
                    if (on) {
                        tag = false
                        setBackgroundColor(0xFF1B2233.toInt())
                        ds?.keyUp(vk)
                    } else {
                        tag = true
                        setBackgroundColor(0xFF4E7CFF.toInt())
                        ds?.keyDown(vk)
                    }
                }
            }
            stickyMods[label] = b
            rowMods.addView(b, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(2, 2, 2, 2) })
        }
        panel.addView(rowMods)
        releaseSticky()

        // 常用键
        val rowCommon = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((label, vk) in listOf(
            "Esc" to 0x1B, "Tab" to 0x09, "Enter" to 0x0D, "←—" to 0x08,
            "Del" to 0x2E, "Home" to 0x24, "End" to 0x23, "PgU" to 0x21, "PgD" to 0x22,
        )) {
            rowCommon.addView(keyBtn(label, vk), LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        panel.addView(rowCommon)

        // 方向键
        val rowArrows = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER }
        for ((label, vk) in listOf("↑" to 0x26, "←" to 0x25, "↓" to 0x28, "→" to 0x27)) {
            rowArrows.addView(keyBtn(label, vk), LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        panel.addView(rowArrows)

        // F1-F12（横向滚动）
        val scroll = HorizontalScrollView(this)
        val rowF = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for (i in 1..12) {
            rowF.addView(keyBtn("F$i", 0x6F + i), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(44)).apply { setMargins(2, 2, 2, 2) })
        }
        scroll.addView(rowF)
        panel.addView(scroll)

        // 组合键
        val rowCombo = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun combo(label: String, vararg vks: Int) {
            rowCombo.addView(Button(this).apply {
                text = label; textSize = 12f; isAllCaps = false; minWidth = 0; minimumWidth = 0
                setPadding(pad / 2, 0, pad / 2, 0)
                setBackgroundColor(0xFF1B2233.toInt()); setTextColor(0xFFE9EDF5.toInt())
                setOnClickListener {
                    for (vk in vks) ds?.keyDown(vk)
                    for (vk in vks.reversed()) ds?.keyUp(vk)
                }
            }, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(2, 2, 2, 2) })
        }
        combo("Ctrl+C", 0xA2, 0x43)
        combo("Ctrl+V", 0xA2, 0x56)
        combo("Ctrl+S", 0xA2, 0x53)
        combo("Ctrl+Z", 0xA2, 0x5A)
        combo("Ctrl+A", 0xA2, 0x41)
        combo("Alt+F4", 0xA4, 0x73)
        panel.addView(rowCombo)

        // 释放修饰键
        val rowRel = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        rowRel.addView(Button(this).apply {
            text = "释放全部按键"; textSize = 12f; isAllCaps = false; minWidth = 0; minimumWidth = 0
            setBackgroundColor(0xFF2A1B22.toInt()); setTextColor(0xFFFFB4C0.toInt())
            setOnClickListener { releaseAllInputs() }
        }, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(2, 2, 2, 2) })
        panel.addView(rowRel)

        // 收起面板：面板占满下半屏时会盖住悬浮球，这里给一个明确的退出入口，避免"关不掉"
        val rowClose = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        rowClose.addView(Button(this).apply {
            text = "收起面板"; textSize = 12f; isAllCaps = false; minWidth = 0; minimumWidth = 0
            setBackgroundColor(0xFF1B2233.toInt()); setTextColor(0xFF9FB4FF.toInt())
            setOnClickListener {
                keysPanel.visibility = View.GONE
                updateFloatBallVisibility()
            }
        }, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(2, 2, 2, 2) })
        panel.addView(rowClose)

        return panel
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun releaseSticky() {
        for (b in stickyMods.values) {
            b.tag = false
            b.setBackgroundColor(0xFF1B2233.toInt())
        }
    }

    // ============================ 沉浸式 / 悬浮工具栏 ============================

    /** 全面屏沉浸：隐藏状态栏、导航栏、刘海，画面铺满整个屏幕。 */
    @SuppressLint("InlinedApi")
    private fun applyImmersive() {
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = (View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                or View.SYSTEM_UI_FLAG_FULLSCREEN
                or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                or View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                or View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION)
        @Suppress("DEPRECATION")
        window.setStatusBarColor(Color.TRANSPARENT)
        @Suppress("DEPRECATION")
        window.setNavigationBarColor(Color.TRANSPARENT)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            window.attributes.layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            applyImmersive()
        } else {
            releaseAllInputs()
        }
    }

    /** 悬浮球拖拽与轻点展开/收起菜单（拖动后自动吸附到左/右边缘，永不干扰顶边按钮）。 */
    @SuppressLint("ClickableViewAccessibility")
    private fun setupFloatBallDrag(root: FrameLayout, ballSize: Int) {
        var downRawX = 0f
        var downRawY = 0f
        var startX = 0f
        var startY = 0f
        var moved = false
        val slop = dp(8).toFloat()
        val edgeMargin = dp(8).toFloat()
        floatBall.setOnTouchListener { v, ev ->
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downRawX = ev.rawX; downRawY = ev.rawY
                    startX = v.x; startY = v.y
                    moved = false
                    v.alpha = 1f
                    ballDimRun?.let { floatBall.removeCallbacks(it) }
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = ev.rawX - downRawX
                    val dy = ev.rawY - downRawY
                    if (!moved && dx * dx + dy * dy > slop * slop) moved = true
                    if (moved) {
                        // 右侧悬浮键栏可见时，悬浮球不得进入该列，否则会被盖住而点不到（实测只剩 23px）
                        val barReserve = if (mouseBar.visibility == View.VISIBLE && mouseBar.width > 0)
                            mouseBar.width + dp(6) else 0
                        val maxX = (root.width - ballSize - edgeMargin - barReserve)
                            .coerceAtLeast(edgeMargin)
                        val maxY = (root.height - ballSize - edgeMargin).coerceAtLeast(edgeMargin)
                        v.x = (startX + dx).coerceIn(edgeMargin, maxX)
                        v.y = (startY + dy).coerceIn(edgeMargin, maxY)
                    }
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (moved) {
                        val rw = root.width.coerceAtLeast(ballSize)
                        val barReserve = if (mouseBar.visibility == View.VISIBLE && mouseBar.width > 0)
                            mouseBar.width + dp(6) else 0
                        val snapX = if (v.x + ballSize / 2f < rw / 2f) edgeMargin
                                    else (rw - ballSize - edgeMargin - barReserve).coerceAtLeast(edgeMargin)
                        v.animate().x(snapX).setDuration(140).start()
                        v.bringToFront()
                        setMenuOpen(menuOpen)          // 重新置顶菜单/球，保持层级
                        scheduleBallDim()
                    } else if (ev.actionMasked == MotionEvent.ACTION_UP) {
                        setMenuOpen(!menuOpen)
                    }
                    true
                }
                else -> false
            }
        }
    }

    private fun setMenuOpen(open: Boolean) {
        menuOpen = open
        floatMenu.visibility = if (open) View.VISIBLE else View.GONE
        floatBall.text = if (open) "✕" else "☰"
        if (open) {
            floatMenu.bringToFront()
            floatBall.bringToFront()
            floatBall.alpha = 1f
            ballDimRun?.let { floatBall.removeCallbacks(it) }
        } else {
            scheduleBallDim()
        }
    }

    private fun scheduleBallDim() {
        ballDimRun?.let { floatBall.removeCallbacks(it) }
        val r = Runnable { if (!menuOpen) floatBall.animate().alpha(0.5f).setDuration(250).start() }
        ballDimRun = r
        floatBall.postDelayed(r, 3000)
    }

    /** 快捷键面板展开时隐藏悬浮球：面板会覆盖球的位置，且球会挡住第一排 Win 键。 */
    private fun updateFloatBallVisibility() {
        if (!::floatBall.isInitialized) return
        val panelOpen = ::keysPanel.isInitialized && keysPanel.visibility == View.VISIBLE
        if (panelOpen) setMenuOpen(false)
        floatBall.visibility = if (panelOpen) View.GONE else View.VISIBLE
    }

    private fun updateScrollButton() {
        val b = scrollBtn ?: return
        val on = deskView.scrollMode
        b.text = if (on) "滑滚:开" else "滑滚"
        b.setBackgroundColor(if (on) 0xFF4E7CFF.toInt() else 0x991B2233.toInt())
    }

    /** 菜单展开时点空白处只收起菜单，**不把这一下点击转发给远端**（否则会误点远端窗口）。 */
    private var swallowGesture = false

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (swallowGesture) {
            if (ev.actionMasked == MotionEvent.ACTION_UP ||
                ev.actionMasked == MotionEvent.ACTION_CANCEL) {
                swallowGesture = false
            }
            return true
        }
        if (menuOpen && ev.actionMasked == MotionEvent.ACTION_DOWN) {
            val rx = ev.rawX.toInt()
            val ry = ev.rawY.toInt()
            if (!isPointInsideView(floatMenu, rx, ry) && !isPointInsideView(floatBall, rx, ry)) {
                setMenuOpen(false)
                swallowGesture = true
                return true
            }
        }
        return super.dispatchTouchEvent(ev)
    }

    private fun isPointInsideView(v: View, rawX: Int, rawY: Int): Boolean {
        if (v.visibility != View.VISIBLE) return false
        val loc = IntArray(2)
        v.getLocationOnScreen(loc)
        return rawX >= loc[0] && rawX <= loc[0] + v.width && rawY >= loc[1] && rawY <= loc[1] + v.height
    }

    // ============================ 鼠标模式悬浮键 ============================

    private fun onLeftKey() {
        deskView.syncRemoteCursor()
        if (leftLocked) {
            ds?.mouseUp(1)
            leftLocked = false
            leftBtn.text = "左键"
            leftBtn.setBackgroundColor(0x991B2233.toInt())
            Toast.makeText(this, "已解锁左键", Toast.LENGTH_SHORT).show()
        } else {
            ds?.mouseDown(1)
            ds?.mouseUp(1)
        }
    }

    fun onLeftKeyLong() {
        if (leftLocked) return
        deskView.syncRemoteCursor()
        leftLocked = true
        ds?.mouseDown(1)
        leftBtn.text = "拖拽中"
        leftBtn.setBackgroundColor(0xFF4E7CFF.toInt())
        Toast.makeText(this, "左键已锁定，拖动光标即可拖拽；再点左键键解锁", Toast.LENGTH_SHORT).show()
    }

    // ============================ 键盘（软键盘 + 物理/蓝牙/OTG 键盘 + 鼠标侧键） ============================

    private fun hideSoftKeyboard() {
        if (hiddenInput.visibility == View.VISIBLE) {
            val imm = getSystemService(INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager
            imm.hideSoftInputFromWindow(hiddenInput.windowToken, 0)
            hiddenInput.clearFocus()
            hiddenInput.visibility = View.GONE
            deskView.requestFocus()
        }
        updateFloatBallVisibility()
    }

    private fun toggleKeyboard() {
        if (hiddenInput.visibility == View.VISIBLE) {
            hideSoftKeyboard()
        } else {
            hiddenInput.visibility = View.VISIBLE
            hiddenInput.requestFocus()
            val imm = getSystemService(INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager
            imm.showSoftInput(hiddenInput, 0)
        }
    }

    private fun isMouseKeyEvent(ev: KeyEvent): Boolean {
        if (ev.isFromSource(InputDevice.SOURCE_MOUSE)) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            ev.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)) return true
        val dev = ev.device ?: return false
        return (dev.sources and InputDevice.SOURCE_MOUSE) == InputDevice.SOURCE_MOUSE &&
            dev.keyboardType != InputDevice.KEYBOARD_TYPE_ALPHABETIC
    }

    private fun isExternalKeyboardEvent(ev: KeyEvent): Boolean {
        if (ev.deviceId <= 0) return false
        val dev = ev.device ?: return false
        return !dev.isVirtual && dev.keyboardType == InputDevice.KEYBOARD_TYPE_ALPHABETIC
    }

    /** 拦截手柄模拟摇杆/扳机/HAT 轴事件（Activity 级别派发，不受焦点影响）。 */
    override fun dispatchGenericMotionEvent(ev: MotionEvent): Boolean {
        if (ds != null && gamepadHandler.onGenericMotionEvent(ev)) {
            return true
        }
        return super.dispatchGenericMotionEvent(ev)
    }

    /** 物理键盘（蓝牙 / USB-OTG）+ Xbox 游戏手柄按键 + 鼠标侧键（X1/X2）直通。 */
    override fun dispatchKeyEvent(ev: KeyEvent): Boolean {
        val s = ds
        if (s != null) {
            // 0) Xbox / 游戏手柄按键优先处理（含 View=KEYCODE_BACK 与十字键，防误退会话/抢焦点）
            if (gamepadHandler.onKeyEvent(ev)) {
                return true
            }

            // 1) 外接鼠标产生的 KEYCODE_BACK / KEYCODE_FORWARD：
            //    Android 在非锁鼠下常把鼠标后退侧键转成 KEYCODE_BACK、前进侧键转成 KEYCODE_FORWARD；
            //    部分 ROM 右键也会附带合成 KEYCODE_BACK，用 lastRightClickAt 去重屏蔽。
            if (isMouseKeyEvent(ev)) {
                if (ev.keyCode == KeyEvent.KEYCODE_BACK) {
                    if (deskView.pointerCaptured ||
                        System.currentTimeMillis() - deskView.lastRightClickAt < 120L
                    ) {
                        return true
                    }
                    if (ev.action == KeyEvent.ACTION_DOWN && ev.repeatCount == 0) s.mouseDown(4)
                    else if (ev.action == KeyEvent.ACTION_UP) s.mouseUp(4)
                    return true
                }
                if (ev.keyCode == KeyEvent.KEYCODE_FORWARD) {
                    if (deskView.pointerCaptured) return true
                    if (ev.action == KeyEvent.ACTION_DOWN && ev.repeatCount == 0) s.mouseDown(5)
                    else if (ev.action == KeyEvent.ACTION_UP) s.mouseUp(5)
                    return true
                }
            }

            // 2) 物理键盘热键 Ctrl + Alt + Shift + G：切换指针捕获（锁鼠）
            if (ev.action == KeyEvent.ACTION_DOWN && ev.repeatCount == 0 &&
                ev.keyCode == KeyEvent.KEYCODE_G &&
                ev.isCtrlPressed && ev.isAltPressed && ev.isShiftPressed &&
                deskView.canCapturePointer()
            ) {
                releaseAllInputs()
                deskView.setPointerCaptureEnabled(!deskView.pointerCaptured)
                return true
            }

            // 3) 紧凑型蓝牙键盘在 Android 模式下左上角 Esc 常上报为 KEYCODE_BACK：映射为远端 Esc
            if (ev.keyCode == KeyEvent.KEYCODE_BACK && isExternalKeyboardEvent(ev)) {
                if (ev.action == KeyEvent.ACTION_DOWN) {
                    pressedPhysicalKeys.add(0x1B)
                    s.keyDown(0x1B)
                } else if (ev.action == KeyEvent.ACTION_UP) {
                    pressedPhysicalKeys.remove(0x1B)
                    s.keyUp(0x1B)
                }
                return true
            }

            // 4) 常规物理/虚拟键码 → Windows VK
            val vk = Vk.fromKeyCode(ev.keyCode)
            if (vk != null) {
                if (ev.action == KeyEvent.ACTION_DOWN) {
                    if (ev.repeatCount > 0 && Vk.isModifier(vk)) return true
                    pressedPhysicalKeys.add(vk)
                    s.keyDown(vk)
                } else if (ev.action == KeyEvent.ACTION_UP) {
                    pressedPhysicalKeys.remove(vk)
                    s.keyUp(vk)
                }
                return true
            }
        }
        return super.dispatchKeyEvent(ev)
    }

    private val hudTick = object : Runnable {
        override fun run() {
            if (isFinishing || userQuit) return
            updateStatus()
            mainHandler.postDelayed(this, 800)
        }
    }

    private fun updateStatus(force: Boolean = false) {
        val s = ds
        if (s == null) {
            if (force && ::netHud.isInitialized) {
                netHud.update(null, 0.0, if (connecting) 0 else 2, 0, false)
            }
            return
        }
        val now = System.currentTimeMillis()
        val dt = (now - t0) / 1000.0
        if (dt >= 0.8 || force) {
            if (t0 > 0L && dt > 0.05) lastFps = (s.frames - framesAtT) / dt
            framesAtT = s.frames
            t0 = now
        } else if (!force) {
            return
        }
        if (::netHud.isInitialized) {
            netHud.update(s.rttMs, s.jitterMs, s.rttFail, lastFps.toInt().coerceAtLeast(0),
                s.paused != null)
        }
        val rttStr = s.rttMs?.let { "${it.toInt().coerceAtLeast(1)}ms" } ?: "--"
        statusText.text = "${s.w * s.scale}x${s.h * s.scale}  %.1f帧/s  RTT %s%s%s".format(
            lastFps,
            rttStr,
            if (s.paused != null) " 已暂停" else "",
            peripheralBadge()
        )
    }

    private fun disconnect() {
        userQuit = true
        mainHandler.removeCallbacksAndMessages(null)
        if (deskView.pointerCaptured) deskView.setPointerCaptureEnabled(false)
        releaseAllInputs()
        try { ds?.close() } catch (_: Exception) {}
        try { client?.close() } catch (_: Exception) {}
        finish()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        // 锁鼠状态下按系统返回键：先解锁指针捕获，不直接退出会话
        if (deskView.pointerCaptured) {
            deskView.setPointerCaptureEnabled(false)
            return
        }
        if (System.currentTimeMillis() - backAt > 2000) {
            backAt = System.currentTimeMillis()
            Toast.makeText(this, "再按一次返回键断开", Toast.LENGTH_SHORT).show()
        } else {
            disconnect()
        }
    }

    override fun onDestroy() {
        try { inputManager?.unregisterInputDeviceListener(inputDeviceListener) } catch (_: Exception) {}
        mainHandler.removeCallbacksAndMessages(null)
        try { ds?.close() } catch (_: Exception) {}
        try { client?.close() } catch (_: Exception) {}
        super.onDestroy()
    }
}
