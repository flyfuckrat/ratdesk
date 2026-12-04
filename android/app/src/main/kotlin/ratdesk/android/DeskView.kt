package ratdesk.android

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Rect
import android.graphics.RectF
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.InputDevice
import android.view.MotionEvent
import android.view.PointerIcon
import android.view.SurfaceHolder
import android.view.SurfaceView
import ratdesk.protocol.DesktopSession

/**
 * 远程画面视图：SurfaceView 渲染 + 平移/缩放 + 触屏手势 + 外接键鼠/触控板/指针捕获 → 远端键鼠。
 *
 * 三种指针输入自动协同：
 *  1) 外接鼠标 / 触控板（蓝牙 / USB-OTG，无需切换，即插即用）
 *     - 非锁鼠（绝对模式）：悬停移动、左/右/中/侧键(X1/X2)、垂直+水平滚轮；
 *       自动隐藏自绘虚拟光标，改由 Android 原生硬件光标 + 远端光标形状同步显示（无双光标）。
 *     - 锁鼠（指针捕获，Android 8.0+ requestPointerCapture）：捕获原始相对位移（含历史采样点
 *       与亚像素小数累加），支持 FPS/3D 游戏视角、无系统边缘误触、完整侧键；桌面/菜单下按
 *       服务端回传的远端光标位置与可见性绘制光标，3D 游戏隐藏光标时自动消失。
 *  2) MODE_TOUCH 触控模式 —— 手指直接点画面
 *     - 单指点/拖=左键、长按=右键、双指捏合=缩放、双指同向拖=滚轮/平移、三指点=中键
 *  3) MODE_MOUSE 虚拟鼠标模式 —— 手指控制虚拟光标 + 放大镜 + 右侧悬浮键
 *
 * 绝对坐标全部换算成"帧空间"再发给服务端；相对模式发 mr(dx, dy)。
 */
class DeskView(context: Context) : SurfaceView(context), SurfaceHolder.Callback {

    interface Sink {
        fun onMove(x: Int, y: Int)             // mm（帧空间绝对坐标）
        fun onRelMove(dx: Int, dy: Int)        // mr（相对位移，指针捕获用）
        fun onButton(btn: Int, down: Boolean)  // md/mu（1左 2右 3中 4X1 5X2）
        fun onWheel(d: Int)                    // wh（垂直滚轮，>0 向上）
        fun onWheelH(d: Int)                   // whh（水平滚轮，>0 向右）
    }

    enum class Mode { TOUCH, MOUSE }

    var sink: Sink? = null
    var session: DesktopSession? = null

    /** 最新帧快照（SessionActivity 在 onFrame 里设置）。 */
    @Volatile private var snap: DesktopSession.Snapshot? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    // ---- 变换（view 像素 ←→ 帧像素） ----
    private var viewW = 0
    private var viewH = 0
    private var baseScale = 1f      // 适配屏幕的比例
    private var zoom = 1f           // 用户缩放倍数（1 = 铺满）
    private var panX = 0f
    private var panY = 0f
    private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
    private var bitmap: Bitmap? = null
    private var bitmapW = 0
    private var bitmapH = 0
    @Volatile private var dirty = true

    private var renderThread: Thread? = null
    @Volatile private var surfaceReady = false

    // ---- 触控模式 / 虚拟鼠标 / 单指滑屏滚轮 ----
    var mode: Mode = Mode.MOUSE
        set(value) {
            field = value
            if (value == Mode.MOUSE) initCursor()
            hideMagnifier()
            invalidateOverlays()
            wakeRender()
        }
    /** 鼠标模式下开启“滑滚”开关后，单指滑动也直接模拟滚轮（不移动光标）。 */
    var scrollMode: Boolean = false

    /** 虚拟光标在"帧空间"的位置 */
    private var curFx = 0f
    private var curFy = 0f
    private var cursorInit = false
    private var showMagnifier = false

    // ---- 外接鼠标 & 指针捕获状态 ----
    @Volatile var externalMouseActive = false
        private set
    @Volatile var pointerCaptured = false
        private set
    @Volatile private var wantPointerCapture = false
    @Volatile var lastRightClickAt = 0L
        private set
    @Volatile private var remoteCurFx = 0f
    @Volatile private var remoteCurFy = 0f
    @Volatile private var remoteCurKnown = false
    @Volatile private var remoteCurVisible = true

    private var pressedMouseButtons = 0
    private var fallbackLeftDown = false
    private var extVScrollAccum = 0f
    private var extHScrollAccum = 0f
    private var relRemX = 0f
    private var relRemY = 0f
    private var tpLastX = 0f
    private var tpLastY = 0f
    private var tpLastValid = false

    /** 鼠标模式下的悬浮按键及外设状态回调 */
    var onMouseButton: ((btn: Int, down: Boolean) -> Unit)? = null
    var onModeToggle: (() -> Unit)? = null
    var onExternalMouseChanged: ((active: Boolean) -> Unit)? = null
    var onPointerCaptureChanged: ((captured: Boolean) -> Unit)? = null
    var onTopEdgeHover: (() -> Unit)? = null

    init {
        holder.addCallback(this)
        setZOrderOnTop(false)
        isFocusable = true
        isFocusableInTouchMode = true
        pointerIcon = PointerIcon.getSystemIcon(context, PointerIcon.TYPE_ARROW)
    }

    fun setSnapshot(s: DesktopSession.Snapshot, src: DesktopSession) {
        snap = s
        session = src          // 第一帧就带上会话引用，渲染时能用它的帧锁
        wakeRender()
    }

    fun requestRender() {
        wakeRender()
    }

    /** 同步远端光标形状到 Android 系统硬件光标（外接鼠标非锁鼠模式零延迟显示）。 */
    fun setRemoteCursorShape(shape: String) {
        val iconType = when (shape) {
            "ibeam" -> PointerIcon.TYPE_TEXT
            "wait", "appstarting" -> PointerIcon.TYPE_WAIT
            "cross" -> PointerIcon.TYPE_CROSSHAIR
            "hand" -> PointerIcon.TYPE_HAND
            "sizewe" -> PointerIcon.TYPE_HORIZONTAL_DOUBLE_ARROW
            "sizens" -> PointerIcon.TYPE_VERTICAL_DOUBLE_ARROW
            "sizenwse" -> PointerIcon.TYPE_TOP_LEFT_DIAGONAL_DOUBLE_ARROW
            "sizenesw" -> PointerIcon.TYPE_TOP_RIGHT_DIAGONAL_DOUBLE_ARROW
            "sizeall" -> PointerIcon.TYPE_ALL_SCROLL
            "no" -> PointerIcon.TYPE_NO_DROP
            "help" -> PointerIcon.TYPE_HELP
            else -> PointerIcon.TYPE_ARROW
        }
        mainHandler.post {
            pointerIcon = PointerIcon.getSystemIcon(context, iconType)
        }
    }

    /** 服务端回传的远端光标位置与可见性（供指针捕获/相对鼠标模式在桌面下绘制光标）。 */
    fun updateRemoteCursor(x: Int, y: Int, visible: Boolean) {
        remoteCurFx = x.toFloat()
        remoteCurFy = y.toFloat()
        remoteCurKnown = true
        remoteCurVisible = visible
        if (pointerCaptured) wakeRender()
    }

    /** Android 8.0+ 是否支持指针捕获（相对鼠标模式）。 */
    fun canCapturePointer(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O

    /** 开关指针捕获（锁鼠模式：捕获原始相对位移与全部鼠标按键）。 */
    @SuppressLint("NewApi")
    fun setPointerCaptureEnabled(enable: Boolean): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
        wantPointerCapture = enable
        if (enable) {
            if (!hasFocus()) requestFocus()
            requestPointerCapture()
            // 刚收起软键盘或窗口焦点切换时，补一次 post 确保拿到捕获
            post {
                if (wantPointerCapture && !hasPointerCapture()) {
                    if (!hasFocus()) requestFocus()
                    requestPointerCapture()
                }
            }
        } else {
            releasePointerCapture()
        }
        return true
    }

    @SuppressLint("NewApi")
    override fun onPointerCaptureChange(hasCapture: Boolean) {
        super.onPointerCaptureChange(hasCapture)
        pointerCaptured = hasCapture
        if (!hasCapture) wantPointerCapture = false
        relRemX = 0f
        relRemY = 0f
        tpLastValid = false
        if (hasCapture) {
            markExternalMouse(true)
            hideMagnifier()
        } else {
            releaseAllMouseButtons()
        }
        wakeRender()
        onPointerCaptureChanged?.invoke(hasCapture)
    }

    /** 释放全部已按下的外接鼠标按键（切后台/退出锁鼠时防粘连）。 */
    fun releaseAllMouseButtons() {
        fallbackLeftDown = false
        syncMouseButtons(0)
    }

    private fun markExternalMouse(active: Boolean) {
        if (externalMouseActive == active) return
        externalMouseActive = active
        if (active) hideMagnifier()
        wakeRender()
        mainHandler.post { onExternalMouseChanged?.invoke(active) }
    }

    /** 切换到鼠标模式时，把光标放到画面中央 */
    private fun initCursor() {
        val s = snap ?: return
        if (!cursorInit) {
            curFx = s.w / 2f
            curFy = s.h / 2f
            cursorInit = true
        }
    }

    // ============================ 渲染 ============================

    private var lastDrawnGen = -1          // 上一帧画过的 gen：只画新帧，不空转

    override fun surfaceCreated(holder: SurfaceHolder) {
        surfaceReady = true
        renderThread = Thread {
            var running = true
            while (running && surfaceReady) {
                if (dirty) {
                    dirty = false
                    try {
                        drawOne(holder)
                    } catch (_: Exception) {
                    }
                } else {
                    // 没有新帧：用 wait/notify 挂起，而不是 10ms 轮询（省电、低延迟）
                    synchronized(renderLock) {
                        if (!dirty && surfaceReady) {
                            try {
                                (renderLock as Object).wait(200)
                            } catch (_: InterruptedException) {
                                running = false
                            }
                        }
                    }
                }
            }
        }.also { it.start() }
    }

    /** 有新内容要画：唤醒渲染线程。 */
    fun wakeRender() {
        dirty = true
        synchronized(renderLock) { (renderLock as Object).notifyAll() }
    }

    private val renderLock = Object()

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        viewW = width
        viewH = height
        fitToScreen()
        wakeRender()
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        surfaceReady = false
        wakeRender()
        renderThread?.join(500)
    }

    private fun fitToScreen() {
        val s = snap ?: return
        if (s.w <= 0 || s.h <= 0 || viewW <= 0 || viewH <= 0) return
        baseScale = minOf(viewW.toFloat() / s.w, viewH.toFloat() / s.h)
        if (zoom <= 1.0001f) centerContent()
    }

    private fun centerContent() {
        val s = snap ?: return
        val sc = baseScale * zoom
        panX = (viewW - s.w * sc) / 2f
        panY = (viewH - s.h * sc) / 2f
    }

    private val cursorPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE; style = Paint.Style.STROKE; strokeWidth = 2.5f
    }
    private val cursorFill = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.BLACK; style = Paint.Style.FILL
    }
    private val blackPaint = Paint().apply {
        color = Color.BLACK; style = Paint.Style.FILL
    }
    private val drawMatrix = Matrix()
    private val cursorPath = Path()
    private val magClipPath = Path()
    private val magDstRect = RectF()
    private val magSrcRect = Rect()
    private val magPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xE610151F.toInt(); style = Paint.Style.FILL
    }
    private val magBorder = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF4E7CFF.toInt(); style = Paint.Style.STROKE; strokeWidth = 3f
    }
    private val magBitmapPaint = Paint(Paint.FILTER_BITMAP_FLAG)

    private fun drawOne(holder: SurfaceHolder) {
        val canvas = holder.lockCanvas() ?: return
        try {
            val s = snap
            if (s == null || s.w <= 0 || s.h <= 0 || s.pixels.size < s.w * s.h) {
                canvas.drawColor(Color.BLACK)
                return
            }
            val newFrame = s.gen != lastDrawnGen
            var forceFull = false
            if (bitmap == null || bitmapW != s.w || bitmapH != s.h) {
                bitmap = Bitmap.createBitmap(s.w, s.h, Bitmap.Config.ARGB_8888)
                bitmapW = s.w
                bitmapH = s.h
                forceFull = true
                fitToScreen()
                if (mode == Mode.MOUSE) initCursor()
            }
            if (newFrame || forceFull) {
                // 只上传自上次渲染以来变化过的脏区矩形（光标移动/打字等只需传 <2% 像素）
                val bmp = bitmap!!
                val sess = session
                if (sess != null) {
                    sess.consumeDirtyPixels(forceFull) { px, w, _, x0, y0, rw, rh ->
                        if (w == bmp.width && y0 + rh <= bmp.height) {
                            bmp.setPixels(px, y0 * w + x0, w, x0, y0, rw, rh)
                        }
                    }
                } else {
                    bmp.setPixels(s.pixels, 0, s.w, 0, 0, s.w, s.h)
                }
                lastDrawnGen = s.gen
            }
            val sc = baseScale * zoom
            val dstL = panX
            val dstT = panY
            val dstR = panX + s.w * sc
            val dstB = panY + s.h * sc
            // 只清画面之外的黑边，不再整屏擦黑后再画图（省带宽且无闪烁）
            if (dstT > 0f) canvas.drawRect(0f, 0f, viewW.toFloat(), dstT, blackPaint)
            if (dstB < viewH) canvas.drawRect(0f, dstB, viewW.toFloat(), viewH.toFloat(), blackPaint)
            if (dstL > 0f) canvas.drawRect(0f, maxOf(0f, dstT), dstL, minOf(viewH.toFloat(), dstB), blackPaint)
            if (dstR < viewW) canvas.drawRect(dstR, maxOf(0f, dstT), viewW.toFloat(), minOf(viewH.toFloat(), dstB), blackPaint)

            drawMatrix.reset()
            drawMatrix.postScale(sc, sc)
            drawMatrix.postTranslate(panX, panY)
            canvas.drawBitmap(bitmap!!, drawMatrix, paint)

            // ---- 虚拟光标 + 放大镜 ----
            if (pointerCaptured) {
                // 指针捕获模式：Android 隐藏了本地系统光标；若远端光标可见（桌面/菜单）就按远端坐标画，
                // 3D 游戏隐藏光标时自动不画。
                if (remoteCurVisible && remoteCurKnown) {
                    drawCursor(canvas, panX + remoteCurFx * sc, panY + remoteCurFy * sc)
                }
            } else if (!externalMouseActive && mode == Mode.MOUSE && cursorInit) {
                // 触屏虚拟鼠标模式（外接鼠标活跃时不画，改由 Android 原生 PointerIcon 显示，杜绝双光标）
                val cx = panX + curFx * sc
                val cy = panY + curFy * sc
                drawCursor(canvas, cx, cy)
                if (showMagnifier) drawMagnifier(canvas, cx, cy)
            }
        } finally {
            try { holder.unlockCanvasAndPost(canvas) } catch (_: Exception) {}
        }
    }

    /** 画一个经典箭头光标（黑边白身，任何背景上都看得清）。 */
    private fun drawCursor(canvas: Canvas, x: Float, y: Float) {
        cursorPath.rewind()
        cursorPath.moveTo(x, y)
        cursorPath.lineTo(x, y + 34f)
        cursorPath.lineTo(x + 9f, y + 26f)
        cursorPath.lineTo(x + 15f, y + 38f)
        cursorPath.lineTo(x + 21f, y + 35f)
        cursorPath.lineTo(x + 15f, y + 23f)
        cursorPath.lineTo(x + 26f, y + 23f)
        cursorPath.close()
        canvas.drawPath(cursorPath, cursorFill)
        canvas.drawPath(cursorPath, cursorPaint)
    }

    private val magSize = 200f
    private val magZoom = 2.5f
    private val magCross = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFFF5252.toInt(); strokeWidth = 2f; strokeCap = Paint.Cap.ROUND
    }

    private fun drawMagnifier(canvas: Canvas, cx: Float, cy: Float) {
        val s = snap ?: return
        val bmp = bitmap ?: return
        // 放大镜放在光标右上方，不挡手；贴边时自动收进屏幕
        val left = (cx + 36f).coerceIn(0f, (viewW - magSize).coerceAtLeast(0f))
        val top = (cy - magSize - 36f).coerceIn(0f, (viewH - magSize).coerceAtLeast(0f))
        magDstRect.set(left, top, left + magSize, top + magSize)

        // 取样区：以光标所在帧坐标为中心，半径 = 放大镜半径 / 放大倍数（帧空间）
        val halfW = (magSize / magZoom / 2f).toInt().coerceAtLeast(1)
        val halfH = (magSize / magZoom / 2f).toInt().coerceAtLeast(1)
        val fcx = curFx.toInt().coerceIn(0, s.w - 1)
        val fcy = curFy.toInt().coerceIn(0, s.h - 1)
        val sl = (fcx - halfW).coerceIn(0, (s.w - 2 * halfW).coerceAtLeast(0))
        val st = (fcy - halfH).coerceIn(0, (s.h - 2 * halfH).coerceAtLeast(0))
        magSrcRect.set(sl, st, (sl + 2 * halfW).coerceAtMost(s.w), (st + 2 * halfH).coerceAtMost(s.h))

        canvas.drawOval(magDstRect, magPaint)
        canvas.save()
        magClipPath.rewind()
        magClipPath.addOval(magDstRect, Path.Direction.CW)
        canvas.clipPath(magClipPath)
        canvas.drawBitmap(bmp, magSrcRect, magDstRect, magBitmapPaint)
        canvas.restore()
        canvas.drawOval(magDstRect, magBorder)

        // 十字准星：标出光标的精确落点
        val ccx = magDstRect.centerX()
        val ccy = magDstRect.centerY()
        canvas.drawLine(ccx - 16f, ccy, ccx - 5f, ccy, magCross)
        canvas.drawLine(ccx + 5f, ccy, ccx + 16f, ccy, magCross)
        canvas.drawLine(ccx, ccy - 16f, ccx, ccy - 5f, magCross)
        canvas.drawLine(ccx, ccy + 5f, ccx, ccy + 16f, magCross)
    }

    /** 通知外层（SessionActivity）刷新悬浮按键等叠层。 */
    private fun invalidateOverlays() {
        onModeToggle?.invoke()
    }

    // ============================ 坐标 ============================

    /** view 坐标 → 帧空间坐标（null = 点在画面外）。 */
    fun viewToFrame(vx: Float, vy: Float): IntArray? {
        val s = snap ?: return null
        val sc = baseScale * zoom
        if (sc <= 0f) return null
        val fx = ((vx - panX) / sc).toInt()
        val fy = ((vy - panY) / sc).toInt()
        return if (inFrame(fx, fy, s)) intArrayOf(fx, fy) else null
    }

    /** view 坐标 → 帧空间坐标（钳在画面边缘内，方便外接鼠标贴边点任务栏/关闭按钮）。 */
    private fun viewToFrameClamped(vx: Float, vy: Float): IntArray? {
        val s = snap ?: return null
        if (s.w <= 0 || s.h <= 0) return null
        val sc = baseScale * zoom
        if (sc <= 0f) return null
        val fx = ((vx - panX) / sc).toInt().coerceIn(0, s.w - 1)
        val fy = ((vy - panY) / sc).toInt().coerceIn(0, s.h - 1)
        return intArrayOf(fx, fy)
    }

    private fun inFrame(fx: Int, fy: Int, s: DesktopSession.Snapshot): Boolean =
        fx >= 0 && fy >= 0 && fx < s.w && fy < s.h

    /** 画面在屏幕上的矩形（给外层摆悬浮键时避让）。 */
    fun frameRectOnScreen(): RectF {
        val s = snap ?: return RectF()
        val sc = baseScale * zoom
        return RectF(panX, panY, panX + s.w * sc, panY + s.h * sc)
    }

    // ============================ 外接鼠标 & 指针捕获 ============================

    private fun isExternalMouseEvent(ev: MotionEvent): Boolean {
        if (ev.isFromSource(InputDevice.SOURCE_MOUSE)) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            ev.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)) return true
        return ev.pointerCount > 0 && ev.getToolType(0) == MotionEvent.TOOL_TYPE_MOUSE
    }

    private fun syncMouseButtons(newMask: Int) {
        val masked = newMask and ALL_MOUSE_BUTTONS
        val diff = masked xor pressedMouseButtons
        if (diff == 0) return
        if ((diff and MotionEvent.BUTTON_SECONDARY) != 0) {
            lastRightClickAt = System.currentTimeMillis()
        }
        for ((bit, btn) in MOUSE_BTN_MAP) {
            if ((diff and bit) != 0) {
                val down = (masked and bit) != 0
                log("ext-mouse btn=$btn down=$down")
                sink?.onButton(btn, down)
            }
        }
        pressedMouseButtons = masked
    }

    private fun handleMouseScroll(ev: MotionEvent) {
        val v = ev.getAxisValue(MotionEvent.AXIS_VSCROLL)
        if (v != 0f) {
            if ((v > 0f && extVScrollAccum < 0f) || (v < 0f && extVScrollAccum > 0f)) {
                extVScrollAccum = 0f
            }
            extVScrollAccum += v
            val steps = extVScrollAccum.toInt()
            if (steps != 0) {
                extVScrollAccum -= steps
                sink?.onWheel(steps)
            }
        }
        val h = ev.getAxisValue(MotionEvent.AXIS_HSCROLL)
        if (h != 0f) {
            if ((h > 0f && extHScrollAccum < 0f) || (h < 0f && extHScrollAccum > 0f)) {
                extHScrollAccum = 0f
            }
            extHScrollAccum += h
            val steps = extHScrollAccum.toInt()
            if (steps != 0) {
                extHScrollAccum -= steps
                sink?.onWheelH(steps)
            }
        }
    }

    private fun emitRelativeMove(rawDx: Float, rawDy: Float) {
        relRemX += rawDx
        relRemY += rawDy
        val ix = relRemX.toInt()
        val iy = relRemY.toInt()
        if (ix == 0 && iy == 0) return
        relRemX -= ix
        relRemY -= iy
        sink?.onRelMove(ix, iy)
        val s = snap
        if (s != null && remoteCurVisible) {
            val sc = s.scale.coerceAtLeast(1).toFloat()
            if (!remoteCurKnown) {
                remoteCurFx = s.w / 2f
                remoteCurFy = s.h / 2f
                remoteCurKnown = true
            }
            remoteCurFx = (remoteCurFx + ix / sc).coerceIn(0f, (s.w - 1).toFloat())
            remoteCurFy = (remoteCurFy + iy / sc).coerceIn(0f, (s.h - 1).toFloat())
            wakeRender()
        }
    }

    /** Android 外接鼠标悬停事件（Android 将 SOURCE_CLASS_POINTER 的 HOVER 路由到 onHoverEvent）。 */
    override fun onHoverEvent(ev: MotionEvent): Boolean {
        if (!isExternalMouseEvent(ev)) return super.onHoverEvent(ev)
        markExternalMouse(true)
        when (ev.actionMasked) {
            MotionEvent.ACTION_HOVER_ENTER, MotionEvent.ACTION_HOVER_MOVE -> {
                if (ev.y < 6f * resources.displayMetrics.density) {
                    onTopEdgeHover?.invoke()
                }
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                syncMouseButtons(ev.buttonState)
                return true
            }
            MotionEvent.ACTION_HOVER_EXIT -> return true
        }
        return super.onHoverEvent(ev)
    }

    /** Android 外接鼠标滚轮、右键/中键/侧键按下抬起（ACTION_SCROLL / ACTION_BUTTON_*）。 */
    override fun onGenericMotionEvent(ev: MotionEvent): Boolean {
        if (!isExternalMouseEvent(ev)) return super.onGenericMotionEvent(ev)
        markExternalMouse(true)
        when (ev.actionMasked) {
            MotionEvent.ACTION_HOVER_ENTER, MotionEvent.ACTION_HOVER_MOVE -> {
                if (ev.y < 6f * resources.displayMetrics.density) {
                    onTopEdgeHover?.invoke()
                }
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                syncMouseButtons(ev.buttonState)
                return true
            }
            MotionEvent.ACTION_SCROLL -> {
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                handleMouseScroll(ev)
                return true
            }
            MotionEvent.ACTION_BUTTON_PRESS -> {
                if (!hasFocus()) requestFocus()
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                syncMouseButtons(ev.buttonState or ev.actionButton)
                return true
            }
            MotionEvent.ACTION_BUTTON_RELEASE -> {
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                syncMouseButtons(ev.buttonState and ev.actionButton.inv())
                return true
            }
        }
        return super.onGenericMotionEvent(ev)
    }

    /** 外接鼠标在 onTouchEvent 中产生的按下/拖拽/抬起（确保不走触屏手势、且消费右键防系统返回）。 */
    private fun handleExternalMouseTouch(ev: MotionEvent): Boolean {
        markExternalMouse(true)
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!hasFocus()) requestFocus()
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                if (ev.buttonState == 0) {
                    fallbackLeftDown = true
                    syncMouseButtons(MotionEvent.BUTTON_PRIMARY)
                } else {
                    fallbackLeftDown = false
                    syncMouseButtons(ev.buttonState)
                }
            }
            MotionEvent.ACTION_MOVE -> {
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                val st = if (fallbackLeftDown && ev.buttonState == 0) MotionEvent.BUTTON_PRIMARY else ev.buttonState
                syncMouseButtons(st)
            }
            MotionEvent.ACTION_UP -> {
                viewToFrameClamped(ev.x, ev.y)?.let { sink?.onMove(it[0], it[1]) }
                fallbackLeftDown = false
                syncMouseButtons(ev.buttonState)
            }
            MotionEvent.ACTION_CANCEL -> {
                fallbackLeftDown = false
                syncMouseButtons(0)
            }
        }
        return true
    }

    /** Android 8.0+ 指针捕获回调：接收原始相对鼠标位移（含历史采样点）、按键与滚轮。 */
    @SuppressLint("NewApi")
    override fun onCapturedPointerEvent(ev: MotionEvent): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return super.onCapturedPointerEvent(ev)
        markExternalMouse(true)
        val isTouchpad = ev.isFromSource(InputDevice.SOURCE_TOUCHPAD) &&
            !ev.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)
        when (ev.actionMasked) {
            MotionEvent.ACTION_MOVE, MotionEvent.ACTION_HOVER_MOVE -> {
                if (isTouchpad) {
                    if (tpLastValid) emitRelativeMove(ev.x - tpLastX, ev.y - tpLastY)
                    tpLastX = ev.x
                    tpLastY = ev.y
                    tpLastValid = true
                } else {
                    var dx = 0f
                    var dy = 0f
                    for (h in 0 until ev.historySize) {
                        dx += ev.getHistoricalX(h)
                        dy += ev.getHistoricalY(h)
                    }
                    dx += ev.x
                    dy += ev.y
                    emitRelativeMove(dx, dy)
                }
                syncMouseButtons(ev.buttonState)
                return true
            }
            MotionEvent.ACTION_DOWN -> {
                if (isTouchpad) {
                    tpLastX = ev.x; tpLastY = ev.y; tpLastValid = true
                }
                syncMouseButtons(ev.buttonState)
                return true
            }
            MotionEvent.ACTION_UP -> {
                if (isTouchpad) tpLastValid = false
                syncMouseButtons(ev.buttonState)
                return true
            }
            MotionEvent.ACTION_BUTTON_PRESS -> {
                syncMouseButtons(ev.buttonState or ev.actionButton)
                return true
            }
            MotionEvent.ACTION_BUTTON_RELEASE -> {
                syncMouseButtons(ev.buttonState and ev.actionButton.inv())
                return true
            }
            MotionEvent.ACTION_SCROLL -> {
                handleMouseScroll(ev)
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                tpLastValid = false
                syncMouseButtons(0)
                return true
            }
        }
        return true
    }

    // ============================ 触屏手势 ============================

    private val pointers = HashMap<Int, FloatArray>()     // id -> [x, y]
    private var leftDown = false
    private var dragging = false
    private var oneScrollY = 0f         // 单指滑屏滚轮累计像素
    private var oneScrollX = 0f
    private var longFired = false
    private var downX = 0f
    private var downY = 0f
    private val slop = 18f
    private var twoBaseDist = 0f
    private var twoBaseZoom = 1f
    private var twoLastCX = 0f
    private var twoLastCY = 0f
    private var scrollAccum = 0f
    private var threeDownAt = 0L
    private var middleFired = false
    private var mouseMoved = false     // 鼠标模式：本次手势是否移动过光标
    private var curFxBefore = 0f       // 本次轻点前虚拟光标位置
    private var curFyBefore = 0f

    private val longPress = Runnable {
        if (mode == Mode.TOUCH && !dragging && pointers.size == 1 && !longFired) {
            longFired = true
            performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS)
            viewToFrame(downX, downY)?.let { p ->
                sink?.onMove(p[0], p[1])
                sink?.onButton(2, true)      // 右键按下
                sink?.onButton(2, false)
            }
        }
    }

    override fun onTouchEvent(ev: MotionEvent): Boolean {
        // 外接鼠标 / 触控板走独立直通路径，不混入触屏手势
        if (isExternalMouseEvent(ev)) {
            return handleExternalMouseTouch(ev)
        }
        // 手指触屏操作：自动切回触屏/虚拟光标显示（非锁鼠时）
        if (!pointerCaptured && externalMouseActive) {
            markExternalMouse(false)
        }

        val s0 = snap
        if (s0 != null) {
            log("touch action=0x${Integer.toHexString(ev.actionMasked)} mode=$mode ptrs=${ev.pointerCount} " +
                "xy=(${ev.x.toInt()},${ev.y.toInt()}) view=${viewW}x$viewH frame=${s0.w}x${s0.h} " +
                "scale=${baseScale * zoom} pan=(${panX.toInt()},${panY.toInt()}) " +
                "sink=${sink != null}")
        } else {
            log("touch action=0x${Integer.toHexString(ev.actionMasked)} but NO SNAPSHOT (no frame yet)")
        }
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> {
                val idx = ev.actionIndex
                pointers[ev.getPointerId(idx)] = floatArrayOf(ev.getX(idx), ev.getY(idx))
                val n = pointers.size
                if (n == 1) {
                    dragging = false
                    oneScrollY = 0f
                    oneScrollX = 0f
                    longFired = false
                    mouseMoved = false
                    downX = ev.x
                    downY = ev.y
                    lastX = ev.x
                    lastY = ev.y
                    if (mode == Mode.TOUCH) {
                        mainHandler.postDelayed(longPress, 450)
                        viewToFrame(downX, downY)?.let { p ->
                            log("down -> mm(${p[0]},${p[1]})")
                            sink?.onMove(p[0], p[1])
                        }
                    } else {
                        initCursor()
                        curFxBefore = curFx      // 记录点击前光标位置，供"点哪去哪"判定
                        curFyBefore = curFy
                        if (scrollMode) {
                            viewToFrame(downX, downY)?.let { p -> sink?.onMove(p[0], p[1]) }
                        } else {
                            showMagnifier = true
                            wakeRender()
                        }
                    }
                } else {
                    mainHandler.removeCallbacks(longPress)
                    if (leftDown) { sink?.onButton(1, false); leftDown = false }
                    if (n >= 2) hideMagnifier()
                    if (n == 2) {
                        twoBaseDist = dist(ev, 0, 1)
                        twoBaseZoom = zoom
                        twoLastCX = centerX(ev)
                        twoLastCY = centerY(ev)
                        scrollAccum = 0f
                    }
                    if (n == 3 && !middleFired && System.currentTimeMillis() - threeDownAt > 400) {
                        threeDownAt = System.currentTimeMillis()
                        middleFired = true
                        performHapticFeedback(android.view.HapticFeedbackConstants.VIRTUAL_KEY)
                        if (mode == Mode.TOUCH) {
                            sink?.onButton(3, true)
                            sink?.onButton(3, false)
                        }
                    }
                }
            }

            MotionEvent.ACTION_MOVE -> {
                for (i in 0 until ev.pointerCount) {
                    pointers[ev.getPointerId(i)] = floatArrayOf(ev.getX(i), ev.getY(i))
                }
                when (pointers.size) {
                    1 -> if (mode == Mode.TOUCH) {
                        if (!dragging && dist2(downX, downY, ev.x, ev.y) > slop * slop) {
                            dragging = true
                            mainHandler.removeCallbacks(longPress)
                        }
                        if (dragging) {
                            // 触控模式单指滑动 = 模拟滚轮（上滑页面下滚，下滑页面上滚）
                            val dx = ev.x - lastX
                            val dy = ev.y - lastY
                            emitTouchScroll(dx, dy)
                        }
                    } else if (scrollMode) {
                        // 鼠标模式开启「滑滚」时：单指滑动直接滚屏
                        val dx = ev.x - lastX
                        val dy = ev.y - lastY
                        if (dist2(downX, downY, ev.x, ev.y) > slop * slop) {
                            mouseMoved = true
                            emitTouchScroll(dx, dy)
                        }
                    } else {
                        val dx = ev.x - lastX
                        val dy = ev.y - lastY
                        moveCursorBy(dx, dy)
                        if (dist2(downX, downY, ev.x, ev.y) > slop * slop) mouseMoved = true
                    }
                    2 -> {
                        val d = dist(ev, 0, 1)
                        val cx = centerX(ev)
                        val cy = centerY(ev)
                        if (twoBaseDist > 10 && Math.abs(d - twoBaseDist) > 24) {
                            val midX = (twoLastCX + cx) / 2f
                            val oldScale = baseScale * zoom
                            zoom = (twoBaseZoom * (d / twoBaseDist)).coerceIn(1f, 8f)
                            val newScale = baseScale * zoom
                            panX = midX - (midX - panX) * (newScale / oldScale)
                            panY = midY(midX, cx, cy) - (midY(midX, cx, cy) - panY) * (newScale / oldScale)
                            clampPan()
                            wakeRender()
                        } else {
                            val dx = cx - twoLastCX
                            val dy = cy - twoLastCY
                            if (zoom > 1.05f) {
                                panX += dx
                                panY += dy
                                clampPan()
                                wakeRender()
                            } else {
                                // 自然方向双指滚轮：手指上滑(dy<0)向下滚(-1)，手指下滑(dy>0)向上滚(+1)
                                scrollAccum += dy
                                val step = 44f
                                while (Math.abs(scrollAccum) >= step) {
                                    sink?.onWheel(if (scrollAccum > 0) 1 else -1)
                                    scrollAccum += if (scrollAccum > 0) -step else step
                                }
                            }
                            twoLastCX = cx
                            twoLastCY = cy
                        }
                    }
                }
            }

            MotionEvent.ACTION_POINTER_UP -> {
                pointers.remove(ev.getPointerId(ev.actionIndex))
                if (pointers.isEmpty()) middleFired = false
            }

            MotionEvent.ACTION_UP -> {
                mainHandler.removeCallbacks(longPress)
                if (pointers.size == 1) {
                    if (mode == Mode.TOUCH) {
                        if (!longFired && !dragging) {
                            viewToFrame(ev.x, ev.y)?.let { p ->
                                log("tap -> mm(${p[0]},${p[1]}) + click(1)")
                                sink?.onMove(p[0], p[1])
                                sink?.onButton(1, true)
                                sink?.onButton(1, false)
                            }
                        }
                    } else if (!mouseMoved) {
                        val p = viewToFrame(ev.x, ev.y)
                        if (p == null) {
                            clickAtCursor()
                        } else {
                            val ddx = p[0] - curFxBefore
                            val ddy = p[1] - curFyBefore
                            val near = ddx * ddx + ddy * ddy <= NEAR_CURSOR * NEAR_CURSOR
                            cursorTo(p[0].toFloat(), p[1].toFloat())
                            log(if (near) "tap-near -> click (${p[0]},${p[1]})"
                                else "tap-far -> move+click (${p[0]},${p[1]})")
                            sink?.onMove(p[0], p[1])
                            sink?.onButton(1, true)
                            sink?.onButton(1, false)
                        }
                    }
                }
                if (leftDown) { sink?.onButton(1, false); leftDown = false }
                if (pointers.size <= 1) middleFired = false
                pointers.clear()
                dragging = false
                if (mode == Mode.MOUSE) hideMagnifier()
            }

            MotionEvent.ACTION_CANCEL -> {
                mainHandler.removeCallbacks(longPress)
                if (leftDown) { sink?.onButton(1, false); leftDown = false }
                pointers.clear()
                if (mode == Mode.MOUSE) hideMagnifier()
            }
        }
        lastX = ev.x
        lastY = ev.y
        return true
    }

    private var lastX = 0f
    private var lastY = 0f

    /** 单指滑屏 → 自然方向垂直/水平滚轮（手指上滑=页面下滚，手指下滑=页面上滚）。
     *  步长调大：实测 30px/格 时一次 300ms 滑动会滚 12 格，页面飞得太快。 */
    private fun emitTouchScroll(dx: Float, dy: Float) {
        val stepV = 44f
        val stepH = 64f
        if (Math.abs(dy) >= Math.abs(dx) * 0.7f) {
            oneScrollY += dy
            while (Math.abs(oneScrollY) >= stepV) {
                sink?.onWheel(if (oneScrollY > 0) 1 else -1)
                oneScrollY += if (oneScrollY > 0) -stepV else stepV
            }
        } else {
            oneScrollX += dx
            while (Math.abs(oneScrollX) >= stepH) {
                sink?.onWheelH(if (oneScrollX > 0) -1 else 1)
                oneScrollX += if (oneScrollX > 0) -stepH else stepH
            }
        }
    }

    /** 鼠标模式：按手指位移移动虚拟光标（帧空间），并实时同步到远端。 */
    private fun moveCursorBy(dx: Float, dy: Float) {
        val s = snap ?: return
        initCursor()
        val gain = 1f / (baseScale * zoom).coerceAtLeast(0.01f)
        curFx = (curFx + dx * gain).coerceIn(0f, (s.w - 1).toFloat())
        curFy = (curFy + dy * gain).coerceIn(0f, (s.h - 1).toFloat())
        wakeRender()
        sink?.onMove(curFx.toInt().coerceIn(0, s.w - 1), curFy.toInt().coerceIn(0, s.h - 1))
    }

    /** 鼠标模式：把光标移到指定帧坐标并发送 mm + 单击。 */
    fun clickAtCursor() {
        val s = snap ?: return
        val fx = curFx.toInt().coerceIn(0, s.w - 1)
        val fy = curFy.toInt().coerceIn(0, s.h - 1)
        log("mouse-mode click at cursor -> mm($fx,$fy) + click(1)")
        sink?.onMove(fx, fy)
        sink?.onButton(1, true)
        sink?.onButton(1, false)
    }

    /** 鼠标模式：把光标移到指定帧坐标（不点击）。 */
    fun cursorTo(fx: Float, fy: Float) {
        val s = snap ?: return
        curFx = fx.coerceIn(0f, (s.w - 1).toFloat())
        curFy = fy.coerceIn(0f, (s.h - 1).toFloat())
        cursorInit = true
        wakeRender()
    }

    /** 发送一次 mm，把远端真实光标同步到虚拟光标位置。 */
    fun syncRemoteCursor() {
        val s = snap ?: return
        if (!cursorInit) return
        sink?.onMove(curFx.toInt().coerceIn(0, s.w - 1), curFy.toInt().coerceIn(0, s.h - 1))
    }

    /** 归位：取消缩放、画面居中铺满、光标回中央。 */
    fun zoomReset() {
        zoom = 1f
        centerContent()
        val s = snap ?: return
        curFx = s.w / 2f
        curFy = s.h / 2f
        cursorInit = true
        wakeRender()
    }

    private fun hideMagnifier() {
        if (showMagnifier) {
            showMagnifier = false
            wakeRender()
        }
    }

    private fun midY(x: Float, cx: Float, cy: Float): Float = cy

    private fun dist(ev: MotionEvent, a: Int, b: Int): Float {
        val dx = ev.getX(a) - ev.getX(b)
        val dy = ev.getY(a) - ev.getY(b)
        return Math.sqrt((dx * dx + dy * dy).toDouble()).toFloat()
    }

    private fun centerX(ev: MotionEvent): Float =
        if (ev.pointerCount >= 2) (ev.getX(0) + ev.getX(1)) / 2f else ev.x

    private fun centerY(ev: MotionEvent): Float =
        if (ev.pointerCount >= 2) (ev.getY(0) + ev.getY(1)) / 2f else ev.y

    private fun dist2(x1: Float, y1: Float, x2: Float, y2: Float): Float {
        val dx = x1 - x2
        val dy = y1 - y2
        return dx * dx + dy * dy
    }

    private fun clampPan() {
        val s = snap ?: return
        val sc = baseScale * zoom
        val w = s.w * sc
        val h = s.h * sc
        if (w <= viewW) panX = (viewW - w) / 2f else {
            panX = panX.coerceIn(viewW - w, 0f)
        }
        if (h <= viewH) panY = (viewH - h) / 2f else {
            panY = panY.coerceIn(viewH - h, 0f)
        }
    }

    companion object {
        const val TAG = "RatDeskIn"
        private const val NEAR_CURSOR = 60f   // 帧空间：点得比这更近就沿用光标

        private const val ALL_MOUSE_BUTTONS =
            MotionEvent.BUTTON_PRIMARY or
            MotionEvent.BUTTON_SECONDARY or
            MotionEvent.BUTTON_TERTIARY or
            MotionEvent.BUTTON_BACK or
            MotionEvent.BUTTON_FORWARD

        private val MOUSE_BTN_MAP = arrayOf(
            MotionEvent.BUTTON_PRIMARY to 1,
            MotionEvent.BUTTON_SECONDARY to 2,
            MotionEvent.BUTTON_TERTIARY to 3,
            MotionEvent.BUTTON_BACK to 4,
            MotionEvent.BUTTON_FORWARD to 5,
        )

        var debug = false                // 关闭高频触控日志，减少 UI 线程字符串分配与 logcat 开销
        private fun log(msg: String) {
            if (debug) android.util.Log.d(TAG, msg)
        }
    }
}
