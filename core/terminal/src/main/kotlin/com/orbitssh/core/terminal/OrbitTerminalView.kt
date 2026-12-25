package com.orbitssh.core.terminal

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Typeface
import android.text.InputType
import android.util.TypedValue
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import com.orbitssh.core.model.TerminalThemeId
import com.termux.terminal.KeyHandler
import com.termux.view.TerminalRenderer
import kotlin.math.abs

class OrbitTerminalView(context: Context) : View(context) {

    var onFontSizeDelta: ((Int) -> Unit)? = null
    var onCtrlConsumed: (() -> Unit)? = null
    var onAltConsumed: (() -> Unit)? = null

    private var controller: OrbitTerminalController? = null
    private var themeId: TerminalThemeId = TerminalThemeId.MIDNIGHT
    private var fontSizeSp: Int = 13
    private var renderer: TerminalRenderer = buildRenderer(fontSizeSp)

    private var topRow: Int = 0
    private var lastTouchY: Float = 0f
    private var touchDownX: Float = 0f
    private var touchDownY: Float = 0f
    private var scrollRemainderPx: Float = 0f
    private var cursorVisible: Boolean = true
    private var isScaling: Boolean = false

    private val scaleDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            private var accumulated = 1f

            override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
                isScaling = true
                accumulated = 1f
                return true
            }

            override fun onScale(detector: ScaleGestureDetector): Boolean {
                accumulated *= detector.scaleFactor
                if (accumulated >= 1.12f) {
                    onFontSizeDelta?.invoke(1)
                    accumulated = 1f
                } else if (accumulated <= 0.88f) {
                    onFontSizeDelta?.invoke(-1)
                    accumulated = 1f
                }
                return true
            }

            override fun onScaleEnd(detector: ScaleGestureDetector) {
                isScaling = false
            }
        },
    )

    private val blinkRunnable = object : Runnable {
        override fun run() {
            val ctrl = controller
            if (ctrl != null && !ctrl.isClosed()) {
                cursorVisible = !cursorVisible
                ctrl.withEmulator { it.setCursorBlinkState(cursorVisible) }
                invalidate()
            }
            postDelayed(this, CURSOR_BLINK_MS)
        }
    }

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        isClickable = true
        setBackgroundColor(TerminalThemePalettes.forTheme(themeId).background)
    }

    fun bindController(newController: OrbitTerminalController) {
        if (controller === newController) return
        controller?.attachInvalidator(null)
        controller = newController
        topRow = 0
        newController.attachInvalidator {
            post {
                clampTopRow()
                invalidate()
            }
        }
        newController.applyTheme(themeId)
        updateTerminalSize()
        invalidate()
    }

    fun setAppearance(theme: TerminalThemeId, fontSp: Int) {
        var needsResize = false
        if (themeId != theme) {
            themeId = theme
            setBackgroundColor(TerminalThemePalettes.forTheme(theme).background)
            controller?.applyTheme(theme)
        }
        val clamped = fontSp.coerceIn(10, 22)
        if (fontSizeSp != clamped) {
            fontSizeSp = clamped
            renderer = buildRenderer(clamped)
            needsResize = true
        }
        if (needsResize) {
            updateTerminalSize()
        }
        invalidate()
    }

    fun requestSoftKeyboard() {
        requestFocus()
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.showSoftInput(this, InputMethodManager.SHOW_IMPLICIT)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        controller?.attachInvalidator {
            post {
                clampTopRow()
                invalidate()
            }
        }
        removeCallbacks(blinkRunnable)
        postDelayed(blinkRunnable, CURSOR_BLINK_MS)
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(blinkRunnable)
        controller?.attachInvalidator(null)
        super.onDetachedFromWindow()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        updateTerminalSize()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val palette = TerminalThemePalettes.forTheme(themeId)
        canvas.drawColor(palette.background)
        val ctrl = controller ?: return
        ctrl.withEmulator { emu ->
            val maxScroll = -emu.screen.activeTranscriptRows
            if (topRow < maxScroll) topRow = maxScroll
            if (topRow > 0) topRow = 0
            renderer.render(emu, canvas, topRow, -1, -1, -1, -1)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        scaleDetector.onTouchEvent(event)
        if (isScaling) return true

        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                lastTouchY = event.y
                touchDownX = event.x
                touchDownY = event.y
                scrollRemainderPx = 0f
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                val dy = event.y - lastTouchY
                lastTouchY = event.y
                val lineHeight = renderer.fontLineSpacing.coerceAtLeast(1).toFloat()
                scrollRemainderPx += dy
                val rowDelta = (scrollRemainderPx / lineHeight).toInt()
                if (rowDelta != 0) {
                    scrollRemainderPx -= rowDelta * lineHeight
                    topRow -= rowDelta
                    clampTopRow()
                    invalidate()
                }
                return true
            }
            MotionEvent.ACTION_UP -> {
                val moved = abs(event.x - touchDownX) + abs(event.y - touchDownY)
                if (moved < 18f) {
                    requestSoftKeyboard()
                }
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN or EditorInfo.IME_ACTION_NONE

        return object : BaseInputConnection(this, false) {
            override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
                val str = text?.toString().orEmpty()
                if (str.isNotEmpty()) {
                    sendTextWithStickyModifiers(str)
                    topRow = 0
                }
                return true
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                if (beforeLength > 0) {
                    repeat(beforeLength) {
                        controller?.sendRawText("\u007F")
                    }
                    topRow = 0
                }
                return true
            }

            override fun sendKeyEvent(event: KeyEvent): Boolean {
                if (event.action == KeyEvent.ACTION_DOWN) {
                    return handleKeyDown(event)
                }
                return true
            }
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (handleKeyDown(event)) return true
        return super.onKeyDown(keyCode, event)
    }

    private fun handleKeyDown(event: KeyEvent): Boolean {
        val ctrl = controller ?: return false
        val keyCode = event.keyCode
        val useCtrl = ctrl.isCtrlArmed() || event.isCtrlPressed
        val useAlt = ctrl.isAltArmed() || event.isAltPressed

        var keyMod = 0
        if (useCtrl) keyMod = keyMod or KeyHandler.KEYMOD_CTRL
        if (useAlt) keyMod = keyMod or KeyHandler.KEYMOD_ALT
        if (event.isShiftPressed) keyMod = keyMod or KeyHandler.KEYMOD_SHIFT

        val code = ctrl.withEmulator { emu ->
            KeyHandler.getCode(keyCode, keyMod, emu.isCursorKeysApplicationMode, emu.isKeypadApplicationMode)
        }
        if (code != null) {
            consumeStickyModifiers(ctrl)
            ctrl.sendRawText(code)
            topRow = 0
            return true
        }

        val unicode = event.unicodeChar
        if (unicode != 0) {
            sendTextWithStickyModifiers(String(Character.toChars(unicode)))
            topRow = 0
            return true
        }

        return when (keyCode) {
            KeyEvent.KEYCODE_ENTER -> {
                consumeStickyModifiers(ctrl)
                ctrl.sendRawText("\r")
                topRow = 0
                true
            }
            KeyEvent.KEYCODE_DEL -> {
                consumeStickyModifiers(ctrl)
                ctrl.sendRawText("\u007F")
                topRow = 0
                true
            }
            KeyEvent.KEYCODE_TAB -> {
                consumeStickyModifiers(ctrl)
                ctrl.sendRawText("\t")
                topRow = 0
                true
            }
            KeyEvent.KEYCODE_ESCAPE -> {
                consumeStickyModifiers(ctrl)
                ctrl.sendRawText("\u001B")
                topRow = 0
                true
            }
            else -> false
        }
    }

    private fun sendTextWithStickyModifiers(text: String) {
        val ctrl = controller ?: return
        val hadCtrl = ctrl.isCtrlArmed()
        val hadAlt = ctrl.isAltArmed()
        ctrl.sendModifiedText(text)
        if (hadCtrl) onCtrlConsumed?.invoke()
        if (hadAlt) onAltConsumed?.invoke()
    }

    private fun consumeStickyModifiers(ctrl: OrbitTerminalController) {
        if (ctrl.isCtrlArmed()) {
            ctrl.setCtrlArmed(false)
            onCtrlConsumed?.invoke()
        }
        if (ctrl.isAltArmed()) {
            ctrl.setAltArmed(false)
            onAltConsumed?.invoke()
        }
    }

    private fun clampTopRow() {
        val ctrl = controller ?: return
        ctrl.withEmulator { emu ->
            val maxScroll = -emu.screen.activeTranscriptRows
            if (topRow < maxScroll) topRow = maxScroll
            if (topRow > 0) topRow = 0
        }
    }

    private fun updateTerminalSize() {
        val ctrl = controller ?: return
        if (width <= 0 || height <= 0) return
        val cellW = renderer.fontWidth.coerceAtLeast(1f)
        val cellH = renderer.fontLineSpacing.coerceAtLeast(1)
        val newCols = (width / cellW).toInt().coerceAtLeast(2)
        val newRows = (height / cellH).toInt().coerceAtLeast(2)
        ctrl.resize(newCols, newRows, cellW.toInt().coerceAtLeast(1), cellH)
    }

    private fun buildRenderer(sizeSp: Int): TerminalRenderer {
        val px = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_SP,
            sizeSp.toFloat(),
            resources.displayMetrics,
        ).toInt().coerceAtLeast(10)
        return TerminalRenderer(px, Typeface.MONOSPACE)
    }

    companion object {
        private const val CURSOR_BLINK_MS = 530L
    }
}
