package com.orbitssh.core.terminal

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.text.InputType
import android.util.TypedValue
import android.view.GestureDetector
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

class OrbitTerminalView(context: Context) : View(context) {

    var onFontSizeDelta: ((Int) -> Unit)? = null
    var onCtrlConsumed: (() -> Unit)? = null
    var onAltConsumed: (() -> Unit)? = null
    var onWordLongPressed: ((String) -> Unit)? = null

    private var controller: OrbitTerminalController? = null
    private var themeId: TerminalThemeId = TerminalThemeId.MIDNIGHT
    private var fontSizeSp: Int = 13
    private var renderer: TerminalRenderer = buildRenderer(fontSizeSp)

    private var topRow: Int = 0
    private var scrollRemainderPx: Float = 0f
    private var cursorVisible: Boolean = true
    private var isScaling: Boolean = false

    // Active IME pre-edit composition (e.g., Chinese Pinyin / Japanese Romaji)
    private var composingText: String = ""
    private val composingBgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xEE181C25.toInt()
        style = Paint.Style.FILL
    }
    private val composingStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF38BDFF.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 2f
    }
    private val composingTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFEDF2F7.toInt()
        typeface = Typeface.MONOSPACE
        isUnderlineText = true
    }
    private val composingRect = RectF()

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

    private val gestureDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onDown(e: MotionEvent): Boolean {
                scrollRemainderPx = 0f
                return true
            }

            override fun onSingleTapUp(e: MotionEvent): Boolean {
                requestSoftKeyboard()
                return true
            }

            override fun onScroll(
                e1: MotionEvent?,
                e2: MotionEvent,
                distanceX: Float,
                distanceY: Float,
            ): Boolean {
                if (isScaling) return true
                val lineHeight = renderer.fontLineSpacing.coerceAtLeast(1).toFloat()
                scrollRemainderPx += distanceY
                val rowDelta = (scrollRemainderPx / lineHeight).toInt()
                if (rowDelta != 0) {
                    scrollRemainderPx -= rowDelta * lineHeight
                    topRow += rowDelta
                    clampTopRow()
                    invalidate()
                }
                return true
            }

            override fun onLongPress(e: MotionEvent) {
                val ctrl = controller ?: return
                val cellW = renderer.fontWidth.coerceAtLeast(1f)
                val cellH = renderer.fontLineSpacing.coerceAtLeast(1)
                val col = (e.x / cellW).toInt().coerceIn(0, ctrl.cols - 1)
                val row = ((e.y / cellH).toInt() + topRow).coerceAtMost(ctrl.rows - 1)
                val word = ctrl.getWordAt(col, row).trim()
                if (word.isNotEmpty()) {
                    onWordLongPressed?.invoke(word)
                }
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
        updateComposingPaintSize(fontSizeSp)
    }

    fun bindController(newController: OrbitTerminalController) {
        if (controller === newController) return
        controller?.attachInvalidator(null)
        controller = newController
        topRow = 0
        composingText = ""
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
            updateComposingPaintSize(clamped)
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
        var cursorCol = 0
        var cursorRow = 0
        ctrl.withEmulator { emu ->
            val maxScroll = -emu.screen.activeTranscriptRows
            if (topRow < maxScroll) topRow = maxScroll
            if (topRow > 0) topRow = 0
            renderer.render(emu, canvas, topRow, -1, -1, -1, -1)
            cursorCol = emu.cursorCol
            cursorRow = emu.cursorRow
        }

        // Draw CJK IME pre-edit overlay at the active cursor position when composing
        val preEdit = composingText
        if (preEdit.isNotEmpty() && topRow == 0) {
            val cellW = renderer.fontWidth.coerceAtLeast(1f)
            val cellH = renderer.fontLineSpacing.coerceAtLeast(1).toFloat()
            val textWidth = composingTextPaint.measureText(preEdit)
            val padX = 8f
            val x = (cursorCol * cellW).coerceIn(0f, (width - textWidth - padX * 2).coerceAtLeast(0f))
            val y = (cursorRow * cellH).coerceIn(0f, (height - cellH).coerceAtLeast(0f))
            composingRect.set(x, y, x + textWidth + padX * 2, y + cellH + 4f)
            canvas.drawRoundRect(composingRect, 6f, 6f, composingBgPaint)
            canvas.drawRoundRect(composingRect, 6f, 6f, composingStrokePaint)
            val baseline = y + cellH - composingTextPaint.descent()
            canvas.drawText(preEdit, x + padX, baseline, composingTextPaint)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        scaleDetector.onTouchEvent(event)
        if (!isScaling) {
            gestureDetector.onTouchEvent(event)
        }
        return true
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        // Allow CJK IME composition (Pinyin/Romaji/Hangul) while disabling English spellcheck mangling
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN or EditorInfo.IME_ACTION_NONE

        return object : BaseInputConnection(this, false) {
            override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
                composingText = text?.toString().orEmpty()
                invalidate()
                return true
            }

            override fun finishComposingText(): Boolean {
                val pending = composingText
                if (pending.isNotEmpty()) {
                    composingText = ""
                    sendTextWithStickyModifiers(pending)
                    topRow = 0
                    invalidate()
                }
                return true
            }

            override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
                composingText = ""
                val str = text?.toString().orEmpty()
                if (str.isNotEmpty()) {
                    sendTextWithStickyModifiers(str)
                    topRow = 0
                }
                invalidate()
                return true
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                if (composingText.isNotEmpty()) {
                    val keep = (composingText.length - beforeLength.coerceAtLeast(0)).coerceAtLeast(0)
                    composingText = composingText.substring(0, keep)
                    invalidate()
                    return true
                }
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
        if (composingText.isNotEmpty() && event.keyCode == KeyEvent.KEYCODE_DEL) {
            composingText = composingText.dropLast(1)
            invalidate()
            return true
        }
        if (composingText.isNotEmpty() && event.keyCode == KeyEvent.KEYCODE_ENTER) {
            val pending = composingText
            composingText = ""
            sendTextWithStickyModifiers(pending)
            invalidate()
            return true
        }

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

    private fun updateComposingPaintSize(sizeSp: Int) {
        composingTextPaint.textSize = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_SP,
            sizeSp.toFloat(),
            resources.displayMetrics,
        )
    }

    companion object {
        private const val CURSOR_BLINK_MS = 530L
    }
}
