package com.orbitssh.core.terminal

import com.orbitssh.core.model.TerminalThemeId
import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalOutput
import com.termux.terminal.TerminalSession
import com.termux.terminal.TerminalSessionClient
import com.termux.terminal.TextStyle
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Owns a Termux [TerminalEmulator] detached from local `forkpty` so raw SSH bytes
 * received from the Rust core can be rendered natively onto Canvas by [OrbitTerminalView].
 */
class OrbitTerminalController(
    initialCols: Int = 80,
    initialRows: Int = 24,
    initialTheme: TerminalThemeId = TerminalThemeId.MIDNIGHT,
    onSendBytes: (ByteArray) -> Unit,
    onResizePty: (cols: Int, rows: Int) -> Unit,
    private val onTitleChangedCallback: (String) -> Unit = {},
    private val onCopyCallback: (String) -> Unit = {},
    private val onPasteRequestedCallback: () -> Unit = {},
) {
    private val lock = Any()
    private val closed = AtomicBoolean(false)
    private val sendBytesRef = AtomicReference(onSendBytes)
    private val resizePtyRef = AtomicReference(onResizePty)
    private val onInvalidateRef = AtomicReference<(() -> Unit)?>(null)
    private val ctrlArmedRef = AtomicBoolean(false)
    private val altArmedRef = AtomicBoolean(false)

    @Volatile
    var currentTheme: TerminalThemeId = initialTheme
        private set

    @Volatile
    var cols: Int = initialCols.coerceAtLeast(2)
        private set

    @Volatile
    var rows: Int = initialRows.coerceAtLeast(2)
        private set

    private val outputBridge = object : TerminalOutput() {
        override fun write(data: ByteArray, offset: Int, count: Int) {
            if (closed.get() || count <= 0) return
            val slice = data.copyOfRange(offset, offset + count)
            sendBytesRef.get().invoke(slice)
        }

        override fun titleChanged(oldTitle: String?, newTitle: String?) {
            onTitleChangedCallback(newTitle.orEmpty())
        }

        override fun onCopyTextToClipboard(text: String?) {
            if (!text.isNullOrEmpty()) onCopyCallback(text)
        }

        override fun onPasteTextFromClipboard() {
            onPasteRequestedCallback()
        }

        override fun onBell() = Unit

        override fun onColorsChanged() {
            requestInvalidate()
        }
    }

    private val sessionClient = object : TerminalSessionClient {
        override fun onTextChanged(changedSession: TerminalSession?) = requestInvalidate()
        override fun onTitleChanged(changedSession: TerminalSession?) {
            onTitleChangedCallback(emulator.title.orEmpty())
        }

        override fun onSessionFinished(finishedSession: TerminalSession?) = Unit
        override fun onCopyTextToClipboard(session: TerminalSession?, text: String?) {
            if (!text.isNullOrEmpty()) onCopyCallback(text)
        }

        override fun onPasteTextFromClipboard(session: TerminalSession?) = onPasteRequestedCallback()
        override fun onBell(session: TerminalSession?) = Unit
        override fun onColorsChanged(session: TerminalSession?) = requestInvalidate()
        override fun onTerminalCursorStateChange(state: Boolean) = requestInvalidate()
        override fun getTerminalCursorStyle(): Int = TerminalEmulator.TERMINAL_CURSOR_STYLE_BLOCK
        override fun logError(tag: String?, message: String?) = Unit
        override fun logWarn(tag: String?, message: String?) = Unit
        override fun logInfo(tag: String?, message: String?) = Unit
        override fun logDebug(tag: String?, message: String?) = Unit
        override fun logVerbose(tag: String?, message: String?) = Unit
        override fun logStackTraceWithMessage(tag: String?, message: String?, e: Exception?) = Unit
        override fun logStackTrace(tag: String?, e: Exception?) = Unit
    }

    val emulator: TerminalEmulator = TerminalEmulator(
        outputBridge,
        cols,
        rows,
        10,
        20,
        DEFAULT_TRANSCRIPT_ROWS,
        sessionClient,
    ).apply {
        setCursorBlinkingEnabled(true)
        setCursorBlinkState(true)
        applyPaletteLocked(this, initialTheme)
    }

    fun attachInvalidator(invalidator: (() -> Unit)?) {
        onInvalidateRef.set(invalidator)
    }

    fun appendOutput(data: ByteArray) {
        if (data.isEmpty() || closed.get()) return
        synchronized(lock) {
            emulator.append(data, data.size)
        }
        requestInvalidate()
    }

    fun <T> withEmulator(block: (TerminalEmulator) -> T): T = synchronized(lock) {
        block(emulator)
    }

    fun getTranscriptSnapshot(): String = synchronized(lock) {
        emulator.screen.transcriptTextWithoutJoinedLines.trimEnd()
    }

    fun getWordAt(col: Int, row: Int): String = synchronized(lock) {
        runCatching { emulator.screen.getWordAtLocation(col, row).orEmpty() }.getOrDefault("")
    }

    fun resize(newCols: Int, newRows: Int, cellWidthPx: Int, cellHeightPx: Int) {
        val clampedCols = newCols.coerceIn(2, 500)
        val clampedRows = newRows.coerceIn(2, 300)
        val changed: Boolean
        synchronized(lock) {
            changed = clampedCols != cols || clampedRows != rows
            cols = clampedCols
            rows = clampedRows
            emulator.resize(clampedCols, clampedRows, cellWidthPx.coerceAtLeast(1), cellHeightPx.coerceAtLeast(1))
        }
        if (changed && !closed.get()) {
            resizePtyRef.get().invoke(clampedCols, clampedRows)
        }
        requestInvalidate()
    }

    fun applyTheme(theme: TerminalThemeId) {
        currentTheme = theme
        synchronized(lock) {
            applyPaletteLocked(emulator, theme)
        }
        requestInvalidate()
    }

    fun setCtrlArmed(armed: Boolean) {
        ctrlArmedRef.set(armed)
    }

    fun isCtrlArmed(): Boolean = ctrlArmedRef.get()

    fun setAltArmed(armed: Boolean) {
        altArmedRef.set(armed)
    }

    fun isAltArmed(): Boolean = altArmedRef.get()

    fun sendRawText(text: String) {
        if (closed.get() || text.isEmpty()) return
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        sendBytesRef.get().invoke(bytes)
    }

    fun sendModifiedText(text: String) {
        if (closed.get() || text.isEmpty()) return
        val useCtrl = ctrlArmedRef.getAndSet(false)
        val useAlt = altArmedRef.getAndSet(false)
        if (!useCtrl && !useAlt) {
            sendRawText(text)
            return
        }
        val out = StringBuilder()
        text.forEach { ch ->
            val mapped = if (useCtrl && ch.code in 0x40..0x7E) {
                (ch.uppercaseChar().code and 0x1F).toChar()
            } else {
                ch
            }
            if (useAlt) out.append('\u001B')
            out.append(mapped)
        }
        sendRawText(out.toString())
    }

    fun pasteText(text: String) {
        if (closed.get() || text.isEmpty()) return
        synchronized(lock) {
            emulator.paste(text)
        }
    }

    fun rebindTransport(
        newOnSendBytes: (ByteArray) -> Unit,
        newOnResizePty: (cols: Int, rows: Int) -> Unit,
    ) {
        sendBytesRef.set(newOnSendBytes)
        resizePtyRef.set(newOnResizePty)
        ctrlArmedRef.set(false)
        altArmedRef.set(false)
        closed.set(false)
        requestInvalidate()
    }

    fun markClosed() {
        closed.set(true)
    }

    fun isClosed(): Boolean = closed.get()

    fun requestInvalidate() {
        onInvalidateRef.get()?.invoke()
    }

    private fun applyPaletteLocked(emu: TerminalEmulator, theme: TerminalThemeId) {
        val palette = TerminalThemePalettes.forTheme(theme)
        val colors = emu.mColors.mCurrentColors
        for (i in 0 until minOf(16, palette.ansi.size)) {
            colors[i] = palette.ansi[i]
        }
        colors[TextStyle.COLOR_INDEX_FOREGROUND] = palette.foreground
        colors[TextStyle.COLOR_INDEX_BACKGROUND] = palette.background
        colors[TextStyle.COLOR_INDEX_CURSOR] = palette.cursor
    }

    companion object {
        const val DEFAULT_TRANSCRIPT_ROWS = 2000
    }
}
