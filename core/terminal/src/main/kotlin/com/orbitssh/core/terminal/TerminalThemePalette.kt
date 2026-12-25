package com.orbitssh.core.terminal

import com.orbitssh.core.model.TerminalThemeId

data class TerminalPaletteColors(
    val background: Int,
    val foreground: Int,
    val cursor: Int,
    val ansi: IntArray,
)

object TerminalThemePalettes {
    fun forTheme(theme: TerminalThemeId): TerminalPaletteColors = when (theme) {
        TerminalThemeId.MIDNIGHT -> TerminalPaletteColors(
            background = 0xFF141822.toInt(),
            foreground = 0xFFC9D1D9.toInt(),
            cursor = 0xFF58A6FF.toInt(),
            ansi = intArrayOf(
                0xFF141822.toInt(), 0xFFF85149.toInt(), 0xFF3FB950.toInt(), 0xFFD29922.toInt(),
                0xFF58A6FF.toInt(), 0xFFBC8CFF.toInt(), 0xFF56D4DD.toInt(), 0xFFC9D1D9.toInt(),
                0xFF8B949E.toInt(), 0xFFFF7B72.toInt(), 0xFF56D364.toInt(), 0xFFE3B341.toInt(),
                0xFF79C0FF.toInt(), 0xFFD2A8FF.toInt(), 0xFF76E3EA.toInt(), 0xFFF0F6FC.toInt(),
            ),
        )
        TerminalThemeId.NORD -> TerminalPaletteColors(
            background = 0xFF2E3440.toInt(),
            foreground = 0xFFD8DEE9.toInt(),
            cursor = 0xFF88C0D0.toInt(),
            ansi = intArrayOf(
                0xFF3B4252.toInt(), 0xFFBF616A.toInt(), 0xFFA3BE8C.toInt(), 0xFFEBCB8B.toInt(),
                0xFF81A1C1.toInt(), 0xFFB48EAD.toInt(), 0xFF88C0D0.toInt(), 0xFFE5E9F0.toInt(),
                0xFF4C566A.toInt(), 0xFFBF616A.toInt(), 0xFFA3BE8C.toInt(), 0xFFEBCB8B.toInt(),
                0xFF81A1C1.toInt(), 0xFFB48EAD.toInt(), 0xFF8FBCBB.toInt(), 0xFFECEFF4.toInt(),
            ),
        )
        TerminalThemeId.SOLARIZED -> TerminalPaletteColors(
            background = 0xFF002B36.toInt(),
            foreground = 0xFF93A1A1.toInt(),
            cursor = 0xFF268BD2.toInt(),
            ansi = intArrayOf(
                0xFF073642.toInt(), 0xFFDC322F.toInt(), 0xFF859900.toInt(), 0xFFB58900.toInt(),
                0xFF268BD2.toInt(), 0xFFD33682.toInt(), 0xFF2AA198.toInt(), 0xFFEEE8D5.toInt(),
                0xFF002B36.toInt(), 0xFFCB4B16.toInt(), 0xFF586E75.toInt(), 0xFF657B83.toInt(),
                0xFF839496.toInt(), 0xFF6C71C4.toInt(), 0xFF93A1A1.toInt(), 0xFFFDF6E3.toInt(),
            ),
        )
    }
}
