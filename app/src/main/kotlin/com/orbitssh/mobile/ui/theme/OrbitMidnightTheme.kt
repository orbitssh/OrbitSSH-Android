package com.orbitssh.mobile.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object OrbitMidnight {
    val Canvas = Color(0xFF121721)
    val Panel = Color(0xFF181C25)
    val NavBar = Color(0xFF151A24)
    val Control = Color(0xFF22272F)
    val Border = Color(0xFF242B38)
    val Foreground = Color(0xFFEDF2F7)
    val Muted = Color(0xFFABB0BA)
    val Primary = Color(0xFF38BDFF)
    val OnPrimary = Color(0xFF07141E)
    val TerminalCanvas = Color(0xFF141822)
    val Success = Color(0xFF3FB950)
    val Warning = Color(0xFFD29922)
    val Danger = Color(0xFFF85149)
}

private val MidnightScheme = darkColorScheme(
    primary = OrbitMidnight.Primary,
    onPrimary = OrbitMidnight.OnPrimary,
    background = OrbitMidnight.Canvas,
    onBackground = OrbitMidnight.Foreground,
    surface = OrbitMidnight.Panel,
    onSurface = OrbitMidnight.Foreground,
    surfaceVariant = OrbitMidnight.Control,
    onSurfaceVariant = OrbitMidnight.Muted,
    outline = OrbitMidnight.Border,
    error = OrbitMidnight.Danger,
)

@Composable
fun OrbitMidnightTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = MidnightScheme,
        typography = Typography(),
        content = content,
    )
}
