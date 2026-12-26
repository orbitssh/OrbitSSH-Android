package com.orbitssh.core.terminal

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.orbitssh.core.model.TerminalThemeId

data class TerminalBarLabels(
    val esc: String = "Esc",
    val tab: String = "Tab",
    val ctrl: String = "Ctrl",
    val alt: String = "Alt",
    val copy: String = "Copy",
    val paste: String = "Paste",
    val snippets: String = "Snippets",
    val symbols: String = "Keys",
    val pasteTitle: String = "Confirm Multi-line Paste?",
    val pasteDesc: String = "This text contains line breaks that may execute immediately.",
    val pasteConfirm: String = "Paste Anyway",
    val cancel: String = "Cancel",
    val pasteInvalid: String = "Only plain text up to 8 KiB without control characters is allowed.",
    val copiedToast: String = "Copied terminal text",
)

private val BarBg = Color(0xFF151A24)
private val KeyBg = Color(0xFF22272F)
private val BorderColor = Color(0xFF242B38)
private val TextFg = Color(0xFFEDF2F7)
private val TextMuted = Color(0xFFABB0BA)
private val Accent = Color(0xFF38BDFF)
private val OnAccent = Color(0xFF07141E)

@Composable
fun OrbitTerminalSurface(
    controller: OrbitTerminalController,
    theme: TerminalThemeId,
    fontSizeSp: Int,
    labels: TerminalBarLabels = TerminalBarLabels(),
    onFontSizeDelta: (Int) -> Unit,
    onOpenSnippets: () -> Unit,
    onBannerMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val clipboard = remember(context) { context.getSystemService(ClipboardManager::class.java) }
    var ctrlArmed by remember(controller) { mutableStateOf(controller.isCtrlArmed()) }
    var altArmed by remember(controller) { mutableStateOf(controller.isAltArmed()) }
    var showSymbolsRow by remember { mutableStateOf(false) }
    var pendingPasteText by remember { mutableStateOf<String?>(null) }

    val copyToClipboard: (String) -> Unit = { text ->
        if (text.isNotEmpty() && clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("OrbitSSH", text))
            onBannerMessage(labels.copiedToast)
        }
    }

    Column(modifier = modifier.fillMaxWidth()) {
        // Compact font, copy & theme utility row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(BarBg)
                .padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "${theme.displayName} · ${controller.cols}×${controller.rows}",
                color = TextMuted,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                MiniKeyChip(
                    text = labels.copy,
                    onClick = { copyToClipboard(controller.getTranscriptSnapshot()) },
                )
                MiniKeyChip(text = "A-", onClick = { onFontSizeDelta(-1) })
                Text(
                    text = "${fontSizeSp}sp",
                    color = TextMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                )
                MiniKeyChip(text = "A+", onClick = { onFontSizeDelta(1) })
            }
        }

        // Native Termux Canvas Terminal View (NO WebView)
        AndroidView(
            factory = { ctx ->
                OrbitTerminalView(ctx).apply {
                    this.onFontSizeDelta = onFontSizeDelta
                    this.onCtrlConsumed = { ctrlArmed = false }
                    this.onAltConsumed = { altArmed = false }
                    this.onWordLongPressed = copyToClipboard
                    setAppearance(theme, fontSizeSp)
                    bindController(controller)
                }
            },
            update = { view ->
                view.onFontSizeDelta = onFontSizeDelta
                view.onCtrlConsumed = { ctrlArmed = false }
                view.onAltConsumed = { altArmed = false }
                view.onWordLongPressed = copyToClipboard
                view.setAppearance(theme, fontSizeSp)
                view.bindController(controller)
            },
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
        )

        HorizontalDivider(color = BorderColor)

        // Collapsible programming symbols row
        if (showSymbolsRow) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(BarBg)
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 8.dp, vertical = 5.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf("|", "/", "-", "_", "~", ":", ";", ">", "<", "&", "$", "\"", "'", "`", "\\", "{", "}", "[", "]")
                    .forEach { sym ->
                        ExtraKeyButton(
                            label = sym,
                            active = false,
                            onClick = {
                                controller.sendModifiedText(sym)
                                ctrlArmed = controller.isCtrlArmed()
                                altArmed = controller.isAltArmed()
                            },
                        )
                    }
            }
            HorizontalDivider(color = BorderColor)
        }

        // Row 1: Primary modifiers + arrows
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(BarBg)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp, vertical = 5.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ExtraKeyButton(labels.esc, active = false) { controller.sendRawText("\u001B") }
            ExtraKeyButton(labels.tab, active = false) { controller.sendRawText("\t") }
            ExtraKeyButton(labels.ctrl, active = ctrlArmed) {
                ctrlArmed = !ctrlArmed
                controller.setCtrlArmed(ctrlArmed)
            }
            ExtraKeyButton(labels.alt, active = altArmed) {
                altArmed = !altArmed
                controller.setAltArmed(altArmed)
            }
            ExtraKeyButton("←", active = false) { controller.sendRawText("\u001B[D") }
            ExtraKeyButton("↓", active = false) { controller.sendRawText("\u001B[B") }
            ExtraKeyButton("↑", active = false) { controller.sendRawText("\u001B[A") }
            ExtraKeyButton("→", active = false) { controller.sendRawText("\u001B[C") }
        }

        // Row 2: Quick terminal actions
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(BarBg)
                .horizontalScroll(rememberScrollState())
                .padding(start = 8.dp, end = 8.dp, bottom = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ExtraKeyButton("^C", active = false) { controller.sendRawText("\u0003") }
            ExtraKeyButton("^D", active = false) { controller.sendRawText("\u0004") }
            ExtraKeyButton("^L", active = false) { controller.sendRawText("\u000C") }
            ExtraKeyButton(labels.symbols, active = showSymbolsRow) {
                showSymbolsRow = !showSymbolsRow
            }
            ExtraKeyButton(labels.paste, active = false) {
                val clip = clipboard?.primaryClip
                    ?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)
                    ?.coerceToText(context)
                    ?.toString()
                    .orEmpty()
                if (clip.isEmpty()) return@ExtraKeyButton
                if (!PasteSafety.isAllowedPlainText(clip)) {
                    onBannerMessage(labels.pasteInvalid)
                } else if (PasteSafety.requiresConfirmation(clip)) {
                    pendingPasteText = clip
                } else {
                    controller.pasteText(clip)
                }
            }
            ExtraKeyButton(labels.snippets, active = false, onClick = onOpenSnippets)
            Spacer(Modifier.padding(end = 2.dp))
        }
    }

    val toConfirm = pendingPasteText
    if (toConfirm != null) {
        AlertDialog(
            onDismissRequest = { pendingPasteText = null },
            containerColor = Color(0xFF181C25),
            title = {
                Text(labels.pasteTitle, color = Color(0xFFD29922), fontWeight = FontWeight.SemiBold)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(labels.pasteDesc, color = TextMuted, fontSize = 12.sp)
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = Color(0xFF121721),
                        border = BorderStroke(1.dp, BorderColor),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = toConfirm.take(400),
                            color = TextFg,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 8,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        controller.pasteText(toConfirm)
                        pendingPasteText = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = OnAccent),
                ) {
                    Text(labels.pasteConfirm)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPasteText = null }) {
                    Text(labels.cancel, color = TextMuted)
                }
            },
        )
    }
}

@Composable
private fun ExtraKeyButton(
    label: String,
    active: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(8.dp),
        color = if (active) Accent else KeyBg,
        border = BorderStroke(1.dp, if (active) Accent else BorderColor),
    ) {
        Text(
            text = label,
            color = if (active) OnAccent else TextFg,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 7.dp),
        )
    }
}

@Composable
private fun MiniKeyChip(
    text: String,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(6.dp),
        color = KeyBg,
    ) {
        Text(
            text = text,
            color = TextFg,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}
