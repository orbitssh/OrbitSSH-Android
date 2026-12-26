package com.orbitssh.mobile.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.terminal.OrbitTerminalSurface
import com.orbitssh.core.terminal.TerminalBarLabels
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.SessionStatus
import kotlinx.coroutines.launch

@Composable
fun SessionsScreen(
    state: OrbitUiState,
    sessions: List<LiveSshSession>,
    onSelectSession: (String) -> Unit,
    onCloseSession: (String) -> Unit,
    onToggleSftpMode: () -> Unit,
    onFontSizeDelta: (Int) -> Unit,
    onOpenSnippets: () -> Unit,
    onGoHosts: () -> Unit,
    onLoadSftp: suspend (sessionId: String, path: String?) -> Unit,
    onReadSftpFile: suspend (sessionId: String, path: String) -> Result<String>,
    onSaveSftpFile: suspend (sessionId: String, path: String, content: String) -> Result<Unit>,
    onCreateSftpDir: suspend (sessionId: String, parentPath: String, name: String) -> Result<Unit>,
    onBannerMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = sessions.firstOrNull { it.id == state.activeSessionId } ?: sessions.firstOrNull()
    val scope = rememberCoroutineScope()

    if (active == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .background(OrbitMidnight.Canvas)
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = stringResource(R.string.no_sessions),
                color = OrbitMidnight.Foreground,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onGoHosts,
                colors = ButtonDefaults.buttonColors(
                    containerColor = OrbitMidnight.Primary,
                    contentColor = OrbitMidnight.OnPrimary,
                ),
            ) {
                Text(stringResource(R.string.go_hosts))
            }
        }
        return
    }

    LaunchedEffect(active.id, state.activeSessionSftpMode) {
        if (state.activeSessionSftpMode && active.sftpEntries.isEmpty() && !active.sftpLoading) {
            onLoadSftp(active.id, active.currentSftpPath)
        }
    }

    val barLabels = TerminalBarLabels(
        esc = stringResource(R.string.key_esc),
        tab = stringResource(R.string.key_tab),
        ctrl = stringResource(R.string.key_ctrl),
        alt = stringResource(R.string.key_alt),
        copy = stringResource(R.string.key_copy),
        paste = stringResource(R.string.key_paste),
        snippets = stringResource(R.string.key_snippets),
        symbols = stringResource(R.string.key_symbols),
        pasteTitle = stringResource(R.string.paste_title),
        pasteDesc = stringResource(R.string.paste_desc),
        pasteConfirm = stringResource(R.string.paste_confirm),
        cancel = stringResource(R.string.cancel),
        pasteInvalid = stringResource(R.string.paste_invalid),
        copiedToast = stringResource(R.string.terminal_copied),
    )

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        // Multi-tab session strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(OrbitMidnight.NavBar)
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                sessions.forEach { session ->
                    val selected = session.id == active.id
                    Surface(
                        onClick = { onSelectSession(session.id) },
                        shape = RoundedCornerShape(8.dp),
                        color = if (selected) OrbitMidnight.Panel else OrbitMidnight.NavBar,
                        border = BorderStroke(
                            1.dp,
                            if (selected) OrbitMidnight.Primary.copy(alpha = 0.55f) else OrbitMidnight.Border,
                        ),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(
                                        when (session.status) {
                                            SessionStatus.CONNECTED -> OrbitMidnight.Success
                                            SessionStatus.CLOSED -> OrbitMidnight.Muted
                                            SessionStatus.ERROR -> OrbitMidnight.Danger
                                        },
                                    ),
                            )
                            Text(
                                text = session.host.name,
                                color = if (selected) OrbitMidnight.Foreground else OrbitMidnight.Muted,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "×",
                                color = OrbitMidnight.Muted,
                                fontSize = 14.sp,
                                modifier = Modifier
                                    .clickable { onCloseSession(session.id) }
                                    .padding(start = 4.dp),
                            )
                        }
                    }
                }
            }

            Surface(
                onClick = onToggleSftpMode,
                shape = RoundedCornerShape(8.dp),
                color = if (state.activeSessionSftpMode) OrbitMidnight.Primary else OrbitMidnight.Control,
            ) {
                Text(
                    text = stringResource(if (state.activeSessionSftpMode) R.string.terminal else R.string.sftp),
                    color = if (state.activeSessionSftpMode) OrbitMidnight.OnPrimary else OrbitMidnight.Foreground,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                )
            }
        }

        HorizontalDivider(color = OrbitMidnight.Border)

        if (!state.activeSessionSftpMode) {
            OrbitTerminalSurface(
                controller = active.terminal,
                theme = state.terminalTheme,
                fontSizeSp = state.terminalFontSizeSp,
                labels = barLabels,
                onFontSizeDelta = onFontSizeDelta,
                onOpenSnippets = onOpenSnippets,
                onBannerMessage = onBannerMessage,
                modifier = Modifier.weight(1f),
            )
        } else {
            val savedToast = stringResource(R.string.sftp_saved)
            SftpBrowserPanel(
                session = active,
                onNavigate = { targetPath -> scope.launch { onLoadSftp(active.id, targetPath) } },
                onRefresh = { scope.launch { onLoadSftp(active.id, active.currentSftpPath) } },
                onCreateDir = { dirName ->
                    onCreateSftpDir(active.id, active.currentSftpPath, dirName)
                },
                onReadFile = { filePath -> onReadSftpFile(active.id, filePath) },
                onSaveFile = { filePath, content ->
                    onSaveSftpFile(active.id, filePath, content).also { res ->
                        if (res.isSuccess) onBannerMessage(savedToast)
                    }
                },
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun SftpBrowserPanel(
    session: LiveSshSession,
    onNavigate: (String) -> Unit,
    onRefresh: () -> Unit,
    onCreateDir: suspend (String) -> Result<Unit>,
    onReadFile: suspend (String) -> Result<String>,
    onSaveFile: suspend (String, String) -> Result<Unit>,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    var showNewDirDialog by remember { mutableStateOf(false) }
    var newDirName by remember { mutableStateOf("") }
    var editingEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var editorText by remember { mutableStateOf("") }
    var editorBusy by remember { mutableStateOf(false) }
    var editorError by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(OrbitMidnight.Panel)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Surface(
                onClick = { onNavigate(parentPath(session.currentSftpPath)) },
                shape = RoundedCornerShape(6.dp),
                color = OrbitMidnight.Control,
            ) {
                Text(
                    text = stringResource(R.string.sftp_up),
                    color = OrbitMidnight.Foreground,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                )
            }
            Text(
                text = session.currentSftpPath,
                color = OrbitMidnight.Primary,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Surface(
                onClick = { newDirName = ""; showNewDirDialog = true },
                shape = RoundedCornerShape(6.dp),
                color = OrbitMidnight.Control,
            ) {
                Text(
                    text = stringResource(R.string.sftp_new_dir),
                    color = OrbitMidnight.Foreground,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                )
            }
            Surface(
                onClick = onRefresh,
                shape = RoundedCornerShape(6.dp),
                color = OrbitMidnight.Control,
            ) {
                Text(
                    text = stringResource(R.string.sftp_refresh),
                    color = OrbitMidnight.Muted,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                )
            }
        }
        HorizontalDivider(color = OrbitMidnight.Border)

        val sftpErr = session.sftpError
        when {
            session.sftpLoading -> {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = OrbitMidnight.Primary, modifier = Modifier.size(28.dp))
                }
            }
            sftpErr != null -> {
                Box(Modifier.fillMaxSize().padding(20.dp), contentAlignment = Alignment.Center) {
                    Text(sftpErr, color = OrbitMidnight.Danger, fontSize = 13.sp)
                }
            }
            session.sftpEntries.isEmpty() -> {
                Box(Modifier.fillMaxSize().padding(20.dp), contentAlignment = Alignment.Center) {
                    Text(stringResource(R.string.sftp_empty), color = OrbitMidnight.Muted, fontSize = 13.sp)
                }
            }
            else -> {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    item { Spacer(Modifier.height(4.dp)) }
                    items(session.sftpEntries, key = { it.path }) { entry ->
                        Surface(
                            onClick = {
                                if (entry.isDir) {
                                    onNavigate(entry.path)
                                } else {
                                    editingEntry = entry
                                    editorText = ""
                                    editorError = null
                                    editorBusy = true
                                    scope.launch {
                                        onReadFile(entry.path)
                                            .onSuccess { editorText = it }
                                            .onFailure { editorError = it.message }
                                        editorBusy = false
                                    }
                                }
                            },
                            shape = RoundedCornerShape(10.dp),
                            color = OrbitMidnight.Panel,
                            border = BorderStroke(1.dp, OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(
                                        text = if (entry.isDir) "DIR" else "FILE",
                                        color = if (entry.isDir) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = entry.name,
                                        color = OrbitMidnight.Foreground,
                                        fontSize = 13.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Text(
                                    text = entry.formattedSize,
                                    color = OrbitMidnight.Muted,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                    }
                    item { Spacer(Modifier.height(10.dp)) }
                }
            }
        }
    }

    if (showNewDirDialog) {
        AlertDialog(
            onDismissRequest = { showNewDirDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.sftp_new_dir), color = OrbitMidnight.Foreground) },
            text = {
                OutlinedTextField(
                    value = newDirName,
                    onValueChange = { newDirName = it },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = OrbitMidnight.Primary,
                        unfocusedBorderColor = OrbitMidnight.Border,
                        focusedTextColor = OrbitMidnight.Foreground,
                        unfocusedTextColor = OrbitMidnight.Foreground,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = newDirName.isNotBlank(),
                    onClick = {
                        val name = newDirName.trim()
                        showNewDirDialog = false
                        scope.launch { onCreateDir(name) }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showNewDirDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    val openEntry = editingEntry
    if (openEntry != null) {
        AlertDialog(
            onDismissRequest = { if (!editorBusy) editingEntry = null },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    text = openEntry.name,
                    color = OrbitMidnight.Foreground,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (editorBusy) {
                        Box(Modifier.fillMaxWidth().height(140.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(color = OrbitMidnight.Primary, modifier = Modifier.size(24.dp))
                        }
                    } else {
                        OutlinedTextField(
                            value = editorText,
                            onValueChange = { editorText = it },
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = OrbitMidnight.Primary,
                                unfocusedBorderColor = OrbitMidnight.Border,
                                focusedContainerColor = OrbitMidnight.TerminalCanvas,
                                unfocusedContainerColor = OrbitMidnight.TerminalCanvas,
                                focusedTextColor = OrbitMidnight.Foreground,
                                unfocusedTextColor = OrbitMidnight.Foreground,
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp),
                        )
                    }
                    val errText = editorError
                    if (!errText.isNullOrBlank()) {
                        Text(errText, color = OrbitMidnight.Danger, fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !editorBusy,
                    onClick = {
                        editorBusy = true
                        editorError = null
                        scope.launch {
                            onSaveFile(openEntry.path, editorText)
                                .onSuccess { editingEntry = null }
                                .onFailure { editorError = it.message }
                            editorBusy = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.sftp_atomic_save), fontSize = 11.sp)
                }
            },
            dismissButton = {
                TextButton(enabled = !editorBusy, onClick = { editingEntry = null }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Muted)
                }
            },
        )
    }
}

private fun parentPath(path: String): String {
    val trimmed = path.trimEnd('/')
    if (trimmed.isEmpty() || trimmed == "/") return "/"
    val idx = trimmed.lastIndexOf('/')
    return if (idx <= 0) "/" else trimmed.substring(0, idx)
}
