package com.orbitssh.mobile.ui.screens

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.ServerStatsSnapshot
import com.orbitssh.core.model.SftpTransferDirection
import com.orbitssh.core.terminal.OrbitTerminalSurface
import com.orbitssh.core.terminal.TerminalBarLabels
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.SessionStatus
import com.orbitssh.service.session.SftpLegacyNonAtomicOverwriteRequiredException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.io.InputStream
import java.io.OutputStream

@Composable
fun SessionsScreen(
    state: OrbitUiState,
    sessions: List<LiveSshSession>,
    onSelectSession: (String) -> Unit,
    onCloseSession: (String) -> Unit,
    onReconnectSession: (String) -> Unit,
    onProbeServerStats: suspend (String) -> Result<ServerStatsSnapshot>,
    onToggleSftpMode: () -> Unit,
    onToggleSftpHiddenFiles: () -> Unit,
    onFontSizeDelta: (Int) -> Unit,
    onOpenSnippets: () -> Unit,
    onGoHosts: () -> Unit,
    onLoadSftp: suspend (sessionId: String, path: String?) -> Unit,
    onReadSftpFile: suspend (sessionId: String, path: String) -> Result<String>,
    onSaveSftpFile: suspend (
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean,
    ) -> Result<Unit>,
    onCreateSftpDir: suspend (sessionId: String, parentPath: String, name: String) -> Result<Unit>,
    onRenameSftpEntry: suspend (sessionId: String, oldPath: String, newName: String) -> Result<Unit>,
    onChmodSftpEntry: suspend (sessionId: String, path: String, octalMode: Int) -> Result<Unit>,
    onDeleteSftpEntry: suspend (sessionId: String, path: String) -> Result<Unit>,
    onStartSftpUpload: (
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) -> Unit,
    onStartSftpDownload: (
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit,
        onComplete: (Result<Unit>) -> Unit,
    ) -> Unit,
    onCancelSftpTransfer: (sessionId: String) -> Unit,
    onBannerMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = sessions.firstOrNull { it.id == state.activeSessionId } ?: sessions.firstOrNull()
    val scope = rememberCoroutineScope()
    var showStatsDialog by remember { mutableStateOf(false) }
    var statsLoading by remember { mutableStateOf(false) }
    var statsSnapshot by remember { mutableStateOf<ServerStatsSnapshot?>(null) }
    var statsError by remember { mutableStateOf<String?>(null) }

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

            if (active.status == SessionStatus.CONNECTED) {
                Surface(
                    onClick = {
                        showStatsDialog = true
                        statsLoading = true
                        statsError = null
                        scope.launch {
                            onProbeServerStats(active.id)
                                .onSuccess { statsSnapshot = it }
                                .onFailure { statsError = it.message }
                            statsLoading = false
                        }
                    },
                    shape = RoundedCornerShape(8.dp),
                    color = OrbitMidnight.Control,
                ) {
                    Text(
                        text = stringResource(R.string.session_stats_btn),
                        color = OrbitMidnight.Primary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                    )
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

        if (active.status != SessionStatus.CONNECTED) {
            val isReconnecting = state.reconnectingSessionId == active.id
            Surface(
                color = OrbitMidnight.Warning.copy(alpha = 0.14f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = active.closedReason?.takeIf { it.isNotBlank() }?.let { reason ->
                            stringResource(R.string.session_disconnected_fmt, reason)
                        } ?: stringResource(R.string.session_disconnected),
                        color = OrbitMidnight.Warning,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Surface(
                        onClick = { if (!isReconnecting) onReconnectSession(active.id) },
                        shape = RoundedCornerShape(8.dp),
                        color = OrbitMidnight.Primary,
                    ) {
                        Text(
                            text = stringResource(
                                if (isReconnecting) R.string.session_reconnecting else R.string.session_reconnect_btn,
                            ),
                            color = OrbitMidnight.OnPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }
                }
            }
            HorizontalDivider(color = OrbitMidnight.Border)
        }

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
                showHiddenFiles = state.sftpShowHiddenFiles,
                onToggleHiddenFiles = onToggleSftpHiddenFiles,
                onNavigate = { targetPath -> scope.launch { onLoadSftp(active.id, targetPath) } },
                onRefresh = { scope.launch { onLoadSftp(active.id, active.currentSftpPath) } },
                onCreateDir = { dirName ->
                    onCreateSftpDir(active.id, active.currentSftpPath, dirName)
                },
                onRenameEntry = { oldPath, newName ->
                    onRenameSftpEntry(active.id, oldPath, newName)
                },
                onChmodEntry = { path, octalMode ->
                    onChmodSftpEntry(active.id, path, octalMode)
                },
                onDeleteEntry = { path ->
                    onDeleteSftpEntry(active.id, path)
                },
                onReadFile = { filePath -> onReadSftpFile(active.id, filePath) },
                onSaveFile = { filePath, content, allowLegacy ->
                    onSaveSftpFile(active.id, filePath, content, allowLegacy).also { res ->
                        if (res.isSuccess) onBannerMessage(savedToast)
                    }
                },
                onStartUpload = { fileName, totalBytes, allowLegacy, openInput, onDone ->
                    onStartSftpUpload(
                        active.id,
                        active.currentSftpPath,
                        fileName,
                        totalBytes,
                        allowLegacy,
                        openInput,
                        onDone,
                    )
                },
                onStartDownload = { remotePath, fileName, openOutput, onCleanup, onDone ->
                    onStartSftpDownload(
                        active.id,
                        remotePath,
                        fileName,
                        openOutput,
                        onCleanup,
                        onDone,
                    )
                },
                onCancelTransfer = { onCancelSftpTransfer(active.id) },
                onBannerMessage = onBannerMessage,
                modifier = Modifier.weight(1f),
            )
        }
    }

    if (showStatsDialog) {
        AlertDialog(
            onDismissRequest = { showStatsDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.stats_dialog_title, active.host.name),
                    color = OrbitMidnight.Foreground,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 15.sp,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (statsLoading) {
                        Box(
                            modifier = Modifier.fillMaxWidth().height(120.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            CircularProgressIndicator(color = OrbitMidnight.Primary, modifier = Modifier.size(26.dp))
                        }
                    } else if (!statsError.isNullOrBlank()) {
                        Text(statsError.orEmpty(), color = OrbitMidnight.Danger, fontSize = 12.sp)
                    } else {
                        val snap = statsSnapshot
                        if (snap != null) {
                            StatsKvRow(stringResource(R.string.stats_kernel_label), snap.kernel)
                            StatsKvRow(stringResource(R.string.stats_uptime_label), snap.uptimeSummary)
                            StatsKvRow(stringResource(R.string.stats_load_label), snap.loadAvg)
                            HorizontalDivider(color = OrbitMidnight.Border)
                            if (snap.memTotalMb > 0L) {
                                Text(
                                    stringResource(R.string.stats_memory_fmt, snap.memUsedMb, snap.memTotalMb),
                                    color = OrbitMidnight.Foreground,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                                LinearProgressIndicator(
                                    progress = { snap.memFraction },
                                    color = OrbitMidnight.Primary,
                                    trackColor = OrbitMidnight.Control,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                            if (snap.diskTotalGb > 0.0) {
                                Text(
                                    stringResource(R.string.stats_disk_fmt, snap.diskUsedGb, snap.diskTotalGb),
                                    color = OrbitMidnight.Foreground,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                                LinearProgressIndicator(
                                    progress = { snap.diskFraction },
                                    color = OrbitMidnight.Success,
                                    trackColor = OrbitMidnight.Control,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !statsLoading && active.status == SessionStatus.CONNECTED,
                    onClick = {
                        statsLoading = true
                        statsError = null
                        scope.launch {
                            onProbeServerStats(active.id)
                                .onSuccess { statsSnapshot = it }
                                .onFailure { statsError = it.message }
                            statsLoading = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.sftp_refresh))
                }
            },
            dismissButton = {
                TextButton(onClick = { showStatsDialog = false }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Muted)
                }
            },
        )
    }
}

@Composable
private fun StatsKvRow(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, color = OrbitMidnight.Muted, fontSize = 11.sp)
        Text(value, color = OrbitMidnight.Foreground, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
    }
}

private data class PendingLegacyOverwritePrompt(
    val displayName: String,
    val retryAction: () -> Unit,
)

@Composable
private fun SftpBrowserPanel(
    session: LiveSshSession,
    showHiddenFiles: Boolean,
    onToggleHiddenFiles: () -> Unit,
    onNavigate: (String) -> Unit,
    onRefresh: () -> Unit,
    onCreateDir: suspend (String) -> Result<Unit>,
    onRenameEntry: suspend (String, String) -> Result<Unit>,
    onChmodEntry: suspend (String, Int) -> Result<Unit>,
    onDeleteEntry: suspend (String) -> Result<Unit>,
    onReadFile: suspend (String) -> Result<String>,
    onSaveFile: suspend (String, String, Boolean) -> Result<Unit>,
    onStartUpload: (
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) -> Unit,
    onStartDownload: (
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit,
        onComplete: (Result<Unit>) -> Unit,
    ) -> Unit,
    onCancelTransfer: () -> Unit,
    onBannerMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val appContext = remember(context) { context.applicationContext }
    val scope = rememberCoroutineScope()

    val uploadDoneToast = stringResource(R.string.sftp_upload_done)
    val downloadDoneToast = stringResource(R.string.sftp_download_done)
    val cancelledToast = stringResource(R.string.sftp_transfer_cancelled)
    val renamedToast = stringResource(R.string.sftp_renamed)
    val chmodDoneToast = stringResource(R.string.sftp_chmod_done)
    val chmodInvalidToast = stringResource(R.string.sftp_chmod_invalid)
    val deletedToast = stringResource(R.string.sftp_deleted)

    var showNewDirDialog by remember { mutableStateOf(false) }
    var newDirName by remember { mutableStateOf("") }

    var actionEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var pendingDownloadEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var renamingEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var renameText by remember { mutableStateOf("") }
    var chmodEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var chmodText by remember { mutableStateOf("") }
    var deletingEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var legacyOverwritePrompt by remember { mutableStateOf<PendingLegacyOverwritePrompt?>(null) }

    var editingEntry by remember { mutableStateOf<RemoteFileEntry?>(null) }
    var editorText by remember { mutableStateOf("") }
    var editorBusy by remember { mutableStateOf(false) }
    var editorError by remember { mutableStateOf<String?>(null) }

    fun launchBackgroundUpload(uri: Uri, displayName: String, sizeBytes: Long, allowLegacy: Boolean) {
        onStartUpload(
            displayName,
            sizeBytes,
            allowLegacy,
            { appContext.contentResolver.openInputStream(uri) },
        ) { res ->
            res.onSuccess {
                onBannerMessage(uploadDoneToast)
            }.onFailure { err ->
                when (err) {
                    is CancellationException -> onBannerMessage(cancelledToast)
                    is SftpLegacyNonAtomicOverwriteRequiredException -> {
                        legacyOverwritePrompt = PendingLegacyOverwritePrompt(
                            displayName = displayName,
                            retryAction = {
                                launchBackgroundUpload(uri, displayName, sizeBytes, allowLegacy = true)
                            },
                        )
                    }
                    else -> onBannerMessage(err.message ?: uploadDoneToast)
                }
            }
        }
    }

    val uploadLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val (displayName, sizeBytes) = resolveLocalDocumentMeta(context, uri)
        launchBackgroundUpload(uri, displayName, sizeBytes, allowLegacy = false)
    }

    val downloadLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*"),
    ) { uri: Uri? ->
        val target = pendingDownloadEntry
        pendingDownloadEntry = null
        if (uri == null || target == null) return@rememberLauncherForActivityResult
        onStartDownload(
            target.path,
            target.name,
            {
                appContext.contentResolver.openOutputStream(uri, "wt")
                    ?: appContext.contentResolver.openOutputStream(uri)
            },
            {
                runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
            },
        ) { res ->
            res.onSuccess {
                onBannerMessage(downloadDoneToast)
            }.onFailure { err ->
                if (err is CancellationException) {
                    onBannerMessage(cancelledToast)
                } else {
                    onBannerMessage(err.message ?: downloadDoneToast)
                }
            }
        }
    }

    val visibleEntries = remember(session.sftpEntries, showHiddenFiles) {
        if (showHiddenFiles) session.sftpEntries else session.sftpEntries.filterNot { it.isHidden }
    }

    val openEditorFor: (RemoteFileEntry) -> Unit = { entry ->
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

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        // Path & SFTP Action Toolbar
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(OrbitMidnight.Panel)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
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
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(
                    onClick = { uploadLauncher.launch(arrayOf("*/*")) },
                    enabled = session.sftpTransfer == null,
                    shape = RoundedCornerShape(6.dp),
                    color = OrbitMidnight.Primary,
                ) {
                    Text(
                        text = stringResource(R.string.sftp_upload),
                        color = OrbitMidnight.OnPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    )
                }
                Surface(
                    onClick = { newDirName = ""; showNewDirDialog = true },
                    shape = RoundedCornerShape(6.dp),
                    color = OrbitMidnight.Control,
                ) {
                    Text(
                        text = stringResource(R.string.sftp_new_dir),
                        color = OrbitMidnight.Foreground,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                    )
                }
                Surface(
                    onClick = onToggleHiddenFiles,
                    shape = RoundedCornerShape(6.dp),
                    color = if (showHiddenFiles) OrbitMidnight.Primary.copy(alpha = 0.2f) else OrbitMidnight.Control,
                    border = BorderStroke(
                        1.dp,
                        if (showHiddenFiles) OrbitMidnight.Primary.copy(alpha = 0.5f) else OrbitMidnight.Border,
                    ),
                ) {
                    Text(
                        text = stringResource(R.string.sftp_dotfiles),
                        color = if (showHiddenFiles) OrbitMidnight.Primary else OrbitMidnight.Muted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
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
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                    )
                }
            }
        }

        // Active Streaming Transfer Progress Bar + Cancel
        val transfer = session.sftpTransfer
        if (transfer != null) {
            Surface(
                color = OrbitMidnight.NavBar,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (transfer.direction == SftpTransferDirection.UPLOAD) {
                                    stringResource(R.string.sftp_uploading_fmt, transfer.fileName)
                                } else {
                                    stringResource(R.string.sftp_downloading_fmt, transfer.fileName)
                                },
                                color = OrbitMidnight.Foreground,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = transfer.summaryText,
                                color = OrbitMidnight.Muted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        TextButton(onClick = {
                            onCancelTransfer()
                            onBannerMessage(cancelledToast)
                        }) {
                            Text(stringResource(R.string.cancel), color = OrbitMidnight.Danger, fontSize = 12.sp)
                        }
                    }
                    val frac = transfer.fraction
                    if (frac != null) {
                        LinearProgressIndicator(
                            progress = { frac },
                            color = OrbitMidnight.Primary,
                            trackColor = OrbitMidnight.Control,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        LinearProgressIndicator(
                            color = OrbitMidnight.Primary,
                            trackColor = OrbitMidnight.Control,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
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
            visibleEntries.isEmpty() -> {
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
                    items(visibleEntries, key = { it.path }) { entry ->
                        Surface(
                            onClick = {
                                if (entry.isDir) {
                                    onNavigate(entry.path)
                                } else {
                                    actionEntry = entry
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
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = stringResource(if (entry.isDir) R.string.sftp_directory else R.string.sftp_file),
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
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = "${entry.symbolicPermissions} · ${entry.octalMode}",
                                        color = OrbitMidnight.Muted,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = entry.formattedSize,
                                        color = OrbitMidnight.Muted,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                    Surface(
                                        onClick = { actionEntry = entry },
                                        shape = RoundedCornerShape(6.dp),
                                        color = OrbitMidnight.Control,
                                    ) {
                                        Text(
                                            text = "⋯",
                                            color = OrbitMidnight.Foreground,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.Bold,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                    item { Spacer(Modifier.height(10.dp)) }
                }
            }
        }
    }

    // Per-entry Termius-grade SFTP Action Sheet Dialog
    val currentAction = actionEntry
    if (currentAction != null) {
        AlertDialog(
            onDismissRequest = { actionEntry = null },
            containerColor = OrbitMidnight.Panel,
            title = {
                Column {
                    Text(
                        text = currentAction.name,
                        color = OrbitMidnight.Foreground,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "${currentAction.symbolicPermissions} (${currentAction.octalMode}) · ${currentAction.formattedSize}",
                        color = OrbitMidnight.Muted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                    )
                }
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!currentAction.isDir) {
                        SftpActionRow(
                            label = stringResource(R.string.sftp_download),
                            color = OrbitMidnight.Primary,
                            onClick = {
                                actionEntry = null
                                pendingDownloadEntry = currentAction
                                downloadLauncher.launch(currentAction.name)
                            },
                        )
                        SftpActionRow(
                            label = stringResource(R.string.sftp_edit_text),
                            color = OrbitMidnight.Foreground,
                            onClick = {
                                actionEntry = null
                                openEditorFor(currentAction)
                            },
                        )
                    }
                    SftpActionRow(
                        label = stringResource(R.string.sftp_rename),
                        color = OrbitMidnight.Foreground,
                        onClick = {
                            actionEntry = null
                            renameText = currentAction.name
                            renamingEntry = currentAction
                        },
                    )
                    SftpActionRow(
                        label = stringResource(R.string.sftp_chmod),
                        color = OrbitMidnight.Foreground,
                        onClick = {
                            actionEntry = null
                            chmodText = currentAction.octalMode
                            chmodEntry = currentAction
                        },
                    )
                    SftpActionRow(
                        label = stringResource(R.string.sftp_delete),
                        color = OrbitMidnight.Danger,
                        onClick = {
                            actionEntry = null
                            deletingEntry = currentAction
                        },
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { actionEntry = null }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Muted)
                }
            },
        )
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
                    colors = sftpTextFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = newDirName.isNotBlank(),
                    onClick = {
                        val name = newDirName.trim()
                        showNewDirDialog = false
                        scope.launch {
                            onCreateDir(name).onFailure { err ->
                                err.message?.let(onBannerMessage)
                            }
                        }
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

    val targetRename = renamingEntry
    if (targetRename != null) {
        AlertDialog(
            onDismissRequest = { renamingEntry = null },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.sftp_rename), color = OrbitMidnight.Foreground) },
            text = {
                OutlinedTextField(
                    value = renameText,
                    onValueChange = { renameText = it },
                    singleLine = true,
                    colors = sftpTextFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = renameText.isNotBlank() && renameText.trim() != targetRename.name,
                    onClick = {
                        val nextName = renameText.trim()
                        renamingEntry = null
                        scope.launch {
                            onRenameEntry(targetRename.path, nextName)
                                .onSuccess { onBannerMessage(renamedToast) }
                                .onFailure { err -> err.message?.let(onBannerMessage) }
                        }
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
                TextButton(onClick = { renamingEntry = null }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    val targetChmod = chmodEntry
    if (targetChmod != null) {
        AlertDialog(
            onDismissRequest = { chmodEntry = null },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.sftp_chmod), color = OrbitMidnight.Foreground) },
            text = {
                OutlinedTextField(
                    value = chmodText,
                    onValueChange = { chmodText = it },
                    label = { Text(stringResource(R.string.sftp_chmod_hint), fontSize = 12.sp) },
                    singleLine = true,
                    colors = sftpTextFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = chmodText.isNotBlank(),
                    onClick = {
                        val parsed = parseOctalPermission(chmodText)
                        if (parsed == null) {
                            onBannerMessage(chmodInvalidToast)
                        } else {
                            chmodEntry = null
                            scope.launch {
                                onChmodEntry(targetChmod.path, parsed)
                                    .onSuccess { onBannerMessage(chmodDoneToast) }
                                    .onFailure { err -> err.message?.let(onBannerMessage) }
                            }
                        }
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
                TextButton(onClick = { chmodEntry = null }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    val targetDelete = deletingEntry
    if (targetDelete != null) {
        AlertDialog(
            onDismissRequest = { deletingEntry = null },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.sftp_delete_confirm_title), color = OrbitMidnight.Foreground) },
            text = {
                Text(
                    text = stringResource(R.string.sftp_delete_confirm_desc, targetDelete.name),
                    color = OrbitMidnight.Muted,
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        deletingEntry = null
                        scope.launch {
                            onDeleteEntry(targetDelete.path)
                                .onSuccess { onBannerMessage(deletedToast) }
                                .onFailure { err -> err.message?.let(onBannerMessage) }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Danger,
                        contentColor = OrbitMidnight.Foreground,
                    ),
                ) {
                    Text(stringResource(R.string.sftp_delete))
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingEntry = null }) {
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
                    enabled = !editorBusy && editorError == null,
                    onClick = {
                        editorBusy = true
                        val snapshotContent = editorText
                        scope.launch {
                            onSaveFile(openEntry.path, snapshotContent, false)
                                .onSuccess { editingEntry = null }
                                .onFailure { err ->
                                    if (err is SftpLegacyNonAtomicOverwriteRequiredException) {
                                        legacyOverwritePrompt = PendingLegacyOverwritePrompt(
                                            displayName = openEntry.name,
                                            retryAction = {
                                                editorBusy = true
                                                scope.launch {
                                                    onSaveFile(openEntry.path, snapshotContent, true)
                                                        .onSuccess { editingEntry = null }
                                                        .onFailure { e2 -> editorError = e2.message }
                                                    editorBusy = false
                                                }
                                            },
                                        )
                                    } else {
                                        editorError = err.message
                                    }
                                }
                            editorBusy = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.sftp_atomic_save), fontSize = 12.sp)
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !editorBusy,
                    onClick = { editingEntry = null },
                ) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    val legacyPrompt = legacyOverwritePrompt
    if (legacyPrompt != null) {
        AlertDialog(
            onDismissRequest = { legacyOverwritePrompt = null },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.sftp_legacy_overwrite_title),
                    color = OrbitMidnight.Warning,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                Text(
                    stringResource(R.string.sftp_legacy_overwrite_desc, legacyPrompt.displayName),
                    color = OrbitMidnight.Foreground,
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val action = legacyPrompt.retryAction
                        legacyOverwritePrompt = null
                        action()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Warning,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.sftp_legacy_overwrite_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { legacyOverwritePrompt = null }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }
}

@Composable
private fun SftpActionRow(
    label: String,
    color: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(8.dp),
        color = OrbitMidnight.Canvas,
        border = BorderStroke(1.dp, OrbitMidnight.Border),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = label,
            color = color,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
        )
    }
}

@Composable
private fun sftpTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = OrbitMidnight.Primary,
    unfocusedBorderColor = OrbitMidnight.Border,
    focusedContainerColor = OrbitMidnight.Canvas,
    unfocusedContainerColor = OrbitMidnight.Canvas,
    focusedTextColor = OrbitMidnight.Foreground,
    unfocusedTextColor = OrbitMidnight.Foreground,
)

private fun parseOctalPermission(raw: String): Int? {
    val clean = raw.trim()
    if (clean.length !in 3..4 || clean.any { it !in '0'..'7' }) return null
    return clean.toIntOrNull(8)?.takeIf { it in 0..0xFFF }
}

private fun resolveLocalDocumentMeta(context: Context, uri: Uri): Pair<String, Long> {
    var displayName = uri.lastPathSegment
        ?.substringAfterLast('/')
        ?.substringAfterLast(':')
        ?.takeIf { it.isNotBlank() }
        ?: "upload.bin"
    var sizeBytes = -1L
    runCatching {
        context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                    cursor.getString(nameIdx)?.takeIf { it.isNotBlank() }?.let { displayName = it }
                }
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    sizeBytes = cursor.getLong(sizeIdx)
                }
            }
        }
    }
    return displayName to sizeBytes.coerceAtLeast(0L)
}

private fun parentPath(current: String): String {
    val trimmed = current.trimEnd('/')
    if (trimmed.isEmpty()) return "/"
    val idx = trimmed.lastIndexOf('/')
    return if (idx <= 0) "/" else trimmed.substring(0, idx)
}
