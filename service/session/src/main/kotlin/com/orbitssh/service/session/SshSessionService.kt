package com.orbitssh.service.session

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.LocaleList
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.app.ServiceCompat
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.KeyboardInteractiveApproval
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.ServerStatsSnapshot
import com.orbitssh.core.model.SftpTransferDirection
import com.orbitssh.core.model.SftpTransferProgress
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.terminal.OrbitTerminalController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.orbitssh_core.OrbitCoreException
import uniffi.orbitssh_core.OrbitPortForward
import uniffi.orbitssh_core.OrbitSftpDownloadInterface
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSshSession
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class SessionStatus {
    CONNECTED,
    CLOSED,
    ERROR,
}

data class LiveSshSession(
    val id: String,
    val host: HostProfile,
    val sshSession: OrbitSshSession,
    val jumpSshSession: OrbitSshSession? = null,
    val terminal: OrbitTerminalController,
    internal val writer: SequentialSessionWriter,
    val status: SessionStatus = SessionStatus.CONNECTED,
    val closedReason: String? = null,
    val sftpSession: OrbitSftpSession? = null,
    val currentSftpPath: String = "/",
    val sftpEntries: List<RemoteFileEntry> = emptyList(),
    val sftpLoading: Boolean = false,
    val sftpError: String? = null,
    val sftpTransfer: SftpTransferProgress? = null,
)

private data class RunningForward(
    val ruleId: String,
    val hostId: String,
    val sessionId: String,
    val handle: OrbitPortForward,
    val boundPort: Int,
)

class SshSessionService : Service() {

    inner class LocalBinder : Binder() {
        fun getService(): SshSessionService = this@SshSessionService
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val coreBridge = OrbitCoreBridge()
    private val runningForwards = ConcurrentHashMap<String, RunningForward>()
    private val activeTransfers = ConcurrentHashMap<String, Job>()
    @Volatile private var notificationLocaleTags: String? = null

    private val _sessions = MutableStateFlow<List<LiveSshSession>>(emptyList())
    val sessions: StateFlow<List<LiveSshSession>> = _sessions.asStateFlow()

    private val _activeForwards = MutableStateFlow<Map<String, Int>>(emptyMap())
    val activeForwards: StateFlow<Map<String, Int>> = _activeForwards.asStateFlow()

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        // Resolve again when Android changes the system/per-app configuration,
        // even if no Activity is attached to these long-lived sessions.
        refreshNotificationLocale(null)
    }

    fun refreshNotificationLocale(languageTags: String?) {
        notificationLocaleTags = languageTags
        ensureNotificationChannel()
        val count = _sessions.value.size
        if (count > 0) {
            // This notification already belongs to the running service; re-post
            // it without restarting the service or interrupting SSH sessions.
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            // Notification permission may be denied, but SSH must keep running.
            try {
                manager.notify(NOTIFICATION_ID, buildNotification(count))
            } catch (_: SecurityException) {
                // Foreground service remains active even without notification permission.
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT_ALL) {
            disconnectAll()
            return START_NOT_STICKY
        }
        if (_sessions.value.isNotEmpty()) {
            enterOrUpdateForeground(_sessions.value.size)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        activeTransfers.values.forEach { it.cancel() }
        activeTransfers.clear()
        val snapshot = drainAllSessionsAndForwards()
        if (snapshot.isNotEmpty()) {
            runBlocking(Dispatchers.IO) {
                withTimeoutOrNull(1_500L) {
                    snapshot.forEach { closeNativeHandles(it) }
                }
            }
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    suspend fun connectAndOpenSession(
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        theme: TerminalThemeId,
        jumpHost: HostProfile? = null,
        jumpCredential: SshCredential? = null,
        hostTotpUri: String? = null,
        jumpTotpUri: String? = null,
        interactiveApproval: KeyboardInteractiveApproval? = null,
        cols: Int = 80,
        rows: Int = 24,
    ): LiveSshSession {
        var jumpSession: OrbitSshSession? = null
        try {
            if (jumpHost != null && jumpCredential != null) {
                jumpSession = jumpCredential.use { jc ->
                    coreBridge.connect(
                        host = jumpHost.hostname,
                        port = jumpHost.port,
                        username = jumpHost.username,
                        credential = jc,
                        approval = approval,
                        keepaliveIntervalSecs = jumpHost.keepaliveIntervalSecs,
                        totpUri = jumpTotpUri,
                        interactiveApproval = interactiveApproval,
                    )
                }
            }

            val sshSession = credential.use { cred ->
                coreBridge.connect(
                    host = host.hostname,
                    port = host.port,
                    username = host.username,
                    credential = cred,
                    approval = approval,
                    jumpSession = jumpSession,
                    keepaliveIntervalSecs = host.keepaliveIntervalSecs,
                    totpUri = hostTotpUri,
                    interactiveApproval = interactiveApproval,
                )
            }

            val sessionId = "s-${UUID.randomUUID()}"
            val writer = SequentialSessionWriter(
                scope = serviceScope,
                onWriteBytes = { bytes -> sshSession.writeInput(bytes) },
                onResizePty = { newCols, newRows ->
                    sshSession.resizePty(
                        cols = newCols.coerceAtLeast(1).toUInt(),
                        rows = newRows.coerceAtLeast(1).toUInt(),
                    )
                },
            )
            val controller = OrbitTerminalController(
                initialCols = cols,
                initialRows = rows,
                initialTheme = theme,
                onSendBytes = writer::enqueueBytes,
                onResizePty = writer::enqueueResize,
            )

            // Open shell BEFORE committing as CONNECTED so a shell/PTY failure never produces a false success!
            try {
                openShellOrThrow(
                    sessionId = sessionId,
                    sshSession = sshSession,
                    controller = controller,
                    writer = writer,
                    cols = cols,
                    rows = rows,
                )
            } catch (shellErr: Throwable) {
                controller.markClosed()
                writer.close()
                runCatching { sshSession.disconnect() }
                runCatching { sshSession.close() }
                throw shellErr
            }

            val live = LiveSshSession(
                id = sessionId,
                host = host,
                sshSession = sshSession,
                jumpSshSession = jumpSession,
                terminal = controller,
                writer = writer,
            )
            _sessions.update { it + live }
            startSelfAndEnterForeground(_sessions.value.size)
            return live
        } catch (t: Throwable) {
            if (jumpSession != null) {
                runCatching { jumpSession.disconnect() }
                runCatching { jumpSession.close() }
            }
            throw t
        }
    }

    suspend fun reconnectSession(
        sessionId: String,
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        jumpHost: HostProfile? = null,
        jumpCredential: SshCredential? = null,
        hostTotpUri: String? = null,
        jumpTotpUri: String? = null,
        interactiveApproval: KeyboardInteractiveApproval? = null,
    ): LiveSshSession {
        val existing = _sessions.value.firstOrNull { it.id == sessionId }
            ?: run {
                credential.close()
                jumpCredential?.close()
                throw IllegalStateException(localText(R.string.session_missing))
            }

        var jumpSession: OrbitSshSession? = null
        try {
            if (jumpHost != null && jumpCredential != null) {
                jumpSession = jumpCredential.use { jc ->
                    coreBridge.connect(
                        host = jumpHost.hostname,
                        port = jumpHost.port,
                        username = jumpHost.username,
                        credential = jc,
                        approval = approval,
                        keepaliveIntervalSecs = jumpHost.keepaliveIntervalSecs,
                        totpUri = jumpTotpUri,
                        interactiveApproval = interactiveApproval,
                    )
                }
            }

            val sshSession = credential.use { cred ->
                coreBridge.connect(
                    host = host.hostname,
                    port = host.port,
                    username = host.username,
                    credential = cred,
                    approval = approval,
                    jumpSession = jumpSession,
                    keepaliveIntervalSecs = host.keepaliveIntervalSecs,
                    totpUri = hostTotpUri,
                    interactiveApproval = interactiveApproval,
                )
            }

            val newWriter = SequentialSessionWriter(
                scope = serviceScope,
                onWriteBytes = { bytes -> sshSession.writeInput(bytes) },
                onResizePty = { newCols, newRows ->
                    sshSession.resizePty(
                        cols = newCols.coerceAtLeast(1).toUInt(),
                        rows = newRows.coerceAtLeast(1).toUInt(),
                    )
                },
            )
            val controller = existing.terminal

            // Open shell on the new transport BEFORE replacing the session state or printing [Reconnected]!
            try {
                openShellOrThrow(
                    sessionId = sessionId,
                    sshSession = sshSession,
                    controller = controller,
                    writer = newWriter,
                    cols = controller.cols,
                    rows = controller.rows,
                )
            } catch (shellErr: Throwable) {
                newWriter.close()
                runCatching { sshSession.disconnect() }
                runCatching { sshSession.close() }
                throw shellErr
            }

            cancelSftpTransfer(sessionId)
            stopForwardsForSession(sessionId)
            existing.writer.close()
            serviceScope.launch {
                closeNativeHandles(existing)
            }

            controller.rebindTransport(
                newOnSendBytes = newWriter::enqueueBytes,
                newOnResizePty = newWriter::enqueueResize,
            )
            val connectedText = localText(R.string.terminal_reconnected, "${host.username}@${host.hostname}:${host.port}")
            val banner = "\r\n\u001B[92m[$connectedText]\u001B[0m\r\n"
            controller.appendOutput(banner.toByteArray(StandardCharsets.UTF_8))

            val hadSftpLoaded = existing.sftpEntries.isNotEmpty() || existing.currentSftpPath != "/"
            val prevSftpPath = existing.currentSftpPath.ifBlank { "/" }
            val updated = existing.copy(
                host = host,
                sshSession = sshSession,
                jumpSshSession = jumpSession,
                writer = newWriter,
                status = SessionStatus.CONNECTED,
                closedReason = null,
                sftpSession = null,
                sftpError = null,
                sftpTransfer = null,
            )
            _sessions.update { list -> list.map { if (it.id == sessionId) updated else it } }
            startSelfAndEnterForeground(_sessions.value.size)

            if (hadSftpLoaded) {
                serviceScope.launch {
                    openOrRefreshSftp(sessionId, prevSftpPath)
                }
            }
            return updated
        } catch (t: Throwable) {
            if (jumpSession != null) {
                runCatching { jumpSession.disconnect() }
                runCatching { jumpSession.close() }
            }
            throw t
        }
    }

    private suspend fun openShellOrThrow(
        sessionId: String,
        sshSession: OrbitSshSession,
        controller: OrbitTerminalController,
        writer: SequentialSessionWriter,
        cols: Int,
        rows: Int,
    ) {
        coreBridge.openShell(
            session = sshSession,
            cols = cols,
            rows = rows,
            onOutput = { data ->
                val current = _sessions.value.firstOrNull { it.id == sessionId }
                if (current == null || current.sshSession === sshSession) {
                    controller.appendOutput(data)
                }
            },
            onClosed = { reason ->
                val current = _sessions.value.firstOrNull { it.id == sessionId }
                if (current != null && current.sshSession === sshSession) {
                    controller.markClosed()
                    writer.close()
                    cancelSftpTransfer(sessionId)
                    stopForwardsForSession(sessionId)
                    val closedText = localText(R.string.terminal_closed, reason)
                    val msg = "\r\n\u001B[90m[$closedText]\u001B[0m\r\n"
                    controller.appendOutput(msg.toByteArray(StandardCharsets.UTF_8))
                    _sessions.update { list ->
                        list.map {
                            if (it.id == sessionId && it.sshSession === sshSession) {
                                it.copy(status = SessionStatus.CLOSED, closedReason = reason, sftpTransfer = null)
                            } else {
                                it
                            }
                        }
                    }
                }
            },
        )
    }

    fun applyThemeToAll(theme: TerminalThemeId) {
        _sessions.value.forEach { it.terminal.applyTheme(theme) }
    }

    fun sendTextToSession(sessionId: String, text: String) {
        val session = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        session.terminal.sendRawText(text)
    }

    fun closeSession(sessionId: String) {
        cancelSftpTransfer(sessionId)
        val removed = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        _sessions.update { list -> list.filterNot { it.id == sessionId } }
        removed.terminal.markClosed()
        removed.writer.close()
        stopForwardsForSession(sessionId)
        serviceScope.launch {
            closeNativeHandles(removed)
        }
        val remaining = _sessions.value.size
        if (remaining == 0) {
            stopForegroundCompat()
            stopSelf()
        } else {
            enterOrUpdateForeground(remaining)
        }
    }

    fun disconnectAll() {
        activeTransfers.values.forEach { it.cancel() }
        activeTransfers.clear()
        val snapshot = drainAllSessionsAndForwards()
        serviceScope.launch {
            snapshot.forEach { closeNativeHandles(it) }
        }
        stopForegroundCompat()
        stopSelf()
    }

    suspend fun startLocalForward(rule: PortForwardRule): Result<Int> {
        stopLocalForward(rule.id)
        val live = _sessions.value.firstOrNull {
            it.host.id == rule.hostId && it.status == SessionStatus.CONNECTED
        } ?: return Result.failure(IllegalStateException("NO_ACTIVE_SESSION_FOR_HOST"))

        return runCatching {
            val handle = coreBridge.startForward(
                session = live.sshSession,
                rule = rule,
            )
            val boundPort = handle.boundPort().toInt()
            runningForwards[rule.id] = RunningForward(
                ruleId = rule.id,
                hostId = rule.hostId,
                sessionId = live.id,
                handle = handle,
                boundPort = boundPort,
            )
            syncActiveForwardState()
            boundPort
        }
    }

    suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot> {
        val live = _sessions.value.firstOrNull {
            it.id == sessionId && it.status == SessionStatus.CONNECTED
        } ?: return Result.failure(IllegalStateException(localText(R.string.session_not_connected)))
        return runCatching {
            coreBridge.probeServerStats(live.sshSession)
        }
    }

    fun stopLocalForward(ruleId: String) {
        val removed = runningForwards.remove(ruleId) ?: return
        runCatching { removed.handle.stop() }
        runCatching { removed.handle.close() }
        syncActiveForwardState()
    }

    private fun stopForwardsForSession(sessionId: String) {
        val matching = runningForwards.values.filter { it.sessionId == sessionId }
        if (matching.isEmpty()) return
        matching.forEach { fwd ->
            runningForwards.remove(fwd.ruleId)
            runCatching { fwd.handle.stop() }
            runCatching { fwd.handle.close() }
        }
        syncActiveForwardState()
    }

    private fun syncActiveForwardState() {
        _activeForwards.value = runningForwards.values.associate { it.ruleId to it.boundPort }
    }

    private fun drainAllSessionsAndForwards(): List<LiveSshSession> {
        runningForwards.values.forEach { fwd ->
            runCatching { fwd.handle.stop() }
            runCatching { fwd.handle.close() }
        }
        runningForwards.clear()
        _activeForwards.value = emptyMap()

        val current = _sessions.value
        _sessions.value = emptyList()
        current.forEach { live ->
            live.terminal.markClosed()
            live.writer.close()
        }
        return current
    }

    private suspend fun closeNativeHandles(live: LiveSshSession) {
        runCatching { live.sftpSession?.close() }
        runCatching { live.sshSession.disconnect() }
        runCatching { live.sshSession.close() }
        runCatching { live.jumpSshSession?.disconnect() }
        runCatching { live.jumpSshSession?.close() }
    }

    // ---- SFTP Directory, Editor & Streaming File Transfer Operations ----

    private suspend fun ensureSftpSession(sessionId: String): OrbitSftpSession {
        val current = _sessions.value.firstOrNull { it.id == sessionId }
            ?: throw IllegalStateException(localText(R.string.session_not_found))
        current.sftpSession?.let { return it }
        val opened = current.sshSession.openSftp()
        updateSession(sessionId) { it.copy(sftpSession = opened) }
        return opened
    }

    suspend fun openOrRefreshSftp(sessionId: String, path: String? = null) {
        val current = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        val targetPath = path ?: current.currentSftpPath.ifBlank { "/" }
        updateSession(sessionId) { it.copy(sftpLoading = true, sftpError = null) }
        runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.listDir(sftp, targetPath)
        }.onSuccess { entries ->
            updateSession(sessionId) {
                it.copy(
                    currentSftpPath = targetPath,
                    sftpEntries = entries,
                    sftpLoading = false,
                    sftpError = null,
                )
            }
        }.onFailure { err ->
            updateSession(sessionId) {
                it.copy(sftpLoading = false, sftpError = err.message ?: localText(R.string.sftp_error))
            }
        }
    }

    suspend fun readSftpText(sessionId: String, path: String): Result<String> {
        return runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.readFileText(sftp, path)
        }
    }

    suspend fun saveSftpTextAtomic(
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean = false,
    ): Result<Unit> {
        return try {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.writeFileSafe(
                sftp = sftp,
                path = path,
                content = content.toByteArray(StandardCharsets.UTF_8),
                allowLegacyOverwrite = allowLegacyOverwrite,
            )
            val curDir = _sessions.value.firstOrNull { it.id == sessionId }?.currentSftpPath
            if (curDir != null) openOrRefreshSftp(sessionId, curDir)
            Result.success(Unit)
        } catch (_: OrbitCoreException.SftpNonAtomicUnsupported) {
            Result.failure(SftpLegacyNonAtomicOverwriteRequiredException())
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> {
        val cleanName = sanitizeSingleFileName(name)
            ?: return Result.failure(IllegalArgumentException(localText(R.string.folder_name_invalid)))
        val fullPath = joinRemotePath(parentPath, cleanName)
        return runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.mkdir(sftp, fullPath)
            openOrRefreshSftp(sessionId, parentPath)
        }
    }

    suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String): Result<Unit> {
        val cleanName = sanitizeSingleFileName(newName)
            ?: return Result.failure(IllegalArgumentException(localText(R.string.file_name_invalid)))
        val parent = parentOfRemotePath(oldPath)
        val newPath = joinRemotePath(parent, cleanName)
        return runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.renameEntry(sftp, oldPath, newPath)
            openOrRefreshSftp(sessionId, parent)
        }
    }

    suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int): Result<Unit> {
        val parent = parentOfRemotePath(path)
        return runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.chmod(sftp, path, octalMode)
            openOrRefreshSftp(sessionId, parent)
        }
    }

    suspend fun deleteSftpEntry(sessionId: String, path: String): Result<Unit> {
        val parent = parentOfRemotePath(path)
        return runCatching {
            val sftp = ensureSftpSession(sessionId)
            coreBridge.removeEntryRecursive(sftp, path)
            openOrRefreshSftp(sessionId, parent)
        }
    }

    fun cancelSftpTransfer(sessionId: String) {
        activeTransfers.remove(sessionId)?.cancel()
        updateSession(sessionId) { it.copy(sftpTransfer = null) }
    }

    /**
     * Launches an SFTP upload inside [serviceScope] (ForegroundService) so UI screen/tab switches
     * never cancel an active file transfer.
     */
    fun startSftpUpload(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean = false,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) {
        cancelSftpTransfer(sessionId)
        val job = serviceScope.launch {
            val result = try {
                uploadSftpStream(
                    sessionId = sessionId,
                    remoteDirPath = remoteDirPath,
                    fileName = fileName,
                    totalBytes = totalBytes,
                    allowLegacyOverwrite = allowLegacyOverwrite,
                    openInput = openInput,
                )
            } catch (ce: CancellationException) {
                Result.failure(ce)
            }
            withContext(Dispatchers.Main.immediate) {
                onComplete(result)
            }
        }
        activeTransfers[sessionId] = job
    }

    /**
     * Launches an SFTP download inside [serviceScope] (ForegroundService), staging to an app-private
     * `.partial` cache file and committing to [openOutput] ONLY after exact byte-length verification.
     */
    fun startSftpDownload(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit = {},
        onComplete: (Result<Unit>) -> Unit,
    ) {
        cancelSftpTransfer(sessionId)
        val job = serviceScope.launch {
            val result = try {
                downloadSftpStream(
                    sessionId = sessionId,
                    remoteFilePath = remoteFilePath,
                    fileName = fileName,
                    openOutput = openOutput,
                    onCleanupFailedOutput = onCleanupFailedOutput,
                )
            } catch (ce: CancellationException) {
                runCatching { onCleanupFailedOutput() }
                Result.failure(ce)
            }
            withContext(Dispatchers.Main.immediate) {
                onComplete(result)
            }
        }
        activeTransfers[sessionId] = job
    }

    suspend fun uploadSftpStream(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean = false,
        openInput: () -> InputStream?,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        val cleanName = sanitizeSingleFileName(fileName)
            ?: return@withContext Result.failure(IllegalArgumentException(localText(R.string.upload_name_invalid)))
        val targetPath = joinRemotePath(remoteDirPath, cleanName)
        val job = currentCoroutineContext()[Job]
        if (job != null) activeTransfers[sessionId] = job

        updateSession(sessionId) {
            it.copy(
                sftpTransfer = SftpTransferProgress(
                    direction = SftpTransferDirection.UPLOAD,
                    fileName = cleanName,
                    transferredBytes = 0L,
                    totalBytes = totalBytes.coerceAtLeast(0L),
                ),
            )
        }

        try {
            val sftp = ensureSftpSession(sessionId)
            val input = openInput() ?: throw IllegalStateException(localText(R.string.upload_source_failed))
            val expectedBytes = totalBytes.takeIf { it > 0L }
            val uploadHandle = coreBridge.beginUpload(
                sftp = sftp,
                remotePath = targetPath,
                expectedBytes = expectedBytes,
                allowLegacyOverwrite = allowLegacyOverwrite,
            )
            try {
                input.use { stream ->
                    val buffer = ByteArray(STREAM_CHUNK_BYTES)
                    var written = 0L
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val read = stream.read(buffer)
                        if (read <= 0) break
                        val chunk = if (read == buffer.size) buffer.copyOf() else buffer.copyOf(read)
                        written = uploadHandle.writeChunk(chunk).toLong()
                        updateSession(sessionId) {
                            it.copy(
                                sftpTransfer = SftpTransferProgress(
                                    direction = SftpTransferDirection.UPLOAD,
                                    fileName = cleanName,
                                    transferredBytes = written,
                                    totalBytes = totalBytes.coerceAtLeast(written),
                                ),
                            )
                        }
                    }
                }
                currentCoroutineContext().ensureActive()
                uploadHandle.finish()
            } catch (t: Throwable) {
                runCatching { uploadHandle.abort() }
                throw t
            } finally {
                runCatching { uploadHandle.close() }
            }
            openOrRefreshSftp(sessionId, remoteDirPath)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: OrbitCoreException.SftpNonAtomicUnsupported) {
            Result.failure(SftpLegacyNonAtomicOverwriteRequiredException())
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            if (job != null) activeTransfers.remove(sessionId, job)
            updateSession(sessionId) { it.copy(sftpTransfer = null) }
        }
    }

    suspend fun downloadSftpStream(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit = {},
    ): Result<Unit> = withContext(Dispatchers.IO) {
        val job = currentCoroutineContext()[Job]
        if (job != null) activeTransfers[sessionId] = job
        val stagingDir = File(cacheDir, "sftp_staging")

        try {
            val sftp = ensureSftpSession(sessionId)
            val downloadHandle = coreBridge.beginDownload(sftp, remoteFilePath)
            executeStagedVerifiedDownload(
                stagingDir = stagingDir,
                downloadHandle = downloadHandle,
                chunkBytes = STREAM_CHUNK_BYTES,
                onProgress = { transferred, total ->
                    updateSession(sessionId) {
                        it.copy(
                            sftpTransfer = SftpTransferProgress(
                                direction = SftpTransferDirection.DOWNLOAD,
                                fileName = fileName,
                                transferredBytes = transferred,
                                totalBytes = total,
                            ),
                        )
                    }
                },
                openOutput = openOutput,
                onCleanupFailedOutput = onCleanupFailedOutput,
            )
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            if (job != null) activeTransfers.remove(sessionId, job)
            updateSession(sessionId) { it.copy(sftpTransfer = null) }
        }
    }

    private fun sanitizeSingleFileName(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed == "." || trimmed == ".." || trimmed.length > 255) return null
        if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.any { it.isISOControl() }) return null
        return trimmed
    }

    private fun joinRemotePath(parentPath: String, leafName: String): String {
        val cleanParent = parentPath.ifBlank { "/" }
        return if (cleanParent.endsWith("/")) "$cleanParent$leafName" else "$cleanParent/$leafName"
    }

    private fun parentOfRemotePath(path: String): String {
        val trimmed = path.trimEnd('/')
        val idx = trimmed.lastIndexOf('/')
        return if (idx <= 0) "/" else trimmed.substring(0, idx)
    }

    private fun updateSession(sessionId: String, transform: (LiveSshSession) -> LiveSshSession) {
        _sessions.update { list -> list.map { if (it.id == sessionId) transform(it) else it } }
    }

    private fun startSelfAndEnterForeground(count: Int) {
        if (count <= 0) return
        val intent = Intent(this, SshSessionService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        enterOrUpdateForeground(count)
    }

    private fun enterOrUpdateForeground(count: Int) {
        if (count <= 0) return
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(count), fgType)
    }

    private fun stopForegroundCompat() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    private fun localText(id: Int, vararg args: Any): String =
        ContextCompat.getContextForLanguage(this).getString(id, *args)

    private fun notificationStrings(): Context {
        val base = ContextCompat.getContextForLanguage(this)
        val tags = notificationLocaleTags?.takeIf { it.isNotBlank() } ?: return base
        val configuration = Configuration(base.resources.configuration)
        configuration.setLocales(LocaleList.forLanguageTags(tags))
        return base.createConfigurationContext(configuration)
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val strings = notificationStrings()
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val label = strings.getString(R.string.service_notif_channel_name)
            val channel = manager.getNotificationChannel(CHANNEL_ID) ?: NotificationChannel(
                CHANNEL_ID, label, NotificationManager.IMPORTANCE_LOW,
            ).apply { setShowBadge(false) }
            // Keep the existing ID and user-selected importance/sound settings.
            channel.name = label
            channel.description = strings.getString(R.string.service_notif_channel_desc)
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(count: Int): Notification {
        val strings = notificationStrings()
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SshSessionService::class.java).apply { action = ACTION_DISCONNECT_ALL },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_terminal)
            .setContentTitle(strings.getString(R.string.service_notif_title))
            .setContentText(strings.getString(R.string.service_notif_body, count))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(contentIntent)
            .addAction(0, strings.getString(R.string.service_notif_disconnect_all), disconnectIntent)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "orbitssh_live_sessions"
        private const val NOTIFICATION_ID = 4102
        private const val STREAM_CHUNK_BYTES = 64 * 1024
        const val ACTION_DISCONNECT_ALL = "com.orbitssh.service.session.DISCONNECT_ALL"
    }
}

internal suspend fun executeStagedVerifiedDownload(
    stagingDir: File,
    downloadHandle: OrbitSftpDownloadInterface,
    chunkBytes: Int = 64 * 1024,
    onProgress: (transferredBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
    openOutput: () -> OutputStream?,
    onCleanupFailedOutput: () -> Unit = {},
) {
    stagingDir.mkdirs()
    val stagingFile = File(stagingDir, "dl-${UUID.randomUUID()}.partial")
    var committedToDestination = false

    try {
        val totalBytes = downloadHandle.totalBytes().toLong()
        if (totalBytes < 0L) {
            throw IllegalStateException("Invalid remote file size")
        }
        onProgress(0L, totalBytes)

        FileOutputStream(stagingFile).use { stageOut ->
            var downloaded = 0L
            while (true) {
                currentCoroutineContext().ensureActive()
                val chunk = downloadHandle.readChunk(chunkBytes.toUInt())
                if (chunk.isEmpty()) break
                stageOut.write(chunk)
                downloaded += chunk.size
                onProgress(downloaded, totalBytes)
            }
            stageOut.flush()
            stageOut.fd.sync()
        }
        currentCoroutineContext().ensureActive()
        val verifiedBytes = downloadHandle.finishVerified().toLong()
        if (verifiedBytes != totalBytes || stagingFile.length() != totalBytes) {
            throw IllegalStateException(
                "Truncated SFTP download: expected $totalBytes bytes, staged ${stagingFile.length()} bytes",
            )
        }

        // Commit verified complete staging file to user's SAF destination
        val output = openOutput() ?: throw IllegalStateException("Unable to open local destination file")
        output.use { dst ->
            FileInputStream(stagingFile).use { src ->
                val copyBuf = ByteArray(chunkBytes)
                var copied = 0L
                while (true) {
                    val n = src.read(copyBuf)
                    if (n <= 0) break
                    dst.write(copyBuf, 0, n)
                    copied += n
                }
                dst.flush()
                if (copied != totalBytes) {
                    throw IllegalStateException("Local write incomplete ($copied / $totalBytes bytes)")
                }
            }
        }
        committedToDestination = true
    } finally {
        runCatching { downloadHandle.closeStream() }
        runCatching { (downloadHandle as? AutoCloseable)?.close() }
        runCatching { stagingFile.delete() }
        if (!committedToDestination) {
            runCatching { onCleanupFailedOutput() }
        }
    }
}
