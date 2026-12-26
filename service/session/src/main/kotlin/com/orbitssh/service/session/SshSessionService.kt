package com.orbitssh.service.session

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.terminal.OrbitTerminalController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.orbitssh_core.OrbitPortForward
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSshSession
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

    private val _sessions = MutableStateFlow<List<LiveSshSession>>(emptyList())
    val sessions: StateFlow<List<LiveSshSession>> = _sessions.asStateFlow()

    private val _activeForwards = MutableStateFlow<Map<String, Int>>(emptyMap())
    val activeForwards: StateFlow<Map<String, Int>> = _activeForwards.asStateFlow()

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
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

            runCatching {
                coreBridge.openShell(
                    session = sshSession,
                    cols = cols,
                    rows = rows,
                    onOutput = { data -> controller.appendOutput(data) },
                    onClosed = { reason ->
                        controller.markClosed()
                        writer.close()
                        stopForwardsForSession(sessionId)
                        val msg = "\r\n\u001B[90m[Session closed: $reason]\u001B[0m\r\n"
                        controller.appendOutput(msg.toByteArray(StandardCharsets.UTF_8))
                        _sessions.update { list ->
                            list.map {
                                if (it.id == sessionId) {
                                    it.copy(status = SessionStatus.CLOSED, closedReason = reason)
                                } else {
                                    it
                                }
                            }
                        }
                    },
                )
            }.onFailure { err ->
                controller.markClosed()
                writer.close()
                _sessions.update { list ->
                    list.map {
                        if (it.id == sessionId) {
                            it.copy(status = SessionStatus.ERROR, closedReason = err.message)
                        } else {
                            it
                        }
                    }
                }
            }
            return live
        } catch (t: Throwable) {
            if (jumpSession != null) {
                runCatching { jumpSession.disconnect() }
                runCatching { jumpSession.close() }
            }
            throw t
        }
    }

    fun applyThemeToAll(theme: TerminalThemeId) {
        _sessions.value.forEach { it.terminal.applyTheme(theme) }
    }

    fun sendTextToSession(sessionId: String, text: String) {
        val session = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        session.terminal.sendRawText(text)
    }

    fun closeSession(sessionId: String) {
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
            val handle = coreBridge.startLocalForward(
                session = live.sshSession,
                bindHost = rule.bindHost,
                localPort = rule.localPort,
                remoteHost = rule.remoteHost,
                remotePort = rule.remotePort,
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

    suspend fun openOrRefreshSftp(sessionId: String, path: String? = null) {
        val current = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        val targetPath = path ?: current.currentSftpPath.ifBlank { "/" }
        updateSession(sessionId) { it.copy(sftpLoading = true, sftpError = null) }
        runCatching {
            val sftp = current.sftpSession ?: current.sshSession.openSftp()
            val entries = coreBridge.listDir(sftp, targetPath)
            sftp to entries
        }.onSuccess { (sftp, entries) ->
            updateSession(sessionId) {
                it.copy(
                    sftpSession = sftp,
                    currentSftpPath = targetPath,
                    sftpEntries = entries,
                    sftpLoading = false,
                    sftpError = null,
                )
            }
        }.onFailure { err ->
            updateSession(sessionId) {
                it.copy(sftpLoading = false, sftpError = err.message ?: "SFTP error")
            }
        }
    }

    suspend fun readSftpText(sessionId: String, path: String): Result<String> {
        val current = _sessions.value.firstOrNull { it.id == sessionId }
            ?: return Result.failure(IllegalStateException("Session not found"))
        return runCatching {
            val sftp = current.sftpSession ?: current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
            coreBridge.readFileText(sftp, path)
        }
    }

    suspend fun saveSftpTextAtomic(sessionId: String, path: String, content: String): Result<Unit> {
        val current = _sessions.value.firstOrNull { it.id == sessionId }
            ?: return Result.failure(IllegalStateException("Session not found"))
        return runCatching {
            val sftp = current.sftpSession ?: current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
            coreBridge.writeFileAtomic(sftp, path, content.toByteArray(StandardCharsets.UTF_8))
        }
    }

    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> {
        val cleanName = name.trim()
        if (cleanName.isEmpty() || cleanName == "." || cleanName == ".." || cleanName.contains('/')) {
            return Result.failure(IllegalArgumentException("Invalid directory name"))
        }
        val current = _sessions.value.firstOrNull { it.id == sessionId }
            ?: return Result.failure(IllegalStateException("Session not found"))
        val fullPath = if (parentPath.endsWith("/")) "$parentPath$cleanName" else "$parentPath/$cleanName"
        return runCatching {
            val sftp = current.sftpSession ?: current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
            coreBridge.mkdir(sftp, fullPath)
            openOrRefreshSftp(sessionId, parentPath)
        }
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

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.service_notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.service_notif_channel_desc)
                setShowBadge(false)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(count: Int): Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val disconnectIntent = Intent(this, SshSessionService::class.java).apply {
            action = ACTION_DISCONNECT_ALL
        }
        val disconnectPending = PendingIntent.getService(
            this,
            1,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_terminal)
            .setContentTitle(getString(R.string.service_notif_title))
            .setContentText(getString(R.string.service_notif_body, count))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentIntent)
            .addAction(0, getString(R.string.service_notif_disconnect_all), disconnectPending)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "orbitssh_active_sessions"
        const val NOTIFICATION_ID = 1042
        const val ACTION_DISCONNECT_ALL = "com.orbitssh.service.session.DISCONNECT_ALL"
    }
}
