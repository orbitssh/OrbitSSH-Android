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
import kotlinx.coroutines.withContext
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSshSession
import java.nio.charset.StandardCharsets
import java.util.UUID

enum class SessionStatus {
    CONNECTED,
    CLOSED,
    ERROR,
}

data class LiveSshSession(
    val id: String,
    val host: HostProfile,
    val sshSession: OrbitSshSession,
    val terminal: OrbitTerminalController,
    val status: SessionStatus = SessionStatus.CONNECTED,
    val closedReason: String? = null,
    val sftpSession: OrbitSftpSession? = null,
    val currentSftpPath: String = "/",
    val sftpEntries: List<RemoteFileEntry> = emptyList(),
    val sftpLoading: Boolean = false,
    val sftpError: String? = null,
)

class SshSessionService : Service() {

    inner class LocalBinder : Binder() {
        fun getService(): SshSessionService = this@SshSessionService
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val coreBridge = OrbitCoreBridge()

    private val _sessions = MutableStateFlow<List<LiveSshSession>>(emptyList())
    val sessions: StateFlow<List<LiveSshSession>> = _sessions.asStateFlow()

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
        updateForegroundNotification()
        return START_STICKY
    }

    override fun onDestroy() {
        disconnectAllInternal()
        serviceScope.cancel()
        super.onDestroy()
    }

    suspend fun connectAndOpenSession(
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        theme: TerminalThemeId,
        cols: Int = 80,
        rows: Int = 24,
    ): LiveSshSession {
        val sshSession = coreBridge.connect(
            host = host.hostname,
            port = host.port,
            username = host.username,
            credential = credential,
            approval = approval,
        )
        val sessionId = "s-${UUID.randomUUID()}"
        val controller = OrbitTerminalController(
            initialCols = cols,
            initialRows = rows,
            initialTheme = theme,
            onSendBytes = { bytes ->
                serviceScope.launch {
                    runCatching { sshSession.writeInput(bytes) }
                }
            },
            onResizePty = { newCols, newRows ->
                serviceScope.launch {
                    runCatching {
                        sshSession.resizePty(
                            cols = newCols.coerceAtLeast(1).toUInt(),
                            rows = newRows.coerceAtLeast(1).toUInt(),
                        )
                    }
                }
            },
        )
        val live = LiveSshSession(
            id = sessionId,
            host = host,
            sshSession = sshSession,
            terminal = controller,
        )
        _sessions.update { it + live }
        startSelfForeground()

        runCatching {
            coreBridge.openShell(
                session = sshSession,
                cols = cols,
                rows = rows,
                onOutput = { data -> controller.appendOutput(data) },
                onClosed = { reason ->
                    controller.markClosed()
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
        serviceScope.launch {
            runCatching { removed.sftpSession?.close() }
            runCatching { removed.sshSession.disconnect() }
            runCatching { removed.sshSession.close() }
        }
        if (_sessions.value.isEmpty()) {
            stopForegroundCompat()
            stopSelf()
        } else {
            updateForegroundNotification()
        }
    }

    fun disconnectAll() {
        disconnectAllInternal()
        stopForegroundCompat()
        stopSelf()
    }

    private fun disconnectAllInternal() {
        val current = _sessions.value
        _sessions.value = emptyList()
        current.forEach { live ->
            live.terminal.markClosed()
            serviceScope.launch {
                runCatching { live.sftpSession?.close() }
                runCatching { live.sshSession.disconnect() }
                runCatching { live.sshSession.close() }
            }
        }
    }

    suspend fun openOrRefreshSftp(sessionId: String, path: String? = null) {
        val current = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        val targetPath = path ?: current.currentSftpPath.ifBlank { "/" }
        updateSession(sessionId) { it.copy(sftpLoading = true, sftpError = null) }
        runCatching {
            val sftp = current.sftpSession ?: withContext(Dispatchers.IO) {
                current.sshSession.openSftp()
            }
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
        val sftp = current.sftpSession ?: withContext(Dispatchers.IO) {
            current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
        }
        return runCatching { coreBridge.readFileText(sftp, path) }
    }

    suspend fun saveSftpTextAtomic(sessionId: String, path: String, content: String): Result<Unit> {
        val current = _sessions.value.firstOrNull { it.id == sessionId }
            ?: return Result.failure(IllegalStateException("Session not found"))
        val sftp = current.sftpSession ?: withContext(Dispatchers.IO) {
            current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
        }
        return runCatching {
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
        val sftp = current.sftpSession ?: withContext(Dispatchers.IO) {
            current.sshSession.openSftp().also { opened ->
                updateSession(sessionId) { it.copy(sftpSession = opened) }
            }
        }
        val fullPath = if (parentPath.endsWith("/")) "$parentPath$cleanName" else "$parentPath/$cleanName"
        return runCatching {
            coreBridge.mkdir(sftp, fullPath)
            openOrRefreshSftp(sessionId, parentPath)
        }
    }

    private fun updateSession(sessionId: String, transform: (LiveSshSession) -> LiveSshSession) {
        _sessions.update { list -> list.map { if (it.id == sessionId) transform(it) else it } }
    }

    private fun startSelfForeground() {
        val intent = Intent(this, SshSessionService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(_sessions.value.size), fgType)
    }

    private fun updateForegroundNotification() {
        val count = _sessions.value.size
        if (count == 0) return
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildNotification(count))
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "OrbitSSH Sessions",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps active SSH sessions alive in the background"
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
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("OrbitSSH")
            .setContentText("$count active SSH session(s)")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentIntent)
            .addAction(0, "Disconnect All", disconnectPending)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "orbitssh_active_sessions"
        const val NOTIFICATION_ID = 1042
        const val ACTION_DISCONNECT_ALL = "com.orbitssh.service.session.DISCONNECT_ALL"
    }
}
