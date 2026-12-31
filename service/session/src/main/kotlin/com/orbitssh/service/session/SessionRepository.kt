package com.orbitssh.service.session

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.KeyboardInteractiveApproval
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.ServerStatsSnapshot
import com.orbitssh.core.model.TerminalThemeId
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withTimeout
import java.io.InputStream
import java.io.OutputStream

interface SessionRepository {
    val sessions: StateFlow<List<LiveSshSession>>
    // Null means there is no currently bound service snapshot (e.g. Activity
    // recreation). Empty non-null means the service actually has no sessions.
    val attachedSessions: StateFlow<List<LiveSshSession>?>? get() = null
    val activeForwards: StateFlow<Map<String, Int>>

    fun bind()
    fun unbind()
    fun refreshNotificationLocale(languageTags: String) = Unit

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
    ): LiveSshSession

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
    ): LiveSshSession

    fun applyThemeToAll(theme: TerminalThemeId)
    fun sendTextToSession(sessionId: String, text: String)
    fun closeSession(sessionId: String)
    fun disconnectAll()

    suspend fun startLocalForward(rule: PortForwardRule): Result<Int>
    fun stopLocalForward(ruleId: String)
    suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot>

    suspend fun openOrRefreshSftp(sessionId: String, path: String? = null)
    suspend fun readSftpText(sessionId: String, path: String): Result<String>
    suspend fun saveSftpTextAtomic(
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean = false,
    ): Result<Unit>
    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit>
    suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String): Result<Unit>
    suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int): Result<Unit>
    suspend fun deleteSftpEntry(sessionId: String, path: String): Result<Unit>
    fun startSftpUpload(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean = false,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    )
    fun startSftpDownload(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit = {},
        onComplete: (Result<Unit>) -> Unit,
    )
    fun cancelSftpTransfer(sessionId: String)
}

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidSessionRepository(
    context: Context,
) : SessionRepository {
    private val appContext = context.applicationContext
    private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val serviceRef = MutableStateFlow<SshSessionService?>(null)
    private var bound = false
    private var notificationLocaleTags: String? = null

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val service = (binder as? SshSessionService.LocalBinder)?.getService()
            serviceRef.value = service
            notificationLocaleTags?.let { service?.refreshNotificationLocale(it) }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceRef.value = null
        }
    }

    override val attachedSessions: StateFlow<List<LiveSshSession>?> = serviceRef
        .flatMapLatest<SshSessionService?, List<LiveSshSession>?> { svc -> svc?.sessions ?: flowOf(null) }
        .stateIn(repoScope, SharingStarted.Eagerly, null)

    override val sessions: StateFlow<List<LiveSshSession>> = attachedSessions
        .map { it.orEmpty() }
        .stateIn(repoScope, SharingStarted.Eagerly, emptyList())

    override val activeForwards: StateFlow<Map<String, Int>> = serviceRef
        .flatMapLatest { svc -> svc?.activeForwards ?: flowOf(emptyMap()) }
        .stateIn(repoScope, SharingStarted.Eagerly, emptyMap())

    override fun bind() {
        if (bound) return
        val intent = Intent(appContext, SshSessionService::class.java)
        bound = appContext.bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    override fun refreshNotificationLocale(languageTags: String) {
        notificationLocaleTags = languageTags
        serviceRef.value?.refreshNotificationLocale(languageTags)
    }

    override fun unbind() {
        if (!bound) return
        runCatching { appContext.unbindService(connection) }
        bound = false
        serviceRef.value = null
    }

    private suspend fun awaitService(): SshSessionService {
        serviceRef.value?.let { return it }
        bind()
        return withTimeout(5_000L) {
            serviceRef.filterNotNull().first()
        }
    }

    override suspend fun connectAndOpenSession(
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        theme: TerminalThemeId,
        jumpHost: HostProfile?,
        jumpCredential: SshCredential?,
        hostTotpUri: String?,
        jumpTotpUri: String?,
        interactiveApproval: KeyboardInteractiveApproval?,
    ): LiveSshSession {
        return awaitService().connectAndOpenSession(
            host = host,
            credential = credential,
            approval = approval,
            theme = theme,
            jumpHost = jumpHost,
            jumpCredential = jumpCredential,
            hostTotpUri = hostTotpUri,
            jumpTotpUri = jumpTotpUri,
            interactiveApproval = interactiveApproval,
        )
    }

    override suspend fun reconnectSession(
        sessionId: String,
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        jumpHost: HostProfile?,
        jumpCredential: SshCredential?,
        hostTotpUri: String?,
        jumpTotpUri: String?,
        interactiveApproval: KeyboardInteractiveApproval?,
    ): LiveSshSession {
        return awaitService().reconnectSession(
            sessionId = sessionId,
            host = host,
            credential = credential,
            approval = approval,
            jumpHost = jumpHost,
            jumpCredential = jumpCredential,
            hostTotpUri = hostTotpUri,
            jumpTotpUri = jumpTotpUri,
            interactiveApproval = interactiveApproval,
        )
    }

    override fun applyThemeToAll(theme: TerminalThemeId) {
        serviceRef.value?.applyThemeToAll(theme)
    }

    override fun sendTextToSession(sessionId: String, text: String) {
        serviceRef.value?.sendTextToSession(sessionId, text)
    }

    override fun closeSession(sessionId: String) {
        serviceRef.value?.closeSession(sessionId)
    }

    override fun disconnectAll() {
        serviceRef.value?.disconnectAll()
    }

    override suspend fun startLocalForward(rule: PortForwardRule): Result<Int> {
        return runCatching { awaitService() }.fold(
            onSuccess = { it.startLocalForward(rule) },
            onFailure = { Result.failure(it) },
        )
    }

    override fun stopLocalForward(ruleId: String) {
        serviceRef.value?.stopLocalForward(ruleId)
    }

    override suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.probeServerStats(sessionId)
    }

    override suspend fun openOrRefreshSftp(sessionId: String, path: String?) {
        serviceRef.value?.openOrRefreshSftp(sessionId, path)
    }

    override suspend fun readSftpText(sessionId: String, path: String): Result<String> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.readSftpText(sessionId, path)
    }

    override suspend fun saveSftpTextAtomic(
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean,
    ): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.saveSftpTextAtomic(sessionId, path, content, allowLegacyOverwrite)
    }

    override suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.createSftpDir(sessionId, parentPath, name)
    }

    override suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.renameSftpEntry(sessionId, oldPath, newName)
    }

    override suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.chmodSftpEntry(sessionId, path, octalMode)
    }

    override suspend fun deleteSftpEntry(sessionId: String, path: String): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.deleteSftpEntry(sessionId, path)
    }

    override fun startSftpUpload(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) {
        val svc = serviceRef.value
        if (svc == null) {
            onComplete(Result.failure(IllegalStateException("Service unavailable")))
            return
        }
        svc.startSftpUpload(
            sessionId = sessionId,
            remoteDirPath = remoteDirPath,
            fileName = fileName,
            totalBytes = totalBytes,
            allowLegacyOverwrite = allowLegacyOverwrite,
            openInput = openInput,
            onComplete = onComplete,
        )
    }

    override fun startSftpDownload(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit,
        onComplete: (Result<Unit>) -> Unit,
    ) {
        val svc = serviceRef.value
        if (svc == null) {
            runCatching { onCleanupFailedOutput() }
            onComplete(Result.failure(IllegalStateException("Service unavailable")))
            return
        }
        svc.startSftpDownload(
            sessionId = sessionId,
            remoteFilePath = remoteFilePath,
            fileName = fileName,
            openOutput = openOutput,
            onCleanupFailedOutput = onCleanupFailedOutput,
            onComplete = onComplete,
        )
    }

    override fun cancelSftpTransfer(sessionId: String) {
        serviceRef.value?.cancelSftpTransfer(sessionId)
    }
}

open class NoOpSessionRepository : SessionRepository {
    override val sessions: StateFlow<List<LiveSshSession>> = MutableStateFlow(emptyList())
    override val activeForwards: StateFlow<Map<String, Int>> = MutableStateFlow(emptyMap())
    var disconnectAllCount: Int = 0
        private set

    override fun bind() = Unit
    override fun unbind() = Unit

    override suspend fun connectAndOpenSession(
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        theme: TerminalThemeId,
        jumpHost: HostProfile?,
        jumpCredential: SshCredential?,
        hostTotpUri: String?,
        jumpTotpUri: String?,
        interactiveApproval: KeyboardInteractiveApproval?,
    ): LiveSshSession {
        credential.close()
        jumpCredential?.close()
        throw UnsupportedOperationException("NoOpSessionRepository")
    }

    override suspend fun reconnectSession(
        sessionId: String,
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        jumpHost: HostProfile?,
        jumpCredential: SshCredential?,
        hostTotpUri: String?,
        jumpTotpUri: String?,
        interactiveApproval: KeyboardInteractiveApproval?,
    ): LiveSshSession {
        credential.close()
        jumpCredential?.close()
        throw UnsupportedOperationException("NoOpSessionRepository")
    }

    override fun applyThemeToAll(theme: TerminalThemeId) = Unit
    override fun sendTextToSession(sessionId: String, text: String) = Unit
    override fun closeSession(sessionId: String) = Unit
    override fun disconnectAll() {
        disconnectAllCount++
    }

    override suspend fun startLocalForward(rule: PortForwardRule): Result<Int> =
        Result.failure(UnsupportedOperationException())

    override fun stopLocalForward(ruleId: String) = Unit
    override suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot> =
        Result.failure(UnsupportedOperationException())
    override suspend fun openOrRefreshSftp(sessionId: String, path: String?) = Unit
    override suspend fun readSftpText(sessionId: String, path: String): Result<String> =
        Result.failure(UnsupportedOperationException())

    override suspend fun saveSftpTextAtomic(
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean,
    ): Result<Unit> = Result.failure(UnsupportedOperationException())

    override suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> =
        Result.failure(UnsupportedOperationException())

    override suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String): Result<Unit> =
        Result.failure(UnsupportedOperationException())

    override suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int): Result<Unit> =
        Result.failure(UnsupportedOperationException())

    override suspend fun deleteSftpEntry(sessionId: String, path: String): Result<Unit> =
        Result.failure(UnsupportedOperationException())

    override fun startSftpUpload(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) = onComplete(Result.failure(UnsupportedOperationException()))

    override fun startSftpDownload(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit,
        onComplete: (Result<Unit>) -> Unit,
    ) = onComplete(Result.failure(UnsupportedOperationException()))

    override fun cancelSftpTransfer(sessionId: String) = Unit
}
