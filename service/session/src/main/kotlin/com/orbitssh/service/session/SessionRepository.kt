package com.orbitssh.service.session

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.PortForwardRule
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
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withTimeout

interface SessionRepository {
    val sessions: StateFlow<List<LiveSshSession>>
    val activeForwards: StateFlow<Map<String, Int>>

    fun bind()
    fun unbind()

    suspend fun connectAndOpenSession(
        host: HostProfile,
        credential: SshCredential,
        approval: HostKeyApproval,
        theme: TerminalThemeId,
        jumpHost: HostProfile? = null,
        jumpCredential: SshCredential? = null,
    ): LiveSshSession

    fun applyThemeToAll(theme: TerminalThemeId)
    fun sendTextToSession(sessionId: String, text: String)
    fun closeSession(sessionId: String)
    fun disconnectAll()

    suspend fun startLocalForward(rule: PortForwardRule): Result<Int>
    fun stopLocalForward(ruleId: String)

    suspend fun openOrRefreshSftp(sessionId: String, path: String? = null)
    suspend fun readSftpText(sessionId: String, path: String): Result<String>
    suspend fun saveSftpTextAtomic(sessionId: String, path: String, content: String): Result<Unit>
    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit>
}

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidSessionRepository(
    context: Context,
) : SessionRepository {
    private val appContext = context.applicationContext
    private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val serviceRef = MutableStateFlow<SshSessionService?>(null)
    private var bound = false

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            serviceRef.value = (binder as? SshSessionService.LocalBinder)?.getService()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceRef.value = null
        }
    }

    override val sessions: StateFlow<List<LiveSshSession>> = serviceRef
        .flatMapLatest { svc -> svc?.sessions ?: flowOf(emptyList()) }
        .stateIn(repoScope, SharingStarted.Eagerly, emptyList())

    override val activeForwards: StateFlow<Map<String, Int>> = serviceRef
        .flatMapLatest { svc -> svc?.activeForwards ?: flowOf(emptyMap()) }
        .stateIn(repoScope, SharingStarted.Eagerly, emptyMap())

    override fun bind() {
        if (bound) return
        val intent = Intent(appContext, SshSessionService::class.java)
        bound = appContext.bindService(intent, connection, Context.BIND_AUTO_CREATE)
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
    ): LiveSshSession {
        return awaitService().connectAndOpenSession(
            host = host,
            credential = credential,
            approval = approval,
            theme = theme,
            jumpHost = jumpHost,
            jumpCredential = jumpCredential,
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

    override suspend fun openOrRefreshSftp(sessionId: String, path: String?) {
        serviceRef.value?.openOrRefreshSftp(sessionId, path)
    }

    override suspend fun readSftpText(sessionId: String, path: String): Result<String> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.readSftpText(sessionId, path)
    }

    override suspend fun saveSftpTextAtomic(sessionId: String, path: String, content: String): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.saveSftpTextAtomic(sessionId, path, content)
    }

    override suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> {
        val svc = serviceRef.value ?: return Result.failure(IllegalStateException("Service unavailable"))
        return svc.createSftpDir(sessionId, parentPath, name)
    }
}

class NoOpSessionRepository : SessionRepository {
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
    override suspend fun openOrRefreshSftp(sessionId: String, path: String?) = Unit
    override suspend fun readSftpText(sessionId: String, path: String): Result<String> =
        Result.failure(UnsupportedOperationException())

    override suspend fun saveSftpTextAtomic(sessionId: String, path: String, content: String): Result<Unit> =
        Result.failure(UnsupportedOperationException())

    override suspend fun createSftpDir(sessionId: String, parentPath: String, name: String): Result<Unit> =
        Result.failure(UnsupportedOperationException())
}
