package com.orbitssh.mobile.ui

import android.content.Context
import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.KeyboardInteractiveApproval
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.bridge.SshInteractivePromptItem
import com.orbitssh.core.model.AppPreferences
import com.orbitssh.core.model.CloudBackupVersionItem
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.HostFilter
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostKeyTrustOutcome
import com.orbitssh.core.model.HostPolicy
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.KnownHostPin
import com.orbitssh.core.model.OrbitCloudAccountState
import com.orbitssh.core.model.OrbitTeamSummary
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.model.ServerStatsSnapshot
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.SshKeyAlgorithmOption
import com.orbitssh.core.model.TeamSharedHost
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.model.VaultSection
import com.orbitssh.core.storage.AppLockVerifier
import com.orbitssh.core.storage.SqliteVaultStorage
import com.orbitssh.core.storage.UnlockMatch
import com.orbitssh.core.storage.VaultStorage
import com.orbitssh.mobile.BuildConfig
import com.orbitssh.mobile.cloud.CloudBrowserInteraction
import com.orbitssh.mobile.cloud.HttpsOrbitCloudTransport
import com.orbitssh.mobile.cloud.VerificationStage
import com.orbitssh.mobile.cloud.OrbitCloudErrorCode
import com.orbitssh.mobile.cloud.OrbitCloudException
import com.orbitssh.mobile.cloud.OrbitCloudSyncEngine
import com.orbitssh.mobile.cloud.OrbitCloudTransport
import com.orbitssh.service.session.AndroidSessionRepository
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.SessionRepository
import kotlinx.coroutines.CancellationException
import com.orbitssh.core.storage.WorkspaceAccess
import com.orbitssh.mobile.cloud.BrowserResume
import kotlinx.coroutines.async
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Job
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import uniffi.orbitssh_core.HostKeyDecision
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.util.UUID

enum class MainTab {
    HOSTS,
    SESSIONS,
    VAULT,
    SETTINGS,
}

data class PendingConnectRequest(
    val host: HostProfile,
    val openSftp: Boolean,
    val jumpHost: HostProfile?,
    val reconnectSessionId: String? = null,
)

data class PendingInteractivePromptState(
    val host: String,
    val name: String,
    val instructions: String,
    val prompts: List<SshInteractivePromptItem>,
    internal val response: CompletableDeferred<List<String>>,
)

data class PendingTeamConnectRequest(
    val teamHost: TeamSharedHost,
    val openSftp: Boolean,
)

data class PendingCloudMfaState(
    val email: String,
    val challenge: String,
    val methods: List<String>,
)

data class PendingTofuState(
    val host: String,
    val port: Int,
    val trustKey: String,
    val algorithm: String,
    val fingerprintSha256: String,
    internal val decision: CompletableDeferred<HostKeyDecision>,
)

data class KeyChangedAlertState(
    val host: String,
    val port: Int,
    val pinnedFingerprint: String,
    val actualFingerprint: String,
)

data class CloudErrorMessages(
    val invalidCredentials: String,
    val invalidMfa: String,
    val sessionExpired: String,
    val syncNotEnabled: String,
    val badMasterPassword: String,
    val conflict: String,
    val rateLimited: String,
    val verificationUnavailable: String = invalidCredentials,
)

data class OrbitUiState(
    val vaultLoaded: Boolean = false,
    val currentTab: MainTab = MainTab.HOSTS,
    val workspaceLocked: Boolean = false,
    val alternateWorkspaceActive: Boolean = false,
    val hasPrimaryLockPassword: Boolean = false,
    val hasDuressPassword: Boolean = false,
    val autoLockTimeoutSeconds: Int = 60,
    val hostFilter: HostFilter = HostFilter.ALL,
    val hostGroup: HostGroup = HostGroup.ALL,
    val hostQuery: String = "",
    val hosts: List<HostProfile> = emptyList(),
    val knownHostPins: Map<String, KnownHostPin> = emptyMap(),
    val vaultSection: VaultSection = VaultSection.KEYCHAIN,
    val keys: List<KeychainKey> = emptyList(),
    val passwords: List<KeychainPassword> = emptyList(),
    val snippets: List<SnippetItem> = emptyList(),
    val forwards: List<PortForwardRule> = emptyList(),
    val terminalTheme: TerminalThemeId = TerminalThemeId.MIDNIGHT,
    val terminalFontSizeSp: Int = 13,
    val biometricEnabled: Boolean = false,
    val sftpShowHiddenFiles: Boolean = false,
    val coreVersion: String = "...",
    val generatingKey: Boolean = false,
    val activeSessionId: String? = null,
    val activeSessionSftpMode: Boolean = false,
    val reconnectingSessionId: String? = null,
    val pendingConnect: PendingConnectRequest? = null,
    val pendingTeamConnect: PendingTeamConnectRequest? = null,
    val connectBusy: Boolean = false,
    val connectError: String? = null,
    val tofuPrompt: PendingTofuState? = null,
    val interactivePrompt: PendingInteractivePromptState? = null,
    val keyChangedAlert: KeyChangedAlertState? = null,
    val cloudAccount: OrbitCloudAccountState? = null,
    val hasSavedCloudMasterPassword: Boolean = false,
    val duressCloudAction: DuressCloudAction = DuressCloudAction.NONE,
    val hasDuressCloudTicket: Boolean = false,
    val cloudHistoryVersions: List<CloudBackupVersionItem> = emptyList(),
    val cloudHistoryLoading: Boolean = false,
    val cloudBusy: Boolean = false,
    val resumeBrowserLogin: Boolean = false,
    val cloudMfaChallenge: PendingCloudMfaState? = null,
    val teams: List<OrbitTeamSummary> = emptyList(),
    val teamSharedHosts: List<TeamSharedHost> = emptyList(),
    val bannerMessage: String? = null,
) {
    val visibleHosts: List<HostProfile>
        get() = if (alternateWorkspaceActive) {
            emptyList()
        } else {
            HostPolicy.filterHosts(hosts, hostFilter, hostGroup, hostQuery)
        }

    val visibleTeamHosts: List<TeamSharedHost>
        get() {
            if (alternateWorkspaceActive || hostFilter != HostFilter.ALL) return emptyList()
            val q = hostQuery.trim()
            if (q.isEmpty()) return teamSharedHosts
            return teamSharedHosts.filter { th ->
                th.name.contains(q, ignoreCase = true) ||
                    th.hostname.contains(q, ignoreCase = true) ||
                    th.username.contains(q, ignoreCase = true) ||
                    th.teamName.contains(q, ignoreCase = true)
            }
        }
}

class OrbitViewModel(
    private val storage: VaultStorage,
    private val sessionRepo: SessionRepository,
    private val coreBridge: OrbitCoreBridge = OrbitCoreBridge(),
    cloudTransport: OrbitCloudTransport = HttpsOrbitCloudTransport(),
    private val clockElapsedMs: () -> Long = { SystemClock.elapsedRealtime() },
    ioDispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val workspaceAccess: WorkspaceAccess = WorkspaceAccess(),
) : ViewModel() {

    private val _state = MutableStateFlow(OrbitUiState())
    val state: StateFlow<OrbitUiState> = _state.asStateFlow()

    private var operations = SupervisorJob(viewModelScope.coroutineContext[Job])
    private val primaryScope: CoroutineScope get() = CoroutineScope(
        viewModelScope.coroutineContext + operations + workspaceAccess.lease(),
    )
    private val resumeSlot = BrowserResume()
    private var backgroundTimer: Job? = null
    private var primaryBiometric = false
    private var loginGeneration = 0L
    private val loginInteraction = CloudBrowserInteraction()
    val cloudBrowserPrompt = loginInteraction.prompt
    private var cloudLoginJob: Job? = null
    fun cloudBrowserOpened() = loginInteraction.browserOpened()
    fun continueCloudVerification() {
        if (workspaceAccess.isPrimary() && backgroundedAtElapsedMs == null) loginInteraction.check()
    }
    fun cancelCloudVerification() {
        invalidateLogin(preserveResume = false)
    }
    private fun invalidateLogin(preserveResume: Boolean) {
        workspaceAccess.invalidateLogin()
        loginGeneration++
        val active = cloudLoginJob?.isActive == true
        cloudLoginJob?.cancel()
        loginInteraction.abort()
        cloudLoginJob = null
        if (!preserveResume) resumeSlot.clear()
        if (active || _state.value.resumeBrowserLogin) _state.update {
            it.copy(cloudBusy = if (active) false else it.cloudBusy, resumeBrowserLogin = false)
        }
    }
    fun unlockGeneration(): Long = workspaceAccess.generation()


    private val cloudEngine = OrbitCloudSyncEngine(
        storage = storage,
        coreBridge = coreBridge,
        transport = cloudTransport,
        appVersion = BuildConfig.VERSION_NAME,
        workspace = workspaceAccess,
        browserResume = resumeSlot,
        approveLogin = { challenge ->
            if (_state.value.workspaceLocked || _state.value.alternateWorkspaceActive) throw CancellationException()
            loginInteraction.awaitApproval(challenge, browserAlreadyOpened = resumeSlot.previouslyOpened(challenge)) {
                cloudTransport.pollLoginVerification(challenge)
            }
            if (backgroundedAtElapsedMs != null || !workspaceAccess.isPrimary()) throw CancellationException()
        },
    )

    private suspend fun publishPrimary(update: (OrbitUiState) -> OrbitUiState) {
        val ctx = currentCoroutineContext()
        workspaceAccess.commit(ctx) { _state.update(update) }
    }

    val sessions: StateFlow<List<LiveSshSession>> = state.combine(sessionRepo.sessions) { s, items ->
        if (s.vaultLoaded && !s.workspaceLocked && !s.alternateWorkspaceActive) items else emptyList()
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())
    val activeForwards: StateFlow<Map<String, Int>> = state.combine(sessionRepo.activeForwards) { s, items ->
        if (s.vaultLoaded && !s.workspaceLocked && !s.alternateWorkspaceActive) items else emptyMap()
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyMap())

    private var backgroundedAtElapsedMs: Long? = null

    init {
        viewModelScope.launch(ioDispatcher) {
            // Verify lock metadata before materializing any primary-vault rows, even briefly.
            try {
                val lock = storage.loadLockSettings()
                primaryBiometric = lock.biometric
                if (lock.enabled) {
                    _state.update { it.copy(vaultLoaded = true, workspaceLocked = true, hasPrimaryLockPassword = true,
                        biometricEnabled = lock.biometric, autoLockTimeoutSeconds = lock.timeoutSeconds) }
                } else {
                    workspaceAccess.transition(true)
                    withContext(workspaceAccess.lease()) { reloadFromStorage() }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                workspaceAccess.transition(false)
                _state.update { OrbitUiState(vaultLoaded = true, workspaceLocked = true,
                    hasPrimaryLockPassword = true, coreVersion = it.coreVersion) }
            }
        }
        viewModelScope.launch(ioDispatcher) {
            val ver = coreBridge.loadCoreVersion()
            _state.update { it.copy(coreVersion = ver) }
        }
    }

    private suspend fun reloadFromStorage() {
        val snap = storage.loadSnapshot()
        val ctx = currentCoroutineContext()
        workspaceAccess.commit(ctx) {
            primaryBiometric = snap.preferences.biometricEnabled
            _state.update { cur ->
                cur.copy(
                    vaultLoaded = true,
                    hosts = snap.hosts,
                    knownHostPins = snap.knownHostPins,
                    keys = snap.keys,
                    passwords = snap.passwords,
                    snippets = snap.snippets,
                    forwards = snap.forwards,
                    terminalTheme = snap.preferences.terminalTheme,
                    terminalFontSizeSp = snap.preferences.terminalFontSizeSp,
                    biometricEnabled = snap.preferences.biometricEnabled,
                    autoLockTimeoutSeconds = snap.preferences.autoLockTimeoutSeconds,
                    sftpShowHiddenFiles = snap.preferences.sftpShowHiddenFiles,
                    hasPrimaryLockPassword = snap.hasPrimaryLockPassword,
                    hasDuressPassword = snap.hasDuressPassword,
                    cloudAccount = snap.cloudAccount,
                    hasSavedCloudMasterPassword = snap.hasSavedCloudMasterPassword,
                    duressCloudAction = snap.duressCloudAction,
                    hasDuressCloudTicket = snap.hasDuressCloudTicket,
                    workspaceLocked = false,
                )
            }
        }
    }

    fun bindSessions() = sessionRepo.bind()
    fun unbindSessions() = sessionRepo.unbind()

    private fun waitingInBrowser() = cloudBrowserPrompt.value?.stage in setOf(
        VerificationStage.AWAITING_USER, VerificationStage.NOT_READY, VerificationStage.CHECK_FAILED,
    )
    fun onAppBackgrounded() {
        if (backgroundedAtElapsedMs != null) return
        backgroundedAtElapsedMs = clockElapsedMs()
        // A cleared dialog can mean the proof succeeded but /login or /me is still in flight.
        if (!waitingInBrowser() && cloudLoginJob?.isActive == true) cancelCloudVerification()
        val s = _state.value
        if (s.hasPrimaryLockPassword && !s.workspaceLocked) {
            val epoch = workspaceAccess.generation()
            backgroundTimer = viewModelScope.launch {
                delay(s.autoLockTimeoutSeconds * 1_000L)
                if (backgroundedAtElapsedMs != null && workspaceAccess.generation() == epoch) autoLock()
            }
        }
    }

    private fun autoLock() {
        val keep = workspaceAccess.isPrimary() && waitingInBrowser()
        if (keep) {
            resumeSlot.detach()
            val lifetime = resumeSlot.remainingMs()
            viewModelScope.launch {
                delay(lifetime)
                if (!resumeSlot.hasDetached()) _state.update { it.copy(resumeBrowserLogin = false) }
            }
        }
        closeWorkspace(locked = true, preserveResume = keep)
    }

    fun onAppForegrounded() {
        val bgAt = backgroundedAtElapsedMs ?: return
        backgroundTimer?.cancel()
        val s = _state.value
        if (s.hasPrimaryLockPassword && !s.workspaceLocked &&
            clockElapsedMs() - bgAt >= s.autoLockTimeoutSeconds * 1_000L) autoLock()
        backgroundedAtElapsedMs = null
    }

    fun selectTab(tab: MainTab) {
        if (tab != MainTab.SETTINGS && _state.value.currentTab == MainTab.SETTINGS) cancelCloudVerification()
        _state.update { it.copy(currentTab = tab) }
    }
    fun setHostFilter(filter: HostFilter) = _state.update { it.copy(hostFilter = filter) }
    fun setHostGroup(group: HostGroup) = _state.update { it.copy(hostGroup = group) }
    fun setHostQuery(query: String) = _state.update { it.copy(hostQuery = query) }
    fun clearBanner() = _state.update { it.copy(bannerMessage = null) }
    fun postBanner(msg: String) { if (workspaceAccess.isPrimary()) _state.update { it.copy(bannerMessage = msg) } }

    fun toggleFavorite(hostId: String) {
        if (!workspaceAccess.isPrimary()) return
        val target = _state.value.hosts.firstOrNull { it.id == hostId } ?: return
        val updated = target.copy(favorite = !target.favorite)
        saveHost(updated)
    }

    fun saveHost(host: HostProfile) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s ->
            val exists = s.hosts.any { it.id == host.id }
            val next = if (exists) s.hosts.map { if (it.id == host.id) host else it } else listOf(host) + s.hosts
            s.copy(hosts = next)
        }
        primaryScope.launch { storage.upsertHost(host) }
    }

    fun saveHostWithTotp(
        host: HostProfile,
        rawTotpInput: String,
        clearTotp: Boolean,
        invalidTotpMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        val trimmedTotp = rawTotpInput.trim()
        if (!clearTotp && trimmedTotp.isEmpty()) {
            saveHost(host)
            return
        }
        primaryScope.launch {
            if (clearTotp) {
                storage.clearHostTotpUri(host.id)
                val updated = host.copy(hasTotp = false)
                storage.upsertHost(updated)
                publishPrimary { s ->
                    val exists = s.hosts.any { it.id == updated.id }
                    val next = if (exists) s.hosts.map { if (it.id == updated.id) updated else it } else listOf(updated) + s.hosts
                    s.copy(hosts = next)
                }
                return@launch
            }
            val normalized = try {
                coreBridge.normalizeTotpUri(host.name, trimmedTotp)
            } catch (_: Throwable) {
                postBanner(invalidTotpMessage)
                return@launch
            }
            val uriBytes = normalized.toByteArray(StandardCharsets.UTF_8)
            try {
                storage.saveHostTotpUri(host.id, uriBytes)
                val updated = host.copy(hasTotp = true)
                storage.upsertHost(updated)
                publishPrimary { s ->
                    val exists = s.hosts.any { it.id == updated.id }
                    val next = if (exists) s.hosts.map { if (it.id == updated.id) updated else it } else listOf(updated) + s.hosts
                    s.copy(hosts = next)
                }
            } finally {
                uriBytes.fill(0)
            }
        }
    }

    fun copyHostTotpCode(
        hostId: String,
        onCodeReady: (code: String, secondsRemaining: Int) -> Unit,
        errorMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        primaryScope.launch {
            val uriBytes = storage.readHostTotpUriUtf8(hostId)
            if (uriBytes == null) {
                postBanner(errorMessage)
                return@launch
            }
            try {
                val uri = String(uriBytes, StandardCharsets.UTF_8)
                val result = coreBridge.computeHostTotpCode(uri)
                onCodeReady(result.code, result.secondsRemaining.toInt())
            } catch (_: Throwable) {
                postBanner(errorMessage)
            } finally {
                uriBytes.fill(0)
            }
        }
    }

    fun importOpenSshConfig(
        configText: String,
        importedFmt: (Int) -> String,
        emptyMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        val raw = configText.trim()
        if (raw.isEmpty()) {
            postBanner(emptyMessage)
            return
        }
        primaryScope.launch {
            val parsed = runCatching { coreBridge.parseSshConfig(raw) }.getOrDefault(emptyList())
            if (parsed.isEmpty()) {
                postBanner(emptyMessage)
                return@launch
            }
            val existingHosts = _state.value.hosts
            val aliasToId = linkedMapOf<String, String>()
            existingHosts.forEach { h ->
                aliasToId.putIfAbsent(h.name.lowercase(), h.id)
                aliasToId.putIfAbsent(h.hostname.lowercase(), h.id)
            }
            val pending = parsed.map { entry ->
                val id = "h-${UUID.randomUUID()}"
                aliasToId[entry.alias.lowercase()] = id
                entry to id
            }
            val createdHosts = pending.map { (entry, id) ->
                val jumpId = entry.proxyJumpAlias
                    ?.let { aliasToId[it.lowercase()] }
                    ?.takeIf { it != id }
                HostProfile(
                    id = id,
                    name = entry.alias,
                    hostname = entry.hostname,
                    port = entry.port.coerceIn(1, 65535),
                    username = entry.username,
                    group = HostGroup.PRODUCTION,
                    tags = listOf("ssh-config"),
                    jumpHostId = jumpId,
                )
            }
            createdHosts.forEach { h -> storage.upsertHost(h) }
            publishPrimary { s ->
                s.copy(
                    hosts = createdHosts + s.hosts,
                    bannerMessage = importedFmt(createdHosts.size),
                )
            }
        }
    }

    fun deleteHost(hostId: String) {
        if (!workspaceAccess.isPrimary()) return
        sessionRepo.sessions.value.filter { it.host.id == hostId }.forEach {
            sessionRepo.closeSession(it.id)
        }
        _state.update { s ->
            s.copy(
                hosts = s.hosts.filterNot { it.id == hostId }
                    .map { if (it.jumpHostId == hostId) it.copy(jumpHostId = null) else it },
                forwards = s.forwards.filterNot { it.hostId == hostId },
            )
        }
        primaryScope.launch { storage.deleteHost(hostId) }
    }

    fun createNewHost(
        name: String,
        hostname: String,
        port: Int,
        username: String,
        group: HostGroup,
        tagsCsv: String,
        authKeyId: String?,
        authPasswordId: String?,
        jumpHostId: String?,
        keepaliveIntervalSecs: Int = 15,
    ): HostProfile {
        val tags = tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return HostProfile(
            id = "h-${UUID.randomUUID()}",
            name = name.trim().ifEmpty { hostname.trim() },
            hostname = hostname.trim(),
            port = port,
            username = username.trim(),
            group = group,
            tags = tags,
            authKeyId = authKeyId,
            authPasswordId = authPasswordId,
            jumpHostId = jumpHostId,
            keepaliveIntervalSecs = keepaliveIntervalSecs.coerceIn(0, 300),
        )
    }

    fun checkHostKey(trustKey: String, fingerprintSha256: String): HostKeyTrustOutcome {
        return HostPolicy.evaluateHostKey(_state.value.knownHostPins, trustKey, fingerprintSha256)
    }

    fun pinHostKey(trustKey: String, algorithm: String, fingerprintSha256: String) {
        if (!workspaceAccess.isPrimary()) return
        val pin = KnownHostPin(trustKey, algorithm, fingerprintSha256, System.currentTimeMillis())
        _state.update { s -> s.copy(knownHostPins = s.knownHostPins + (trustKey to pin)) }
        primaryScope.launch { storage.pinHostKey(pin) }
    }

    fun revokeHostPin(trustKey: String) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s -> s.copy(knownHostPins = s.knownHostPins - trustKey) }
        primaryScope.launch { storage.deleteHostPin(trustKey) }
    }

    // ---- Connection & Async TOFU Orchestration (Saved Hosts & Ephemeral Team Shared Hosts) ----

    fun beginConnectHost(host: HostProfile, openSftp: Boolean) {
        if (!workspaceAccess.isPrimary()) return
        val jump = host.jumpHostId?.let { jId ->
            _state.value.hosts.firstOrNull { it.id == jId && it.id != host.id }
        }
        _state.update {
            it.copy(
                pendingConnect = PendingConnectRequest(host, openSftp, jump),
                pendingTeamConnect = null,
                connectBusy = false,
                connectError = null,
            )
        }
    }

    fun beginConnectTeamHost(teamHost: TeamSharedHost, openSftp: Boolean) {
        if (!workspaceAccess.isPrimary()) return
        if (!teamHost.canConnectSsh) return
        _state.update {
            it.copy(
                pendingTeamConnect = PendingTeamConnectRequest(teamHost, openSftp),
                pendingConnect = null,
                connectBusy = false,
                connectError = null,
            )
        }
    }

    fun dismissConnectDialog() {
        if (_state.value.connectBusy) return
        _state.update {
            it.copy(
                pendingConnect = null,
                pendingTeamConnect = null,
                connectError = null,
            )
        }
    }

    private fun buildInteractiveTofuApproval(): HostKeyApproval = object : HostKeyApproval {
        private val lease = workspaceAccess.lease()
        private fun publish(update: (OrbitUiState) -> OrbitUiState) = workspaceAccess.commit(lease) { _state.update(update) }
        override suspend fun verify(
            host: String,
            port: Int,
            algorithm: String,
            fingerprintSha256: String,
        ): HostKeyDecision {
            workspaceAccess.commit(lease) {}
            val trustKey = HostPolicy.canonicalTrustKey(host, port)
            return when (checkHostKey(trustKey, fingerprintSha256)) {
                HostKeyTrustOutcome.MATCHED_PIN -> HostKeyDecision.ACCEPT
                HostKeyTrustOutcome.KEY_CHANGED_BLOCKED -> {
                    val pinned = _state.value.knownHostPins[trustKey]?.fingerprintSha256.orEmpty()
                    publish {
                        it.copy(
                            keyChangedAlert = KeyChangedAlertState(
                                host = host,
                                port = port,
                                pinnedFingerprint = pinned,
                                actualFingerprint = fingerprintSha256,
                            ),
                        )
                    }
                    HostKeyDecision.CHANGED
                }
                HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION -> {
                    val deferred = CompletableDeferred<HostKeyDecision>()
                    publish {
                        it.copy(
                            tofuPrompt = PendingTofuState(
                                host = host,
                                port = port,
                                trustKey = trustKey,
                                algorithm = algorithm,
                                fingerprintSha256 = fingerprintSha256,
                                decision = deferred,
                            ),
                        )
                    }
                    deferred.await()
                }
            }
        }
    }

    private fun buildKeyboardInteractiveApproval(): KeyboardInteractiveApproval = object : KeyboardInteractiveApproval {
        private val lease = workspaceAccess.lease()
        private fun publish(update: (OrbitUiState) -> OrbitUiState) = workspaceAccess.commit(lease) { _state.update(update) }
        override suspend fun respond(
            host: String,
            name: String,
            instructions: String,
            prompts: List<SshInteractivePromptItem>,
        ): List<String> {
            val deferred = CompletableDeferred<List<String>>()
            publish {
                it.copy(
                    interactivePrompt = PendingInteractivePromptState(
                        host = host,
                        name = name,
                        instructions = instructions,
                        prompts = prompts,
                        response = deferred,
                    ),
                )
            }
            return deferred.await()
        }
    }

    fun submitInteractivePrompts(answers: List<String>) {
        val pending = _state.value.interactivePrompt ?: return
        _state.update { it.copy(interactivePrompt = null) }
        pending.response.complete(answers)
    }

    fun cancelInteractivePrompts() {
        val pending = _state.value.interactivePrompt ?: return
        _state.update { it.copy(interactivePrompt = null) }
        pending.response.complete(emptyList())
    }

    private suspend fun readHostTotpStringOrNull(hostId: String): String? {
        val bytes = storage.readHostTotpUriUtf8(hostId) ?: return null
        return try {
            String(bytes, StandardCharsets.UTF_8).takeIf { it.isNotBlank() }
        } finally {
            bytes.fill(0)
        }
    }

    fun submitConnect(
        secretInput: String,
        jumpSecretInput: String,
        fallbackErrorMessage: String,
        allowEmptyInteractive: Boolean = false,
    ) {
        if (!workspaceAccess.isPrimary()) return
        val req = _state.value.pendingConnect ?: return
        if (_state.value.connectBusy) return
        _state.update { it.copy(connectBusy = true, connectError = null) }

        val mainChars = secretInput.toCharArray()
        val jumpChars = jumpSecretInput.toCharArray()

        primaryScope.launch {
            var mainCred: SshCredential? = null
            var jumpCred: SshCredential? = null
            try {
                mainCred = resolveCredentialForHost(req.host, mainChars, allowEmptyInteractive)
                if (req.jumpHost != null) {
                    jumpCred = resolveCredentialForHost(req.jumpHost, jumpChars, allowEmptyInteractive)
                }
                val hostTotp = readHostTotpStringOrNull(req.host.id)
                val jumpTotp = req.jumpHost?.let { readHostTotpStringOrNull(it.id) }
                val kiApproval = buildKeyboardInteractiveApproval()

                val reconnectId = req.reconnectSessionId
                val live = if (reconnectId != null && sessions.value.any { it.id == reconnectId }) {
                    sessionRepo.reconnectSession(
                        sessionId = reconnectId,
                        host = req.host,
                        credential = mainCred,
                        approval = buildInteractiveTofuApproval(),
                        jumpHost = req.jumpHost,
                        jumpCredential = jumpCred,
                        hostTotpUri = hostTotp,
                        jumpTotpUri = jumpTotp,
                        interactiveApproval = kiApproval,
                    )
                } else {
                    sessionRepo.connectAndOpenSession(
                        host = req.host,
                        credential = mainCred,
                        approval = buildInteractiveTofuApproval(),
                        theme = _state.value.terminalTheme,
                        jumpHost = req.jumpHost,
                        jumpCredential = jumpCred,
                        hostTotpUri = hostTotp,
                        jumpTotpUri = jumpTotp,
                        interactiveApproval = kiApproval,
                    )
                }
                val now = System.currentTimeMillis()
                storage.markHostConnected(req.host.id, now)
                publishPrimary { s ->
                    s.copy(
                        hosts = s.hosts.map { if (it.id == req.host.id) it.copy(lastConnectedAt = now) else it },
                        connectBusy = false,
                        pendingConnect = null,
                        connectError = null,
                        activeSessionId = live.id,
                        activeSessionSftpMode = req.openSftp,
                        currentTab = MainTab.SESSIONS,
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        connectBusy = false,
                        interactivePrompt = null,
                        connectError = err.message?.takeIf(String::isNotBlank) ?: fallbackErrorMessage,
                    )
                }
            } finally {
                mainChars.fill('\u0000')
                jumpChars.fill('\u0000')
                mainCred?.close()
                jumpCred?.close()
            }
        }
    }

    fun requestReconnectSession(
        sessionId: String,
        reconnectedToast: String,
        fallbackErrorMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.reconnectingSessionId != null || _state.value.connectBusy) return
        val live = sessions.value.firstOrNull { it.id == sessionId } ?: return
        val latestHost = _state.value.hosts.firstOrNull { it.id == live.host.id } ?: live.host
        val jump = latestHost.jumpHostId?.let { jId ->
            _state.value.hosts.firstOrNull { it.id == jId && it.id != latestHost.id }
        }
        val hostHasSaved = latestHost.authKeyId != null || latestHost.authPasswordId != null
        val jumpHasSaved = jump == null || jump.authKeyId != null || jump.authPasswordId != null

        if (!hostHasSaved || !jumpHasSaved) {
            _state.update {
                it.copy(
                    pendingConnect = PendingConnectRequest(
                        host = latestHost,
                        openSftp = it.activeSessionSftpMode,
                        jumpHost = jump,
                        reconnectSessionId = sessionId,
                    ),
                    pendingTeamConnect = null,
                    connectBusy = false,
                    connectError = null,
                )
            }
            return
        }

        _state.update { it.copy(reconnectingSessionId = sessionId) }
        primaryScope.launch {
            var mainCred: SshCredential? = null
            var jumpCred: SshCredential? = null
            try {
                mainCred = resolveCredentialForHost(latestHost, CharArray(0), allowEmptyInteractive = false)
                if (jump != null) {
                    jumpCred = resolveCredentialForHost(jump, CharArray(0), allowEmptyInteractive = false)
                }
                val hostTotp = readHostTotpStringOrNull(latestHost.id)
                val jumpTotp = jump?.let { readHostTotpStringOrNull(it.id) }
                sessionRepo.reconnectSession(
                    sessionId = sessionId,
                    host = latestHost,
                    credential = mainCred,
                    approval = buildInteractiveTofuApproval(),
                    jumpHost = jump,
                    jumpCredential = jumpCred,
                    hostTotpUri = hostTotp,
                    jumpTotpUri = jumpTotp,
                    interactiveApproval = buildKeyboardInteractiveApproval(),
                )
                val now = System.currentTimeMillis()
                storage.markHostConnected(latestHost.id, now)
                publishPrimary { s ->
                    s.copy(
                        hosts = s.hosts.map { if (it.id == latestHost.id) it.copy(lastConnectedAt = now) else it },
                        reconnectingSessionId = null,
                        bannerMessage = reconnectedToast,
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary { s ->
                    s.copy(
                        reconnectingSessionId = null,
                        interactivePrompt = null,
                        pendingConnect = PendingConnectRequest(
                            host = latestHost,
                            openSftp = s.activeSessionSftpMode,
                            jumpHost = jump,
                            reconnectSessionId = sessionId,
                        ),
                        connectError = err.message?.takeIf(String::isNotBlank) ?: fallbackErrorMessage,
                    )
                }
            } finally {
                mainCred?.close()
                jumpCred?.close()
            }
        }
    }

    fun submitTeamConnect(
        accountPasswordInput: String,
        errorMessages: CloudErrorMessages,
        fallbackErrorMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        val req = _state.value.pendingTeamConnect ?: return
        if (_state.value.connectBusy) return
        _state.update { it.copy(connectBusy = true, connectError = null) }
        val pwChars = accountPasswordInput.toCharArray()

        primaryScope.launch {
            var ephemeralCred: SshCredential? = null
            try {
                val (resolvedUser, cred) = cloudEngine.openEphemeralTeamCredential(
                    teamId = req.teamHost.teamId,
                    hostId = req.teamHost.hostId,
                    accountPasswordChars = pwChars,
                )
                ephemeralCred = cred
                val ephemeralProfile = HostProfile(
                    id = "team-${req.teamHost.teamId}-${req.teamHost.hostId}",
                    name = req.teamHost.name,
                    hostname = req.teamHost.hostname,
                    port = req.teamHost.port,
                    username = resolvedUser,
                )
                val live = sessionRepo.connectAndOpenSession(
                    host = ephemeralProfile,
                    credential = cred,
                    approval = buildInteractiveTofuApproval(),
                    theme = _state.value.terminalTheme,
                    interactiveApproval = buildKeyboardInteractiveApproval(),
                )
                publishPrimary {
                    it.copy(
                        connectBusy = false,
                        pendingTeamConnect = null,
                        connectError = null,
                        activeSessionId = live.id,
                        activeSessionSftpMode = req.openSftp,
                        currentTab = MainTab.SESSIONS,
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                val mapped = mapCloudError(err, errorMessages) ?: err.message?.takeIf(String::isNotBlank) ?: fallbackErrorMessage
                publishPrimary {
                    it.copy(
                        connectBusy = false,
                        connectError = mapped,
                    )
                }
            } finally {
                pwChars.fill('\u0000')
                ephemeralCred?.close()
            }
        }
    }

    private suspend fun resolveCredentialForHost(
        host: HostProfile,
        inputChars: CharArray,
        allowEmptyInteractive: Boolean = false,
    ): SshCredential {
        val keyId = host.authKeyId
        if (keyId != null) {
            val pemBytes = storage.readPrivateKeyUtf8(keyId)
                ?: throw IllegalStateException("Saved SSH key not found")
            val passBytes = if (inputChars.isNotEmpty()) charsToUtf8Bytes(inputChars) else null
            return SshCredential.PrivateKey(pemBytes, passBytes)
        }
        if (inputChars.isNotEmpty()) {
            return SshCredential.Password(charsToUtf8Bytes(inputChars))
        }
        val pwdId = host.authPasswordId
        if (pwdId != null) {
            val savedBytes = storage.readPasswordUtf8(pwdId)
                ?: throw IllegalStateException("Saved password not found")
            return SshCredential.Password(savedBytes)
        }
        if (allowEmptyInteractive || host.hasTotp) {
            return SshCredential.Password(ByteArray(0))
        }
        throw IllegalArgumentException("SSH password or private key is required")
    }

    fun acceptTofu() {
        val tofu = _state.value.tofuPrompt ?: return
        pinHostKey(tofu.trustKey, tofu.algorithm, tofu.fingerprintSha256)
        _state.update { it.copy(tofuPrompt = null) }
        tofu.decision.complete(HostKeyDecision.ACCEPT)
    }

    fun rejectTofu() {
        val tofu = _state.value.tofuPrompt ?: return
        _state.update { it.copy(tofuPrompt = null) }
        tofu.decision.complete(HostKeyDecision.REJECT)
    }

    fun dismissKeyChangedAlert() {
        _state.update { it.copy(keyChangedAlert = null) }
    }

    // ---- Orbit Cloud E2EE Sync & Team Shared Vaults ----

    fun signInOrbitCloud(
        email: String,
        accountPassword: String,
        signedInToast: String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary() || backgroundedAtElapsedMs != null) return
        if (_state.value.cloudBusy || _state.value.workspaceLocked || _state.value.alternateWorkspaceActive) return
        val attempt = ++loginGeneration
        val pwChars = accountPassword.toCharArray()
        _state.update { it.copy(cloudBusy = true, resumeBrowserLogin = false) }
        cloudLoginJob = primaryScope.launch(workspaceAccess.beginLogin(), start = CoroutineStart.UNDISPATCHED) {
            try {
                val res = cloudEngine.signIn(email, pwChars)
                currentCoroutineContext().ensureActive()
                when (res) {
                    is OrbitCloudSyncEngine.SignInResult.MfaRequired -> {
                        publishPrimary {
                            it.copy(
                                cloudBusy = false,
                                cloudMfaChallenge = PendingCloudMfaState(
                                    email = res.email,
                                    challenge = res.challenge,
                                    methods = res.methods,
                                ),
                            )
                        }
                    }
                    is OrbitCloudSyncEngine.SignInResult.SignedIn -> {
                        publishPrimary {
                            it.copy(
                                cloudBusy = false,
                                cloudAccount = res.account,
                                cloudMfaChallenge = null,
                                bannerMessage = signedInToast,
                            )
                        }
                    }
                }
            } catch (cancel: CancellationException) {
                if (loginGeneration == attempt) publishPrimary { it.copy(cloudBusy = false) }
                throw cancel
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            } finally {
                pwChars.fill('\u0000')
            }
        }
    }

    fun verifyOrbitCloudMfa(
        code: String,
        useYubiOtp: Boolean,
        signedInToast: String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary() || backgroundedAtElapsedMs != null) return
        val attempt = ++loginGeneration
        val mfa = _state.value.cloudMfaChallenge ?: return
        if (_state.value.cloudBusy || _state.value.workspaceLocked || _state.value.alternateWorkspaceActive) return
        _state.update { it.copy(cloudBusy = true, resumeBrowserLogin = false) }
        cloudLoginJob = primaryScope.launch(workspaceAccess.beginLogin(), start = CoroutineStart.UNDISPATCHED) {
            try {
                val account = cloudEngine.verifyMfa(
                    challenge = mfa.challenge,
                    code = code,
                    useYubiOtp = useYubiOtp,
                )
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        cloudAccount = account,
                        cloudMfaChallenge = null,
                        bannerMessage = signedInToast,
                    )
                }
            } catch (cancel: CancellationException) {
                if (loginGeneration == attempt) publishPrimary { it.copy(cloudBusy = false) }
                throw cancel
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            }
        }
    }

    fun dismissCloudMfa() {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudBusy) return
        _state.update { it.copy(cloudMfaChallenge = null) }
    }

    fun signOutOrbitCloud(signedOutToast: String) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudBusy) return
        cancelCloudVerification()
        _state.update { it.copy(cloudBusy = true) }
        primaryScope.launch {
            runCatching { cloudEngine.signOut() }
            publishPrimary {
                it.copy(
                    cloudBusy = false,
                    cloudAccount = null,
                    hasSavedCloudMasterPassword = false,
                    duressCloudAction = DuressCloudAction.NONE,
                    hasDuressCloudTicket = false,
                    cloudHistoryVersions = emptyList(),
                    cloudMfaChallenge = null,
                    teams = emptyList(),
                    teamSharedHosts = emptyList(),
                    bannerMessage = signedOutToast,
                )
            }
        }
    }

    fun syncOrbitCloudNow(
        masterPasswordInput: String?,
        rememberMasterPassword: Boolean,
        doneMessageFmt: (Int, Int) -> String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudBusy) return
        val masterChars = masterPasswordInput?.takeIf { it.isNotEmpty() }?.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        primaryScope.launch {
            try {
                val summary = cloudEngine.syncPersonalVault(
                    masterPasswordChars = masterChars,
                    rememberMasterPassword = rememberMasterPassword,
                )
                reloadFromStorage()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = doneMessageFmt(summary.hostCount, summary.keyCount),
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                reloadFromStorage()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            } finally {
                masterChars?.fill('\u0000')
            }
        }
    }

    fun unlockOrbitTeams(
        accountPasswordInput: String,
        loadedFmt: (Int, Int) -> String,
        emptyTeamsToast: String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary() || backgroundedAtElapsedMs != null) return
        if (_state.value.cloudBusy || _state.value.workspaceLocked || _state.value.alternateWorkspaceActive) return
        val attempt = ++loginGeneration
        val pwChars = accountPasswordInput.toCharArray()
        _state.update { it.copy(cloudBusy = true, resumeBrowserLogin = false) }
        cloudLoginJob = primaryScope.launch(workspaceAccess.beginLogin(), start = CoroutineStart.UNDISPATCHED) {
            try {
                val summary = cloudEngine.unlockAndLoadTeams(pwChars)
                currentCoroutineContext().ensureActive()
                val toast = if (summary.teams.isEmpty()) {
                    emptyTeamsToast
                } else {
                    loadedFmt(summary.teams.size, summary.sharedHosts.size)
                }
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        teams = summary.teams,
                        teamSharedHosts = summary.sharedHosts,
                        bannerMessage = toast,
                    )
                }
            } catch (cancel: CancellationException) {
                if (loginGeneration == attempt) publishPrimary { it.copy(cloudBusy = false) }
                throw cancel
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            } finally {
                pwChars.fill('\u0000')
            }
        }
    }

    fun loadCloudVersionHistory(errors: CloudErrorMessages) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudHistoryLoading) return
        _state.update { it.copy(cloudHistoryLoading = true) }
        primaryScope.launch {
            try {
                val list = cloudEngine.fetchBackupVersions()
                publishPrimary {
                    it.copy(
                        cloudHistoryLoading = false,
                        cloudHistoryVersions = list,
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudHistoryLoading = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            }
        }
    }

    fun restoreCloudVersion(
        revision: String,
        masterPasswordInput: String?,
        restoredFmt: (Int) -> String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudBusy) return
        val masterChars = masterPasswordInput?.takeIf { it.isNotEmpty() }?.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        primaryScope.launch {
            try {
                val summary = cloudEngine.restoreBackupVersion(revision, masterChars)
                val updatedHistory = runCatching { cloudEngine.fetchBackupVersions() }
                    .getOrDefault(_state.value.cloudHistoryVersions)
                reloadFromStorage()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        cloudHistoryVersions = updatedHistory,
                        bannerMessage = restoredFmt(summary.updatedAccount.lastSyncedVersion ?: 1),
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            } finally {
                masterChars?.fill('\u0000')
            }
        }
    }

    fun configureDuressCloudProtection(
        action: DuressCloudAction,
        savedToast: String,
        errors: CloudErrorMessages,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.cloudBusy) return
        _state.update { it.copy(cloudBusy = true) }
        primaryScope.launch {
            try {
                cloudEngine.configureDuressCloudProtection(action)
                reloadFromStorage()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = savedToast,
                    )
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            }
        }
    }

    private fun mapCloudError(err: Throwable, msgs: CloudErrorMessages): String? {
        val oce = err as? OrbitCloudException ?: return null
        return when (oce.code) {
            OrbitCloudErrorCode.INVALID_CREDENTIALS -> msgs.invalidCredentials
            OrbitCloudErrorCode.MFA_INVALID -> msgs.invalidMfa
            OrbitCloudErrorCode.SESSION_EXPIRED -> msgs.sessionExpired
            OrbitCloudErrorCode.SYNC_NOT_ENABLED -> msgs.syncNotEnabled
            OrbitCloudErrorCode.DECRYPT_FAILED -> msgs.badMasterPassword
            OrbitCloudErrorCode.CONFLICT_PRECONDITION -> msgs.conflict
            OrbitCloudErrorCode.RATE_LIMITED -> msgs.rateLimited
            OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE -> msgs.verificationUnavailable
            OrbitCloudErrorCode.NETWORK_OR_SERVER -> oce.message
        }
    }

    // ---- Sessions & Termius-Grade SFTP ----

    fun setActiveSession(sessionId: String?, sftpMode: Boolean = false) = _state.update {
        it.copy(
            activeSessionId = sessionId,
            activeSessionSftpMode = sftpMode,
            currentTab = if (sessionId != null) MainTab.SESSIONS else it.currentTab,
        )
    }

    fun closeSession(sessionId: String) {
        if (!workspaceAccess.isPrimary()) return
        val remainingNext = sessions.value.firstOrNull { it.id != sessionId }?.id
        sessionRepo.closeSession(sessionId)
        if (_state.value.activeSessionId == sessionId) {
            _state.update { it.copy(activeSessionId = remainingNext, activeSessionSftpMode = false) }
        }
    }

    fun toggleSftpMode() = _state.update { it.copy(activeSessionSftpMode = !it.activeSessionSftpMode) }

    fun toggleSftpShowHiddenFiles() {
        if (!workspaceAccess.isPrimary()) return
        _state.update { it.copy(sftpShowHiddenFiles = !it.sftpShowHiddenFiles) }
        persistCurrentPrefs()
    }

    fun sendSnippetToActiveSession(snippet: SnippetItem, noSessionMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        val targetId = _state.value.activeSessionId ?: sessions.value.firstOrNull()?.id
        if (targetId == null) {
            postBanner(noSessionMessage)
        } else {
            sessionRepo.sendTextToSession(targetId, "${snippet.command}\r")
            setActiveSession(targetId, false)
        }
    }

    private suspend fun <T> primarySession(call: suspend () -> T): T {
        val lease = workspaceAccess.lease()
        val request = primaryScope.async(lease) { workspaceAccess.commit(currentCoroutineContext()) {}; call() }
        return try { request.await() } finally { request.cancel() }
    }

    suspend fun loadSftp(sessionId: String, path: String?) = primarySession { sessionRepo.openOrRefreshSftp(sessionId, path) }
    suspend fun readSftpFile(sessionId: String, path: String) = primarySession { sessionRepo.readSftpText(sessionId, path) }
    suspend fun saveSftpFile(sessionId: String, path: String, content: String) =
        primarySession { sessionRepo.saveSftpTextAtomic(sessionId, path, content) }
    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String) =
        primarySession { sessionRepo.createSftpDir(sessionId, parentPath, name) }
    suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String) =
        primarySession { sessionRepo.renameSftpEntry(sessionId, oldPath, newName) }
    suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int) =
        primarySession { sessionRepo.chmodSftpEntry(sessionId, path, octalMode) }
    suspend fun deleteSftpEntry(sessionId: String, path: String) =
        primarySession { sessionRepo.deleteSftpEntry(sessionId, path) }
    suspend fun uploadSftpStream(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        openInput: () -> InputStream?,
    ) = primarySession { sessionRepo.uploadSftpStream(sessionId, remoteDirPath, fileName, totalBytes, openInput) }
    suspend fun downloadSftpStream(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
    ) = primarySession { sessionRepo.downloadSftpStream(sessionId, remoteFilePath, fileName, openOutput) }
    fun cancelSftpTransfer(sessionId: String) { if (workspaceAccess.isPrimary()) sessionRepo.cancelSftpTransfer(sessionId) }
    suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot> =
        primarySession { sessionRepo.probeServerStats(sessionId) }

    // ---- Vault: Keys, Passwords, Snippets, Port Forwarding (-L / -D / -R) ----

    fun selectVaultSection(section: VaultSection) = _state.update { it.copy(vaultSection = section) }

    fun generateEd25519Key(successMessage: String) {
        generateSshKey(
            algorithm = SshKeyAlgorithmOption.ED25519,
            customName = "",
            successMessage = successMessage,
        )
    }

    fun generateSshKey(
        algorithm: SshKeyAlgorithmOption,
        customName: String,
        successMessage: String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (_state.value.generatingKey) return
        _state.update { it.copy(generatingKey = true) }
        primaryScope.launch {
            runCatching {
                val index = _state.value.keys.size + 1
                val finalName = customName.trim().ifEmpty { "android-${algorithm.id}-$index" }
                coreBridge.generateKey(
                    algorithm = algorithm,
                    name = finalName,
                    comment = "android@orbitssh",
                ).use { gen ->
                    storage.saveKey(gen.metadata, gen.privateKeyUtf8)
                    gen.metadata
                }
            }.onSuccess { meta ->
                publishPrimary { s ->
                    s.copy(
                        keys = listOf(meta) + s.keys,
                        generatingKey = false,
                        bannerMessage = successMessage,
                    )
                }
            }.onFailure { err ->
                currentCoroutineContext().ensureActive()
                publishPrimary { s -> s.copy(generatingKey = false, bannerMessage = err.message) }
            }
        }
    }

    fun importPrivateKey(name: String, pemText: String, passphraseText: String, successMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        val pemChars = pemText.trim().toCharArray()
        val passChars = passphraseText.toCharArray()
        primaryScope.launch {
            val pemBytes = charsToUtf8Bytes(pemChars)
            val passBytes = if (passChars.isNotEmpty()) charsToUtf8Bytes(passChars) else null
            pemChars.fill('\u0000')
            passChars.fill('\u0000')
            try {
                val meta = coreBridge.inspectAndBuildKeyMetadata(
                    name = name.trim().ifEmpty { "imported-key-${_state.value.keys.size + 1}" },
                    pemUtf8 = pemBytes,
                    passphraseUtf8 = passBytes,
                )
                storage.saveKey(meta, pemBytes)
                publishPrimary { s ->
                    s.copy(keys = listOf(meta) + s.keys, bannerMessage = successMessage)
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                publishPrimary { it.copy(bannerMessage = err.message) }
            } finally {
                pemBytes.fill(0)
                passBytes?.fill(0)
            }
        }
    }

    fun deleteKey(keyId: String) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s ->
            s.copy(
                keys = s.keys.filterNot { it.id == keyId },
                hosts = s.hosts.map { if (it.authKeyId == keyId) it.copy(authKeyId = null) else it },
            )
        }
        primaryScope.launch { storage.deleteKey(keyId) }
    }

    fun savePasswordCredential(label: String, username: String, rawPassword: String, successMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        val chars = rawPassword.toCharArray()
        if (chars.isEmpty()) return
        primaryScope.launch {
            val bytes = charsToUtf8Bytes(chars)
            chars.fill('\u0000')
            try {
                val meta = KeychainPassword(
                    id = "p-${UUID.randomUUID()}",
                    name = label.trim().ifEmpty { "$username-password" },
                    username = username.trim(),
                    updatedAtEpochMs = System.currentTimeMillis(),
                )
                storage.savePassword(meta, bytes)
                publishPrimary { s ->
                    s.copy(passwords = listOf(meta) + s.passwords, bannerMessage = successMessage)
                }
            } finally {
                bytes.fill(0)
            }
        }
    }

    fun deletePasswordCredential(passwordId: String) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s ->
            s.copy(
                passwords = s.passwords.filterNot { it.id == passwordId },
                hosts = s.hosts.map { if (it.authPasswordId == passwordId) it.copy(authPasswordId = null) else it },
            )
        }
        primaryScope.launch { storage.deletePassword(passwordId) }
    }

    fun addSnippet(title: String, category: String, command: String) {
        if (!workspaceAccess.isPrimary()) return
        val cleanCmd = command.trim()
        if (cleanCmd.isEmpty()) return
        val item = SnippetItem(
            id = "sn-${UUID.randomUUID()}",
            title = title.trim().ifEmpty { cleanCmd.take(24) },
            category = category.trim().ifEmpty { "Shell" },
            command = cleanCmd,
        )
        _state.update { s -> s.copy(snippets = s.snippets + item) }
        primaryScope.launch { storage.upsertSnippet(item) }
    }

    fun deleteSnippet(snippetId: String) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s -> s.copy(snippets = s.snippets.filterNot { it.id == snippetId }) }
        primaryScope.launch { storage.deleteSnippet(snippetId) }
    }

    fun addLocalForwardRule(
        name: String,
        hostId: String,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ) {
        if (!workspaceAccess.isPrimary()) return
        addForwardRule(
            type = PortForwardType.LOCAL,
            name = name,
            hostId = hostId,
            bindHost = bindHost,
            localPort = localPort,
            remoteHost = remoteHost,
            remotePort = remotePort,
        )
    }

    fun addForwardRule(
        type: PortForwardType,
        name: String,
        hostId: String,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ) {
        if (!workspaceAccess.isPrimary()) return
        val normRemoteHost = if (type == PortForwardType.DYNAMIC) "127.0.0.1" else remoteHost.trim()
        val normRemotePort = if (type == PortForwardType.DYNAMIC) 1080 else remotePort
        if (!HostPolicy.isValidForward(type, bindHost, localPort, normRemoteHost, normRemotePort)) return
        val rule = PortForwardRule(
            id = "f-${UUID.randomUUID()}",
            name = name.trim().ifEmpty { "${type.wire}-$localPort" },
            hostId = hostId,
            bindHost = bindHost.trim(),
            localPort = localPort,
            remoteHost = normRemoteHost,
            remotePort = normRemotePort,
            type = type,
        )
        _state.update { s -> s.copy(forwards = listOf(rule) + s.forwards) }
        primaryScope.launch { storage.upsertForward(rule) }
    }

    fun deleteForwardRule(ruleId: String) {
        if (!workspaceAccess.isPrimary()) return
        sessionRepo.stopLocalForward(ruleId)
        _state.update { s -> s.copy(forwards = s.forwards.filterNot { it.id == ruleId }) }
        primaryScope.launch { storage.deleteForward(ruleId) }
    }

    fun toggleForward(
        rule: PortForwardRule,
        needSessionMessageFmt: (String) -> String,
        startedMessageFmt: (Int) -> String,
    ) {
        if (!workspaceAccess.isPrimary()) return
        if (activeForwards.value.containsKey(rule.id)) {
            sessionRepo.stopLocalForward(rule.id)
            return
        }
        val hostName = _state.value.hosts.firstOrNull { it.id == rule.hostId }?.name ?: rule.hostId
        primaryScope.launch {
            sessionRepo.startLocalForward(rule)
                .onSuccess { boundPort ->
                    postBanner(startedMessageFmt(boundPort))
                }
                .onFailure { err ->
                currentCoroutineContext().ensureActive()
                    val msg = if (err.message == "NO_ACTIVE_SESSION_FOR_HOST") {
                        needSessionMessageFmt(hostName)
                    } else {
                        err.message ?: "Forward failed"
                    }
                    postBanner(msg)
                }
        }
    }

    // ---- Preferences, App Lock, Biometric & Duress Workspace ----

    fun setTerminalTheme(theme: TerminalThemeId) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { it.copy(terminalTheme = theme) }
        sessionRepo.applyThemeToAll(theme)
        persistCurrentPrefs()
    }

    fun adjustFontSize(delta: Int) {
        if (!workspaceAccess.isPrimary()) return
        _state.update { s ->
            s.copy(terminalFontSizeSp = (s.terminalFontSizeSp + delta).coerceIn(10, 22))
        }
        persistCurrentPrefs()
    }

    fun setBiometricEnabled(enabled: Boolean, unavailableMessage: String, deviceCanAuthenticate: Boolean) {
        if (!workspaceAccess.isPrimary()) return
        if (enabled && (!_state.value.hasPrimaryLockPassword || !deviceCanAuthenticate)) {
            postBanner(unavailableMessage)
            return
        }
        primaryBiometric = enabled
        _state.update { it.copy(biometricEnabled = enabled) }
        persistCurrentPrefs()
    }

    fun configurePrimaryLockPassword(rawPassword: String, minCharsMessage: String, savedMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        val chars = rawPassword.toCharArray()
        if (chars.size < AppLockVerifier.MIN_PASSWORD_CHARS) {
            chars.fill('\u0000')
            postBanner(minCharsMessage)
            return
        }
        primaryScope.launch {
            try {
                storage.setPrimaryLockPassword(chars)
                publishPrimary {
                    it.copy(hasPrimaryLockPassword = true, bannerMessage = savedMessage)
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                postBanner(err.message ?: minCharsMessage)
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    fun disableAppLock(clearedMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        primaryScope.launch {
            storage.clearAllLockPasswords()
            publishPrimary {
                it.copy(
                    hasPrimaryLockPassword = false,
                    hasDuressPassword = false,
                    biometricEnabled = false,
                    workspaceLocked = false,
                    alternateWorkspaceActive = false,
                    bannerMessage = clearedMessage,
                )
            }
        }
    }

    fun configureDuressPassword(rawPassword: String, minCharsMessage: String, savedMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        val chars = rawPassword.toCharArray()
        if (chars.size < AppLockVerifier.MIN_PASSWORD_CHARS) {
            chars.fill('\u0000')
            postBanner(minCharsMessage)
            return
        }
        primaryScope.launch {
            try {
                storage.setDuressPassword(chars)
                publishPrimary {
                    it.copy(hasDuressPassword = true, bannerMessage = savedMessage)
                }
            } catch (err: Throwable) {
                currentCoroutineContext().ensureActive()
                postBanner(err.message ?: minCharsMessage)
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    fun removeDuressPassword(clearedMessage: String) {
        if (!workspaceAccess.isPrimary()) return
        primaryScope.launch {
            storage.clearDuressPassword()
            publishPrimary { it.copy(hasDuressPassword = false, bannerMessage = clearedMessage) }
        }
    }

    fun lockWorkspace(missingPasswordMessage: String? = null) {
        if (!_state.value.hasPrimaryLockPassword) {
            if (missingPasswordMessage != null) postBanner(missingPasswordMessage)
            return
        }
        closeWorkspace(locked = true, preserveResume = false)
    }

    private fun closeWorkspace(locked: Boolean, preserveResume: Boolean) {
        workspaceAccess.transition(false, toDuress = !locked)
        operations.cancel()
        operations = SupervisorJob(viewModelScope.coroutineContext[Job])
        invalidateLogin(preserveResume)
        cloudEngine.clearUnlockedTeams()
        val old = _state.value
        old.tofuPrompt?.decision?.cancel()
        old.interactivePrompt?.response?.cancel()
        _state.value = OrbitUiState(vaultLoaded = true, workspaceLocked = locked,
            alternateWorkspaceActive = !locked, hasPrimaryLockPassword = old.hasPrimaryLockPassword,
            biometricEnabled = locked && primaryBiometric, autoLockTimeoutSeconds = old.autoLockTimeoutSeconds,
            coreVersion = old.coreVersion)
    }

    fun unlockWithPassword(attempt: String, onInvalid: () -> Unit) {
        if (!_state.value.workspaceLocked) return
        val generation = workspaceAccess.generation()
        val chars = attempt.toCharArray()
        if (chars.isEmpty()) { onInvalid(); return }
        viewModelScope.launch {
            val outcome = try { storage.verifyUnlockPassword(chars) } finally { chars.fill('\u0000') }
            if (workspaceAccess.generation() != generation || !_state.value.workspaceLocked ||
                backgroundedAtElapsedMs != null) return@launch
            when (outcome) {
                UnlockMatch.PRIMARY -> unlockWithPrimary(generation)
                UnlockMatch.DURESS -> enterDuressWorkspace()
                UnlockMatch.INVALID -> onInvalid()
            }
        }
    }

    fun unlockWithBiometric(expectedGeneration: Long) {
        if (primaryBiometric) unlockWithPrimary(expectedGeneration)
    }

    private fun unlockWithPrimary(expectedGeneration: Long) {
        if (!_state.value.workspaceLocked || workspaceAccess.generation() != expectedGeneration ||
            backgroundedAtElapsedMs != null) return
        workspaceAccess.transition(true)
        val epoch = workspaceAccess.generation()
        val resume = resumeSlot.hasDetached()
        primaryScope.launch {
            try {
                reloadFromStorage()
                if (resume) publishPrimary { it.copy(currentTab = MainTab.SETTINGS, resumeBrowserLogin = true) }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { if (workspaceAccess.generation() == epoch) closeWorkspace(true, false) }
        }
    }

    internal fun enterDuressWorkspace() {
        closeWorkspace(locked = false, preserveResume = false)
        sessionRepo.disconnectAll()
        // This pre-authorized, narrowly scoped protection ticket is the only intentional
        // exception; its activation uses no primary bearer token, vault snapshot or account.
        viewModelScope.launch(workspaceAccess.duressLease()) { cloudEngine.activateDuressProtectionIfConfigured() }
    }

    private fun persistCurrentPrefs() {
        val s = _state.value
        val prefs = AppPreferences(
            terminalTheme = s.terminalTheme,
            terminalFontSizeSp = s.terminalFontSizeSp,
            biometricEnabled = s.biometricEnabled,
            autoLockTimeoutSeconds = s.autoLockTimeoutSeconds,
            sftpShowHiddenFiles = s.sftpShowHiddenFiles,
        )
        if (workspaceAccess.isPrimary()) primaryScope.launch { storage.savePreferences(prefs) }
    }

    companion object {
        fun charsToUtf8Bytes(chars: CharArray): ByteArray {
            if (chars.isEmpty()) return ByteArray(0)
            val charBuf = CharBuffer.wrap(chars)
            val byteBuf: ByteBuffer = StandardCharsets.UTF_8.encode(charBuf)
            val out = ByteArray(byteBuf.remaining())
            byteBuf.get(out)
            if (byteBuf.hasArray()) {
                byteBuf.array().fill(0)
            }
            return out
        }

        fun factory(context: Context): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                val appCtx = context.applicationContext
                val access = WorkspaceAccess()
                return OrbitViewModel(
                    workspaceAccess = access,
                    storage = SqliteVaultStorage(appCtx, workspaceAccess = access),
                    sessionRepo = AndroidSessionRepository(appCtx),
                    coreBridge = OrbitCoreBridge(),
                ) as T
            }
        }
    }
}
