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
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.ServerStatsSnapshot
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.SshKeyAlgorithmOption
import com.orbitssh.core.model.TeamSharedHost
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.model.VaultSection
import com.orbitssh.core.storage.AppLockVerifier
import com.orbitssh.core.storage.InMemoryVaultStorage
import com.orbitssh.core.storage.SqliteVaultStorage
import com.orbitssh.core.storage.UnlockMatch
import com.orbitssh.core.storage.VaultStorage
import com.orbitssh.mobile.BuildConfig
import com.orbitssh.mobile.cloud.HttpsOrbitCloudTransport
import com.orbitssh.mobile.cloud.OrbitCloudSyncEngine
import com.orbitssh.mobile.cloud.OrbitCloudTransport
import com.orbitssh.service.session.AndroidSessionRepository
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.SessionRepository
import com.orbitssh.service.session.SessionStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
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
    private val clockEpochMs: () -> Long = { System.currentTimeMillis() },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
) : ViewModel() {

    private val cloudEngine = OrbitCloudSyncEngine(
        storage = storage,
        coreBridge = coreBridge,
        transport = cloudTransport,
        appVersion = BuildConfig.VERSION_NAME,
    )

    private val _state = MutableStateFlow(OrbitUiState())
    val state: StateFlow<OrbitUiState> = _state.asStateFlow()

    val sessions: StateFlow<List<LiveSshSession>> = sessionRepo.sessions
    val activeForwards: StateFlow<Map<String, Int>> = sessionRepo.activeForwards
    internal val sftpEditor = SftpEditorController(
        scope = viewModelScope,
        read = sessionRepo::readSftpText,
        write = sessionRepo::saveSftpTextAtomic,
    )
    val sftpEditorDrafts: StateFlow<Map<String, SftpEditorDraft>> = sftpEditor.state

    fun openSftpEditor(sessionId: String, entry: RemoteFileEntry) {
        if (!state.value.workspaceLocked && sessions.value.any { it.id == sessionId }) {
            sftpEditor.open(sessionId, entry)
        }
    }

    fun editSftpEditor(sessionId: String, content: String) {
        if (!state.value.workspaceLocked) sftpEditor.edit(sessionId, content)
    }
    fun saveSftpEditor(sessionId: String, allowLegacy: Boolean, savedMessage: String) {
        if (!state.value.workspaceLocked && sessions.value.any { it.id == sessionId }) {
            sftpEditor.save(sessionId, allowLegacy) { postBanner(savedMessage) }
        }
    }
    fun closeSftpEditor(sessionId: String) = sftpEditor.close(sessionId)
    fun cancelSftpEditorLegacy(sessionId: String) = sftpEditor.cancelLegacy(sessionId)

    private var backgroundedAtElapsedMs: Long? = null
    private var workspaceGeneration = 0L

    @Volatile
    private var duressSessionActive: Boolean = false
    private var duressDecoyStorage: VaultStorage = InMemoryVaultStorage()

    private fun activeStorage(): VaultStorage =
        if (duressSessionActive) duressDecoyStorage else storage

    private fun isDuressIsolated(): Boolean =
        duressSessionActive || _state.value.alternateWorkspaceActive

    init {
        sessionRepo.attachedSessions?.let { snapshots ->
            viewModelScope.launch {
                snapshots.collect { live ->
                    if (live != null) sftpEditor.retainOnly(live.map { it.id }.toSet())
                }
            }
        }
        viewModelScope.launch(ioDispatcher) {
            reloadFromStorage(initialLoad = true)
        }
        viewModelScope.launch(ioDispatcher) {
            val ver = coreBridge.loadCoreVersion()
            _state.update { it.copy(coreVersion = ver) }
        }
    }

    private suspend fun reloadFromStorage(initialLoad: Boolean = false) {
        if (duressSessionActive) {
            val decoySnap = duressDecoyStorage.loadSnapshot()
            _state.update { cur ->
                cur.copy(
                    vaultLoaded = true,
                    alternateWorkspaceActive = true,
                    hosts = decoySnap.hosts,
                    knownHostPins = decoySnap.knownHostPins,
                    keys = decoySnap.keys,
                    passwords = decoySnap.passwords,
                    snippets = decoySnap.snippets,
                    forwards = decoySnap.forwards,
                    hasPrimaryLockPassword = true,
                    hasDuressPassword = false,
                    biometricEnabled = false,
                    cloudAccount = null,
                    hasSavedCloudMasterPassword = false,
                    duressCloudAction = DuressCloudAction.NONE,
                    hasDuressCloudTicket = false,
                    cloudHistoryVersions = emptyList(),
                    cloudHistoryLoading = false,
                    cloudBusy = false,
                    cloudMfaChallenge = null,
                    teams = emptyList(),
                    teamSharedHosts = emptyList(),
                )
            }
            return
        }
        val snap = storage.loadSnapshot()
        val shouldStayLocked = if (initialLoad) snap.hasPrimaryLockPassword else _state.value.workspaceLocked
        if (shouldStayLocked) {
            _state.update { cur ->
                cur.copy(
                    vaultLoaded = true,
                    workspaceLocked = true,
                    hosts = emptyList(),
                    knownHostPins = emptyMap(),
                    keys = emptyList(),
                    passwords = emptyList(),
                    snippets = emptyList(),
                    forwards = emptyList(),
                    terminalTheme = snap.preferences.terminalTheme,
                    terminalFontSizeSp = snap.preferences.terminalFontSizeSp,
                    biometricEnabled = snap.preferences.biometricEnabled,
                    autoLockTimeoutSeconds = snap.preferences.autoLockTimeoutSeconds,
                    sftpShowHiddenFiles = snap.preferences.sftpShowHiddenFiles,
                    hasPrimaryLockPassword = snap.hasPrimaryLockPassword,
                    hasDuressPassword = false,
                    cloudAccount = null,
                    hasSavedCloudMasterPassword = false,
                    duressCloudAction = DuressCloudAction.NONE,
                    hasDuressCloudTicket = false,
                    cloudHistoryVersions = emptyList(),
                    cloudHistoryLoading = false,
                    cloudMfaChallenge = null,
                    teams = emptyList(),
                    teamSharedHosts = emptyList(),
                )
            }
            return
        }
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

    fun bindSessions() = sessionRepo.bind()
    fun refreshSessionNotificationLocale(languageTags: String) = sessionRepo.refreshNotificationLocale(languageTags)
    fun unbindSessions() = sessionRepo.unbind()

    fun onAppBackgrounded() {
        backgroundedAtElapsedMs = clockElapsedMs()
    }

    fun onAppForegrounded() {
        val bgAt = backgroundedAtElapsedMs ?: return
        backgroundedAtElapsedMs = null
        val s = _state.value
        if (s.hasPrimaryLockPassword && !s.workspaceLocked) {
            val elapsedMs = clockElapsedMs() - bgAt
            if (elapsedMs >= s.autoLockTimeoutSeconds * 1_000L) {
                lockWorkspace()
            }
        }
    }

    fun selectTab(tab: MainTab) = _state.update { it.copy(currentTab = tab) }
    fun setHostFilter(filter: HostFilter) = _state.update { it.copy(hostFilter = filter) }
    fun setHostGroup(group: HostGroup) = _state.update { it.copy(hostGroup = group) }
    fun setHostQuery(query: String) = _state.update { it.copy(hostQuery = query) }
    fun clearBanner() = _state.update { it.copy(bannerMessage = null) }
    fun postBanner(msg: String) = _state.update { it.copy(bannerMessage = msg) }

    fun toggleFavorite(hostId: String) {
        val target = _state.value.hosts.firstOrNull { it.id == hostId } ?: return
        val updated = target.copy(favorite = !target.favorite)
        saveHost(updated)
    }

    fun saveHost(host: HostProfile) {
        val targetStorage = activeStorage()
        _state.update { s ->
            val exists = s.hosts.any { it.id == host.id }
            val next = if (exists) s.hosts.map { if (it.id == host.id) host else it } else listOf(host) + s.hosts
            s.copy(hosts = next)
        }
        viewModelScope.launch { targetStorage.upsertHost(host) }
    }

    fun saveHostWithTotp(
        host: HostProfile,
        rawTotpInput: String,
        clearTotp: Boolean,
        invalidTotpMessage: String,
    ) {
        val targetStorage = activeStorage()
        val trimmedTotp = rawTotpInput.trim()
        if (!clearTotp && trimmedTotp.isEmpty()) {
            saveHost(host)
            return
        }
        viewModelScope.launch {
            if (clearTotp) {
                targetStorage.clearHostTotpUri(host.id)
                val updated = host.copy(hasTotp = false)
                targetStorage.upsertHost(updated)
                _state.update { s ->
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
                targetStorage.saveHostTotpUri(host.id, uriBytes)
                val updated = host.copy(hasTotp = true)
                targetStorage.upsertHost(updated)
                _state.update { s ->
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
        val targetStorage = activeStorage()
        viewModelScope.launch {
            val uriBytes = targetStorage.readHostTotpUriUtf8(hostId)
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
        val targetStorage = activeStorage()
        val raw = configText.trim()
        if (raw.isEmpty()) {
            postBanner(emptyMessage)
            return
        }
        viewModelScope.launch {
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
            createdHosts.forEach { h -> targetStorage.upsertHost(h) }
            _state.update { s ->
                s.copy(
                    hosts = createdHosts + s.hosts,
                    bannerMessage = importedFmt(createdHosts.size),
                )
            }
        }
    }

    fun deleteHost(hostId: String) {
        val targetStorage = activeStorage()
        sessionRepo.sessions.value.filter { it.host.id == hostId }.forEach {
            sftpEditor.close(it.id)
            sessionRepo.closeSession(it.id)
        }
        _state.update { s ->
            s.copy(
                hosts = s.hosts.filterNot { it.id == hostId }
                    .map { if (it.jumpHostId == hostId) it.copy(jumpHostId = null) else it },
                forwards = s.forwards.filterNot { it.hostId == hostId },
            )
        }
        viewModelScope.launch { targetStorage.deleteHost(hostId) }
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
        val targetStorage = activeStorage()
        val pin = KnownHostPin(trustKey, algorithm, fingerprintSha256, System.currentTimeMillis())
        _state.update { s -> s.copy(knownHostPins = s.knownHostPins + (trustKey to pin)) }
        viewModelScope.launch { targetStorage.pinHostKey(pin) }
    }

    fun revokeHostPin(trustKey: String) {
        val targetStorage = activeStorage()
        _state.update { s -> s.copy(knownHostPins = s.knownHostPins - trustKey) }
        viewModelScope.launch { targetStorage.deleteHostPin(trustKey) }
    }

    // ---- Connection & Async TOFU Orchestration (Saved Hosts & Ephemeral Team Shared Hosts) ----

    fun beginConnectHost(host: HostProfile, openSftp: Boolean) {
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
        if (isDuressIsolated() || !teamHost.canConnectSsh) return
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
        override suspend fun verify(
            host: String,
            port: Int,
            algorithm: String,
            fingerprintSha256: String,
        ): HostKeyDecision {
            val trustKey = HostPolicy.canonicalTrustKey(host, port)
            return when (checkHostKey(trustKey, fingerprintSha256)) {
                HostKeyTrustOutcome.MATCHED_PIN -> HostKeyDecision.ACCEPT
                HostKeyTrustOutcome.KEY_CHANGED_BLOCKED -> {
                    val pinned = _state.value.knownHostPins[trustKey]?.fingerprintSha256.orEmpty()
                    _state.update {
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
                    _state.update {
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
        override suspend fun respond(
            host: String,
            name: String,
            instructions: String,
            prompts: List<SshInteractivePromptItem>,
        ): List<String> {
            val deferred = CompletableDeferred<List<String>>()
            _state.update {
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
        val bytes = activeStorage().readHostTotpUriUtf8(hostId) ?: return null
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
        reconnectedToast: String? = null,
    ) {
        val req = _state.value.pendingConnect ?: return
        if (_state.value.connectBusy) return
        _state.update { it.copy(connectBusy = true, connectError = null) }

        val mainChars = secretInput.toCharArray()
        val jumpChars = jumpSecretInput.toCharArray()
        val targetStorage = activeStorage()

        viewModelScope.launch {
            var mainCred: SshCredential? = null
            var jumpCred: SshCredential? = null
            try {
                mainCred = resolveCredentialForHost(targetStorage, req.host, mainChars, allowEmptyInteractive)
                if (req.jumpHost != null) {
                    jumpCred = resolveCredentialForHost(targetStorage, req.jumpHost, jumpChars, allowEmptyInteractive)
                }
                val hostTotp = readHostTotpStringOrNull(req.host.id)
                val jumpTotp = req.jumpHost?.let { readHostTotpStringOrNull(it.id) }
                val kiApproval = buildKeyboardInteractiveApproval()

                val reconnectId = req.reconnectSessionId
                val wasReconnect = reconnectId != null && sessions.value.any { it.id == reconnectId }
                val live = if (wasReconnect) {
                    sessionRepo.reconnectSession(
                        sessionId = reconnectId!!,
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
                if (live.status != SessionStatus.CONNECTED) {
                    throw IllegalStateException(live.closedReason ?: fallbackErrorMessage)
                }
                val now = System.currentTimeMillis()
                targetStorage.markHostConnected(req.host.id, now)
                _state.update { s ->
                    s.copy(
                        hosts = s.hosts.map { if (it.id == req.host.id) it.copy(lastConnectedAt = now) else it },
                        connectBusy = false,
                        pendingConnect = null,
                        connectError = null,
                        activeSessionId = live.id,
                        activeSessionSftpMode = req.openSftp,
                        currentTab = MainTab.SESSIONS,
                        bannerMessage = if (wasReconnect && !reconnectedToast.isNullOrBlank()) reconnectedToast else s.bannerMessage,
                    )
                }
            } catch (err: Throwable) {
                _state.update {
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

        val targetStorage = activeStorage()
        _state.update { it.copy(reconnectingSessionId = sessionId) }
        viewModelScope.launch {
            var mainCred: SshCredential? = null
            var jumpCred: SshCredential? = null
            try {
                mainCred = resolveCredentialForHost(targetStorage, latestHost, CharArray(0), allowEmptyInteractive = false)
                if (jump != null) {
                    jumpCred = resolveCredentialForHost(targetStorage, jump, CharArray(0), allowEmptyInteractive = false)
                }
                val hostTotp = readHostTotpStringOrNull(latestHost.id)
                val jumpTotp = jump?.let { readHostTotpStringOrNull(it.id) }
                val updated = sessionRepo.reconnectSession(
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
                if (updated.status != SessionStatus.CONNECTED) {
                    throw IllegalStateException(updated.closedReason ?: fallbackErrorMessage)
                }
                val now = System.currentTimeMillis()
                targetStorage.markHostConnected(latestHost.id, now)
                _state.update { s ->
                    s.copy(
                        hosts = s.hosts.map { if (it.id == latestHost.id) it.copy(lastConnectedAt = now) else it },
                        reconnectingSessionId = null,
                        bannerMessage = reconnectedToast,
                    )
                }
            } catch (err: Throwable) {
                _state.update { s ->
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
        if (isDuressIsolated()) return
        val req = _state.value.pendingTeamConnect ?: return
        if (_state.value.connectBusy) return
        _state.update { it.copy(connectBusy = true, connectError = null) }
        val pwChars = accountPasswordInput.toCharArray()

        viewModelScope.launch {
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
                _state.update {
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
                val mapped = mapCloudError(err, errorMessages) ?: err.message?.takeIf(String::isNotBlank) ?: fallbackErrorMessage
                _state.update {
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
        targetStorage: VaultStorage,
        host: HostProfile,
        inputChars: CharArray,
        allowEmptyInteractive: Boolean = false,
    ): SshCredential {
        val keyId = host.authKeyId
        if (keyId != null) {
            val pemBytes = targetStorage.readPrivateKeyUtf8(keyId)
                ?: throw IllegalStateException("Saved SSH key not found")
            val passBytes = if (inputChars.isNotEmpty()) charsToUtf8Bytes(inputChars) else null
            return SshCredential.PrivateKey(pemBytes, passBytes)
        }
        if (inputChars.isNotEmpty()) {
            return SshCredential.Password(charsToUtf8Bytes(inputChars))
        }
        val pwdId = host.authPasswordId
        if (pwdId != null) {
            val savedBytes = targetStorage.readPasswordUtf8(pwdId)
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
        if (isDuressIsolated()) {
            val pwChars = accountPassword.toCharArray()
            pwChars.fill('\u0000')
            _state.update { it.copy(bannerMessage = errors.invalidCredentials) }
            return
        }
        if (_state.value.cloudBusy) return
        val pwChars = accountPassword.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                when (val res = cloudEngine.signIn(email, pwChars)) {
                    is OrbitCloudSyncEngine.SignInResult.MfaRequired -> {
                        _state.update {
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
                        _state.update {
                            it.copy(
                                cloudBusy = false,
                                cloudAccount = res.account,
                                cloudMfaChallenge = null,
                                bannerMessage = signedInToast,
                            )
                        }
                    }
                }
            } catch (err: Throwable) {
                _state.update {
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
        if (isDuressIsolated()) return
        val mfa = _state.value.cloudMfaChallenge ?: return
        if (_state.value.cloudBusy) return
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                val account = cloudEngine.verifyMfa(
                    challenge = mfa.challenge,
                    code = code,
                    useYubiOtp = useYubiOtp,
                )
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        cloudAccount = account,
                        cloudMfaChallenge = null,
                        bannerMessage = signedInToast,
                    )
                }
            } catch (err: Throwable) {
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            }
        }
    }

    fun dismissCloudMfa() {
        if (_state.value.cloudBusy) return
        _state.update { it.copy(cloudMfaChallenge = null) }
    }

    fun signOutOrbitCloud(signedOutToast: String) {
        if (isDuressIsolated() || _state.value.cloudBusy) return
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            runCatching { cloudEngine.signOut() }
            _state.update {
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
        if (isDuressIsolated() || _state.value.cloudBusy) return
        val masterChars = masterPasswordInput?.takeIf { it.isNotEmpty() }?.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                val summary = cloudEngine.syncPersonalVault(
                    masterPasswordChars = masterChars,
                    rememberMasterPassword = rememberMasterPassword,
                )
                reloadFromStorage()
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = doneMessageFmt(summary.hostCount, summary.keyCount),
                    )
                }
            } catch (err: Throwable) {
                reloadFromStorage()
                _state.update {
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
        if (isDuressIsolated() || _state.value.cloudBusy) return
        val pwChars = accountPasswordInput.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                val summary = cloudEngine.unlockAndLoadTeams(pwChars)
                val toast = if (summary.teams.isEmpty()) {
                    emptyTeamsToast
                } else {
                    loadedFmt(summary.teams.size, summary.sharedHosts.size)
                }
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        teams = summary.teams,
                        teamSharedHosts = summary.sharedHosts,
                        bannerMessage = toast,
                    )
                }
            } catch (err: Throwable) {
                _state.update {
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
        if (isDuressIsolated() || _state.value.cloudHistoryLoading) return
        _state.update { it.copy(cloudHistoryLoading = true) }
        viewModelScope.launch {
            try {
                val list = cloudEngine.fetchBackupVersions()
                _state.update {
                    it.copy(
                        cloudHistoryLoading = false,
                        cloudHistoryVersions = list,
                    )
                }
            } catch (err: Throwable) {
                _state.update {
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
        if (isDuressIsolated() || _state.value.cloudBusy) return
        val masterChars = masterPasswordInput?.takeIf { it.isNotEmpty() }?.toCharArray()
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                val summary = cloudEngine.restoreBackupVersion(revision, masterChars)
                val updatedHistory = runCatching { cloudEngine.fetchBackupVersions() }
                    .getOrDefault(_state.value.cloudHistoryVersions)
                reloadFromStorage()
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        cloudHistoryVersions = updatedHistory,
                        bannerMessage = restoredFmt(summary.updatedAccount.lastSyncedVersion ?: 1),
                    )
                }
            } catch (err: Throwable) {
                _state.update {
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
        if (isDuressIsolated() || _state.value.cloudBusy) return
        _state.update { it.copy(cloudBusy = true) }
        viewModelScope.launch {
            try {
                cloudEngine.configureDuressCloudProtection(action)
                reloadFromStorage()
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = savedToast,
                    )
                }
            } catch (err: Throwable) {
                _state.update {
                    it.copy(
                        cloudBusy = false,
                        bannerMessage = mapCloudError(err, errors) ?: err.message,
                    )
                }
            }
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
        sftpEditor.close(sessionId)
        val remainingNext = sessions.value.firstOrNull { it.id != sessionId }?.id
        sessionRepo.closeSession(sessionId)
        if (_state.value.activeSessionId == sessionId) {
            _state.update { it.copy(activeSessionId = remainingNext, activeSessionSftpMode = false) }
        }
    }

    fun toggleSftpMode() = _state.update { it.copy(activeSessionSftpMode = !it.activeSessionSftpMode) }

    fun toggleSftpShowHiddenFiles() {
        _state.update { it.copy(sftpShowHiddenFiles = !it.sftpShowHiddenFiles) }
        persistCurrentPrefs()
    }

    fun sendSnippetToActiveSession(snippet: SnippetItem, noSessionMessage: String) {
        val targetId = _state.value.activeSessionId ?: sessions.value.firstOrNull()?.id
        if (targetId == null) {
            postBanner(noSessionMessage)
        } else {
            sessionRepo.sendTextToSession(targetId, "${snippet.command}\r")
            setActiveSession(targetId, false)
        }
    }

    suspend fun loadSftp(sessionId: String, path: String?) = sessionRepo.openOrRefreshSftp(sessionId, path)
    suspend fun readSftpFile(sessionId: String, path: String) = sessionRepo.readSftpText(sessionId, path)
    suspend fun saveSftpFile(
        sessionId: String,
        path: String,
        content: String,
        allowLegacyOverwrite: Boolean = false,
    ) = sessionRepo.saveSftpTextAtomic(sessionId, path, content, allowLegacyOverwrite)
    suspend fun createSftpDir(sessionId: String, parentPath: String, name: String) =
        sessionRepo.createSftpDir(sessionId, parentPath, name)
    suspend fun renameSftpEntry(sessionId: String, oldPath: String, newName: String) =
        sessionRepo.renameSftpEntry(sessionId, oldPath, newName)
    suspend fun chmodSftpEntry(sessionId: String, path: String, octalMode: Int) =
        sessionRepo.chmodSftpEntry(sessionId, path, octalMode)
    suspend fun deleteSftpEntry(sessionId: String, path: String) =
        sessionRepo.deleteSftpEntry(sessionId, path)
    fun startSftpUpload(
        sessionId: String,
        remoteDirPath: String,
        fileName: String,
        totalBytes: Long,
        allowLegacyOverwrite: Boolean = false,
        openInput: () -> InputStream?,
        onComplete: (Result<Unit>) -> Unit,
    ) {
        if (state.value.workspaceLocked) return
        val generation = workspaceGeneration
        sessionRepo.startSftpUpload(
            sessionId = sessionId,
            remoteDirPath = remoteDirPath,
            fileName = fileName,
            totalBytes = totalBytes,
            allowLegacyOverwrite = allowLegacyOverwrite,
            openInput = openInput,
            onComplete = { result ->
                if (generation == workspaceGeneration && !state.value.workspaceLocked) onComplete(result)
            },
        )
    }
    fun startSftpDownload(
        sessionId: String,
        remoteFilePath: String,
        fileName: String,
        openOutput: () -> OutputStream?,
        onCleanupFailedOutput: () -> Unit = {},
        onComplete: (Result<Unit>) -> Unit,
    ) {
        if (state.value.workspaceLocked) {
            onCleanupFailedOutput()
            return
        }
        val generation = workspaceGeneration
        sessionRepo.startSftpDownload(
            sessionId = sessionId,
            remoteFilePath = remoteFilePath,
            fileName = fileName,
            openOutput = openOutput,
            onCleanupFailedOutput = onCleanupFailedOutput,
            onComplete = { result ->
                if (generation == workspaceGeneration && !state.value.workspaceLocked) onComplete(result)
            },
        )
    }
    fun cancelSftpTransfer(sessionId: String) = sessionRepo.cancelSftpTransfer(sessionId)
    suspend fun probeServerStats(sessionId: String): Result<ServerStatsSnapshot> =
        sessionRepo.probeServerStats(sessionId)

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
        if (_state.value.generatingKey) return
        val targetStorage = activeStorage()
        _state.update { it.copy(generatingKey = true) }
        viewModelScope.launch {
            runCatching {
                val index = _state.value.keys.size + 1
                val finalName = customName.trim().ifEmpty { "android-${algorithm.id}-$index" }
                coreBridge.generateKey(
                    algorithm = algorithm,
                    name = finalName,
                    comment = "android@orbitssh",
                ).use { gen ->
                    targetStorage.saveKey(gen.metadata, gen.privateKeyUtf8)
                    gen.metadata
                }
            }.onSuccess { meta ->
                _state.update { s ->
                    s.copy(
                        keys = listOf(meta) + s.keys,
                        generatingKey = false,
                        bannerMessage = successMessage,
                    )
                }
            }.onFailure { err ->
                _state.update { s -> s.copy(generatingKey = false, bannerMessage = err.message) }
            }
        }
    }

    fun importPrivateKey(name: String, pemText: String, passphraseText: String, successMessage: String) {
        val targetStorage = activeStorage()
        val pemChars = pemText.trim().toCharArray()
        val passChars = passphraseText.toCharArray()
        viewModelScope.launch {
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
                targetStorage.saveKey(meta, pemBytes)
                _state.update { s ->
                    s.copy(keys = listOf(meta) + s.keys, bannerMessage = successMessage)
                }
            } catch (err: Throwable) {
                _state.update { it.copy(bannerMessage = err.message) }
            } finally {
                pemBytes.fill(0)
                passBytes?.fill(0)
            }
        }
    }

    fun deleteKey(keyId: String) {
        val targetStorage = activeStorage()
        _state.update { s ->
            s.copy(
                keys = s.keys.filterNot { it.id == keyId },
                hosts = s.hosts.map { if (it.authKeyId == keyId) it.copy(authKeyId = null) else it },
            )
        }
        viewModelScope.launch { targetStorage.deleteKey(keyId) }
    }

    fun savePasswordCredential(label: String, username: String, rawPassword: String, successMessage: String) {
        val targetStorage = activeStorage()
        val chars = rawPassword.toCharArray()
        if (chars.isEmpty()) return
        viewModelScope.launch {
            val bytes = charsToUtf8Bytes(chars)
            chars.fill('\u0000')
            try {
                val meta = KeychainPassword(
                    id = "p-${UUID.randomUUID()}",
                    name = label.trim().ifEmpty { "$username-password" },
                    username = username.trim(),
                    updatedAtEpochMs = System.currentTimeMillis(),
                )
                targetStorage.savePassword(meta, bytes)
                _state.update { s ->
                    s.copy(passwords = listOf(meta) + s.passwords, bannerMessage = successMessage)
                }
            } finally {
                bytes.fill(0)
            }
        }
    }

    fun deletePasswordCredential(passwordId: String) {
        val targetStorage = activeStorage()
        _state.update { s ->
            s.copy(
                passwords = s.passwords.filterNot { it.id == passwordId },
                hosts = s.hosts.map { if (it.authPasswordId == passwordId) it.copy(authPasswordId = null) else it },
            )
        }
        viewModelScope.launch { targetStorage.deletePassword(passwordId) }
    }

    fun addSnippet(title: String, category: String, command: String) {
        val targetStorage = activeStorage()
        val cleanCmd = command.trim()
        if (cleanCmd.isEmpty()) return
        val item = SnippetItem(
            id = "sn-${UUID.randomUUID()}",
            title = title.trim().ifEmpty { cleanCmd.take(24) },
            category = category.trim().ifEmpty { "Shell" },
            command = cleanCmd,
        )
        _state.update { s -> s.copy(snippets = s.snippets + item) }
        viewModelScope.launch { targetStorage.upsertSnippet(item) }
    }

    fun deleteSnippet(snippetId: String) {
        val targetStorage = activeStorage()
        _state.update { s -> s.copy(snippets = s.snippets.filterNot { it.id == snippetId }) }
        viewModelScope.launch { targetStorage.deleteSnippet(snippetId) }
    }

    fun addLocalForwardRule(
        name: String,
        hostId: String,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ) {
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
        val targetStorage = activeStorage()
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
        viewModelScope.launch { targetStorage.upsertForward(rule) }
    }

    fun deleteForwardRule(ruleId: String) {
        val targetStorage = activeStorage()
        sessionRepo.stopLocalForward(ruleId)
        _state.update { s -> s.copy(forwards = s.forwards.filterNot { it.id == ruleId }) }
        viewModelScope.launch { targetStorage.deleteForward(ruleId) }
    }

    fun toggleForward(
        rule: PortForwardRule,
        needSessionMessageFmt: (String) -> String,
        startedMessageFmt: (Int) -> String,
        failureMessage: String,
    ) {
        if (activeForwards.value.containsKey(rule.id)) {
            sessionRepo.stopLocalForward(rule.id)
            return
        }
        val hostName = _state.value.hosts.firstOrNull { it.id == rule.hostId }?.name ?: rule.hostId
        viewModelScope.launch {
            sessionRepo.startLocalForward(rule)
                .onSuccess { boundPort ->
                    postBanner(startedMessageFmt(boundPort))
                }
                .onFailure { err ->
                    val msg = if (err.message == "NO_ACTIVE_SESSION_FOR_HOST") {
                        needSessionMessageFmt(hostName)
                    } else {
                        err.message ?: failureMessage
                    }
                    postBanner(msg)
                }
        }
    }

    // ---- Preferences, App Lock, Biometric & Duress Workspace ----

    fun setTerminalTheme(theme: TerminalThemeId) {
        _state.update { it.copy(terminalTheme = theme) }
        sessionRepo.applyThemeToAll(theme)
        persistCurrentPrefs()
    }

    fun adjustFontSize(delta: Int) {
        _state.update { s ->
            s.copy(terminalFontSizeSp = (s.terminalFontSizeSp + delta).coerceIn(10, 22))
        }
        persistCurrentPrefs()
    }

    fun setBiometricEnabled(enabled: Boolean, unavailableMessage: String, deviceCanAuthenticate: Boolean) {
        if (isDuressIsolated()) return
        if (enabled && (!_state.value.hasPrimaryLockPassword || !deviceCanAuthenticate)) {
            postBanner(unavailableMessage)
            return
        }
        _state.update { it.copy(biometricEnabled = enabled) }
        persistCurrentPrefs()
    }

    fun configurePrimaryLockPassword(rawPassword: String, minCharsMessage: String, savedMessage: String) {
        if (isDuressIsolated()) return
        val chars = rawPassword.toCharArray()
        if (chars.size < AppLockVerifier.MIN_PASSWORD_CHARS) {
            chars.fill('\u0000')
            postBanner(minCharsMessage)
            return
        }
        viewModelScope.launch {
            try {
                storage.setPrimaryLockPassword(chars)
                _state.update {
                    it.copy(hasPrimaryLockPassword = true, bannerMessage = savedMessage)
                }
            } catch (err: Throwable) {
                postBanner(err.message ?: minCharsMessage)
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    fun disableAppLock(clearedMessage: String) {
        if (isDuressIsolated()) return
        viewModelScope.launch {
            storage.clearAllLockPasswords()
            _state.update {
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
        if (isDuressIsolated()) return
        val chars = rawPassword.toCharArray()
        if (chars.size < AppLockVerifier.MIN_PASSWORD_CHARS) {
            chars.fill('\u0000')
            postBanner(minCharsMessage)
            return
        }
        viewModelScope.launch {
            try {
                storage.setDuressPassword(chars)
                _state.update {
                    it.copy(hasDuressPassword = true, bannerMessage = savedMessage)
                }
            } catch (err: Throwable) {
                postBanner(err.message ?: minCharsMessage)
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    fun removeDuressPassword(clearedMessage: String) {
        if (isDuressIsolated()) return
        viewModelScope.launch {
            storage.clearDuressPassword()
            _state.update { it.copy(hasDuressPassword = false, bannerMessage = clearedMessage) }
        }
    }

    fun lockWorkspace(missingPasswordMessage: String? = null) {
        if (!_state.value.hasPrimaryLockPassword) {
            if (missingPasswordMessage != null) postBanner(missingPasswordMessage)
            return
        }
        workspaceGeneration++
        sftpEditor.clear()
        _state.value.tofuPrompt?.decision?.complete(HostKeyDecision.REJECT)
        _state.value.interactivePrompt?.response?.complete(emptyList())
        cloudEngine.clearUnlockedTeams()
        val suppressBiometric = duressSessionActive || _state.value.alternateWorkspaceActive
        _state.update {
            it.copy(
                workspaceLocked = true,
                hosts = emptyList(),
                knownHostPins = emptyMap(),
                keys = emptyList(),
                passwords = emptyList(),
                snippets = emptyList(),
                forwards = emptyList(),
                hasDuressPassword = false,
                biometricEnabled = if (suppressBiometric) false else it.biometricEnabled,
                cloudAccount = null,
                hasSavedCloudMasterPassword = false,
                duressCloudAction = DuressCloudAction.NONE,
                hasDuressCloudTicket = false,
                cloudHistoryVersions = emptyList(),
                cloudHistoryLoading = false,
                cloudMfaChallenge = null,
                teams = emptyList(),
                teamSharedHosts = emptyList(),
                pendingConnect = null,
                pendingTeamConnect = null,
                tofuPrompt = null,
                interactivePrompt = null,
                keyChangedAlert = null,
                connectError = null,
            )
        }
    }

    fun unlockWithPassword(
        attempt: String,
        onInvalid: () -> Unit,
        onCooldown: (Int) -> Unit = { _ -> onInvalid() },
    ) {
        val chars = attempt.toCharArray()
        if (chars.isEmpty()) {
            onInvalid()
            return
        }
        viewModelScope.launch {
            val outcome = try {
                storage.verifyUnlockPasswordThrottled(chars, clockEpochMs())
            } finally {
                chars.fill('\u0000')
            }
            when (outcome) {
                com.orbitssh.core.storage.ThrottledUnlockOutcome.Primary -> unlockWithPrimary()
                com.orbitssh.core.storage.ThrottledUnlockOutcome.Duress -> enterDuressWorkspace()
                is com.orbitssh.core.storage.ThrottledUnlockOutcome.Invalid -> {
                    if (outcome.cooldownSeconds > 0) onCooldown(outcome.cooldownSeconds) else onInvalid()
                }
                is com.orbitssh.core.storage.ThrottledUnlockOutcome.LockedOut -> {
                    onCooldown(outcome.remainingSeconds)
                }
            }
        }
    }

    fun unlockWithPrimary() {
        val wasDuress = duressSessionActive || _state.value.alternateWorkspaceActive
        if (wasDuress) {
            workspaceGeneration++
            sftpEditor.clear()
            sessionRepo.disconnectAll()
        }
        duressSessionActive = false
        duressDecoyStorage = InMemoryVaultStorage()
        cloudEngine.setDuressIsolation(false)
        _state.update { it.copy(workspaceLocked = false, alternateWorkspaceActive = false) }
        viewModelScope.launch(ioDispatcher) {
            reloadFromStorage(initialLoad = false)
        }
    }

    fun enterDuressWorkspace() {
        workspaceGeneration++
        sftpEditor.clear()
        duressSessionActive = true
        duressDecoyStorage = InMemoryVaultStorage()
        cloudEngine.setDuressIsolation(true)
        sessionRepo.disconnectAll()
        cloudEngine.clearUnlockedTeams()
        _state.update {
            it.copy(
                workspaceLocked = false,
                alternateWorkspaceActive = true,
                hosts = emptyList(),
                knownHostPins = emptyMap(),
                keys = emptyList(),
                passwords = emptyList(),
                snippets = SqliteVaultStorage.defaultSnippets(),
                forwards = emptyList(),
                hasPrimaryLockPassword = true,
                hasDuressPassword = false,
                biometricEnabled = false,
                cloudAccount = null,
                hasSavedCloudMasterPassword = false,
                duressCloudAction = DuressCloudAction.NONE,
                hasDuressCloudTicket = false,
                cloudHistoryVersions = emptyList(),
                cloudHistoryLoading = false,
                cloudBusy = false,
                cloudMfaChallenge = null,
                teams = emptyList(),
                teamSharedHosts = emptyList(),
                activeSessionId = null,
                activeSessionSftpMode = false,
                reconnectingSessionId = null,
                pendingConnect = null,
                pendingTeamConnect = null,
                tofuPrompt = null,
                interactivePrompt = null,
                keyChangedAlert = null,
                currentTab = MainTab.HOSTS,
            )
        }
        viewModelScope.launch {
            cloudEngine.activateDuressProtectionIfConfigured()
        }
    }

    override fun onCleared() {
        workspaceGeneration++
        sftpEditor.clear()
        super.onCleared()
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
        val targetStorage = activeStorage()
        viewModelScope.launch { targetStorage.savePreferences(prefs) }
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
                return OrbitViewModel(
                    storage = SqliteVaultStorage(appCtx),
                    sessionRepo = AndroidSessionRepository(appCtx),
                    coreBridge = OrbitCoreBridge(),
                ) as T
            }
        }
    }
}
