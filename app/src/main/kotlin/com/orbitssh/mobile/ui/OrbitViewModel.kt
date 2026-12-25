package com.orbitssh.mobile.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.model.ForwardType
import com.orbitssh.core.model.HostFilter
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostKeyTrustOutcome
import com.orbitssh.core.model.HostPolicy
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.KnownHostPin
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.model.VaultSection
import com.orbitssh.core.model.WorkspaceSpace
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID

enum class MainTab {
    HOSTS,
    SESSIONS,
    VAULT,
    SETTINGS,
}

data class OrbitUiState(
    val currentTab: MainTab = MainTab.HOSTS,
    val workspaceLocked: Boolean = false,
    val alternateWorkspaceActive: Boolean = false,
    val hostSpace: WorkspaceSpace = WorkspaceSpace.PERSONAL,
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
    val biometricEnabled: Boolean = true,
    val coreVersion: String = "...",
    val generatingKey: Boolean = false,
    val activeSessionId: String? = null,
    val activeSessionSftpMode: Boolean = false,
    val bannerMessage: String? = null,
) {
    val visibleHosts: List<HostProfile>
        get() = if (alternateWorkspaceActive) {
            emptyList()
        } else {
            HostPolicy.filterHosts(hosts, hostSpace, hostFilter, hostGroup, hostQuery)
        }
}

class OrbitViewModel(
    private val coreBridge: OrbitCoreBridge = OrbitCoreBridge(),
) : ViewModel() {

    private val _state = MutableStateFlow(
        OrbitUiState(
            coreVersion = coreBridge.getCoreVersion(),
            hosts = defaultSampleHosts(),
            knownHostPins = defaultSamplePins(),
            keys = defaultSampleKeys(),
            passwords = defaultSamplePasswords(),
            snippets = defaultSampleSnippets(),
            forwards = defaultSampleForwards(),
        ),
    )
    val state: StateFlow<OrbitUiState> = _state.asStateFlow()

    fun selectTab(tab: MainTab) = _state.update { it.copy(currentTab = tab) }

    fun toggleHostSpace() = _state.update {
        it.copy(
            hostSpace = if (it.hostSpace == WorkspaceSpace.PERSONAL) WorkspaceSpace.TEAM else WorkspaceSpace.PERSONAL,
            hostGroup = HostGroup.ALL,
        )
    }

    fun setHostFilter(filter: HostFilter) = _state.update { it.copy(hostFilter = filter) }

    fun setHostGroup(group: HostGroup) = _state.update { it.copy(hostGroup = group) }

    fun setHostQuery(query: String) = _state.update { it.copy(hostQuery = query) }

    fun toggleFavorite(hostId: String) = _state.update { s ->
        s.copy(hosts = s.hosts.map { if (it.id == hostId) it.copy(favorite = !it.favorite) else it })
    }

    fun saveHost(host: HostProfile) = _state.update { s ->
        val exists = s.hosts.any { it.id == host.id }
        val updated = if (exists) {
            s.hosts.map { if (it.id == host.id) host else it }
        } else {
            listOf(host) + s.hosts
        }
        s.copy(hosts = updated)
    }

    fun deleteHost(hostId: String) = _state.update { s ->
        s.copy(hosts = s.hosts.filterNot { it.id == hostId })
    }

    fun markHostConnected(hostId: String, timestamp: Long = System.currentTimeMillis()) = _state.update { s ->
        s.copy(hosts = s.hosts.map { if (it.id == hostId) it.copy(lastConnectedAt = timestamp) else it })
    }

    fun checkHostKey(trustKey: String, fingerprintSha256: String): HostKeyTrustOutcome {
        return HostPolicy.evaluateHostKey(_state.value.knownHostPins, trustKey, fingerprintSha256)
    }

    fun pinHostKey(trustKey: String, algorithm: String, fingerprintSha256: String) = _state.update { s ->
        s.copy(
            knownHostPins = s.knownHostPins + (
                trustKey to KnownHostPin(trustKey, algorithm, fingerprintSha256)
            ),
        )
    }

    fun selectVaultSection(section: VaultSection) = _state.update { it.copy(vaultSection = section) }

    fun generateEd25519Key(onSuccess: (KeychainKey) -> Unit = {}) {
        if (_state.value.generatingKey) return
        _state.update { it.copy(generatingKey = true) }
        viewModelScope.launch {
            runCatching {
                val index = _state.value.keys.size + 1
                coreBridge.generateEd25519(name = "android-ed25519-$index", comment = "android@orbitssh")
            }.onSuccess { generated ->
                _state.update { s ->
                    s.copy(keys = listOf(generated) + s.keys, generatingKey = false)
                }
                onSuccess(generated)
            }.onFailure { err ->
                _state.update { s ->
                    s.copy(generatingKey = false, bannerMessage = err.message)
                }
            }
        }
    }

    fun toggleForward(ruleId: String) = _state.update { s ->
        s.copy(forwards = s.forwards.map { if (it.id == ruleId) it.copy(enabled = !it.enabled) else it })
    }

    fun setTerminalTheme(theme: TerminalThemeId) = _state.update { it.copy(terminalTheme = theme) }

    fun adjustFontSize(delta: Int) = _state.update { s ->
        s.copy(terminalFontSizeSp = (s.terminalFontSizeSp + delta).coerceIn(10, 22))
    }

    fun setBiometricEnabled(enabled: Boolean) = _state.update { it.copy(biometricEnabled = enabled) }

    fun setActiveSession(sessionId: String?, sftpMode: Boolean = false) = _state.update {
        it.copy(
            activeSessionId = sessionId,
            activeSessionSftpMode = sftpMode,
            currentTab = if (sessionId != null) MainTab.SESSIONS else it.currentTab,
        )
    }

    fun toggleSftpMode() = _state.update { it.copy(activeSessionSftpMode = !it.activeSessionSftpMode) }

    fun lockWorkspace() = _state.update { it.copy(workspaceLocked = true) }

    fun unlockWithPrimary() = _state.update {
        it.copy(workspaceLocked = false, alternateWorkspaceActive = false)
    }

    fun unlockWithAlternate() = _state.update {
        it.copy(
            workspaceLocked = false,
            alternateWorkspaceActive = true,
            activeSessionId = null,
            activeSessionSftpMode = false,
            currentTab = MainTab.HOSTS,
        )
    }

    fun clearBanner() = _state.update { it.copy(bannerMessage = null) }

    fun createNewHost(
        name: String,
        hostname: String,
        port: Int,
        username: String,
        group: HostGroup,
        authKeyId: String?,
        jumpHostLabel: String?,
    ): HostProfile {
        return HostProfile(
            id = "h-${UUID.randomUUID()}",
            name = name.trim().ifEmpty { hostname.trim() },
            hostname = hostname.trim(),
            port = port,
            username = username.trim(),
            group = group,
            authKeyId = authKeyId,
            jumpHostLabel = jumpHostLabel?.trim()?.takeIf { it.isNotEmpty() },
            space = _state.value.hostSpace,
        )
    }

    private companion object {
        fun defaultSampleHosts(): List<HostProfile> = listOf(
            HostProfile("h1", "prod-api-01", "10.20.1.14", 22, "ops", HostGroup.PRODUCTION, listOf("api", "eu"), favorite = true, lastConnectedAt = 100L),
            HostProfile("h2", "k8s-master-hk", "43.132.88.21", 2222, "root", HostGroup.PRODUCTION, listOf("k8s", "hk"), favorite = true, lastConnectedAt = 200L),
            HostProfile("h3", "db-replica-02", "10.20.4.55", 22, "postgres", HostGroup.DATABASE, listOf("pg"), favorite = false, jumpHostLabel = "bastion-hk"),
            HostProfile("h4", "edge-gw-tokyo", "172.104.92.11", 22, "admin", HostGroup.EDGE, listOf("nginx", "jp")),
            HostProfile("t1", "core-ingress-01", "10.88.0.10", 22, "sre", HostGroup.PRODUCTION, listOf("team"), favorite = true, jumpHostLabel = "bastion-hk", space = WorkspaceSpace.TEAM),
        )

        fun defaultSamplePins(): Map<String, KnownHostPin> = mapOf(
            "[10.20.1.14]:22" to KnownHostPin("[10.20.1.14]:22", "ssh-ed25519", "SHA256:9xK2vQp7mR8nL4tY6wZ1bC3dF5gH0jN2eA7uP9qS000"),
            "[43.132.88.21]:2222" to KnownHostPin("[43.132.88.21]:2222", "ssh-ed25519", "SHA256:4bM9nJ2kL8pQ5rT1vW3xY7zA0cD6eF2gH8iK4mN0000"),
        )

        fun defaultSampleKeys(): List<KeychainKey> = emptyList()

        fun defaultSamplePasswords(): List<KeychainPassword> = emptyList()

        fun defaultSampleSnippets(): List<SnippetItem> = listOf(
            SnippetItem("sn1", "Docker ps", "Docker", "docker ps --format \"table {{.Names}}\\t{{.Status}}\""),
            SnippetItem("sn2", "Nginx error log", "Web", "tail -n 20 /var/log/nginx/error.log"),
            SnippetItem("sn3", "Disk usage", "System", "df -h"),
            SnippetItem("sn4", "System uptime", "System", "uptime"),
        )

        fun defaultSampleForwards(): List<PortForwardRule> = listOf(
            PortForwardRule("f1", ForwardType.LOCAL, "127.0.0.1:5432 → db-replica-02:5432", "bastion-hk", enabled = false),
            PortForwardRule("f2", ForwardType.DYNAMIC, "127.0.0.1:1080 (SOCKS5)", "edge-gw-tokyo", enabled = false),
            PortForwardRule("f3", ForwardType.REMOTE, ":8080 → localhost:3000", "prod-api-01", enabled = false),
        )
    }
}
