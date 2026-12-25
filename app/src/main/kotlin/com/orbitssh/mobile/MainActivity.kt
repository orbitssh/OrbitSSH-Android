package com.orbitssh.mobile

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostKeyTrustOutcome
import com.orbitssh.core.model.HostProfile
import com.orbitssh.mobile.ui.MainTab
import com.orbitssh.mobile.ui.OrbitViewModel
import com.orbitssh.mobile.ui.screens.ConnectAuthDialog
import com.orbitssh.mobile.ui.screens.HostFormDialog
import com.orbitssh.mobile.ui.screens.HostKeyChangedDialog
import com.orbitssh.mobile.ui.screens.HostsScreen
import com.orbitssh.mobile.ui.screens.LockOverlayDialog
import com.orbitssh.mobile.ui.screens.SessionsScreen
import com.orbitssh.mobile.ui.screens.SettingsScreen
import com.orbitssh.mobile.ui.screens.TofuFingerprintDialog
import com.orbitssh.mobile.ui.screens.VaultScreen
import com.orbitssh.mobile.ui.theme.OrbitMidnight
import com.orbitssh.mobile.ui.theme.OrbitMidnightTheme
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.SshSessionService
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import uniffi.orbitssh_core.HostKeyDecision

private data class PendingTofuPrompt(
    val host: String,
    val port: Int,
    val trustKey: String,
    val algorithm: String,
    val fingerprintSha256: String,
    val decision: CompletableDeferred<HostKeyDecision>,
)

private data class KeyChangedAlert(
    val host: String,
    val port: Int,
    val pinnedFingerprint: String,
    val actualFingerprint: String,
)

class MainActivity : ComponentActivity() {

    private val viewModel: OrbitViewModel by viewModels()
    private val serviceFlow = MutableStateFlow<SshSessionService?>(null)
    private var bound = false

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val binder = service as? SshSessionService.LocalBinder
            serviceFlow.value = binder?.getService()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceFlow.value = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Enforce screen capture protection across the entire app
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(0xFF121721.toInt()),
            navigationBarStyle = SystemBarStyle.dark(0xFF151A24.toInt()),
        )

        setContent {
            OrbitMidnightTheme {
                OrbitAndroidApp(
                    viewModel = viewModel,
                    serviceFlow = serviceFlow,
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val intent = Intent(this, SshSessionService::class.java)
        bound = bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
    }

    override fun onStop() {
        if (bound) {
            unbindService(serviceConnection)
            bound = false
        }
        serviceFlow.value = null
        super.onStop()
    }
}

@Composable
private fun OrbitAndroidApp(
    viewModel: OrbitViewModel,
    serviceFlow: StateFlow<SshSessionService?>,
) {
    val state by viewModel.state.collectAsState()
    val service by serviceFlow.collectAsState()
    val sessionsFlow = remember(service) { service?.sessions }
    val sessions: List<LiveSshSession> = sessionsFlow?.collectAsState()?.value ?: emptyList()

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    var editingHost by remember { mutableStateOf<HostProfile?>(null) }
    var showNewHostDialog by remember { mutableStateOf(false) }

    var pendingConnectHost by remember { mutableStateOf<Pair<HostProfile, Boolean>?>(null) }
    var connectBusy by remember { mutableStateOf(false) }
    var connectError by remember { mutableStateOf<String?>(null) }

    var tofuPrompt by remember { mutableStateOf<PendingTofuPrompt?>(null) }
    var keyChangedAlert by remember { mutableStateOf<KeyChangedAlert?>(null) }
    var showSnippetsDialog by remember { mutableStateOf(false) }
    var lockError by remember { mutableStateOf<String?>(null) }

    val pubkeyCopiedText = stringResource(R.string.pubkey_copied)
    val keyGeneratedText = stringResource(R.string.key_generated)
    val lockErrorText = stringResource(R.string.lock_error)
    val noSessionsText = stringResource(R.string.no_sessions)

    LaunchedEffect(state.bannerMessage) {
        val msg = state.bannerMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    LaunchedEffect(state.terminalTheme, service) {
        service?.applyThemeToAll(state.terminalTheme)
    }

    if (state.workspaceLocked) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(OrbitMidnight.Canvas)
                .safeDrawingPadding(),
            contentAlignment = Alignment.Center,
        ) {
            LockOverlayDialog(
                error = lockError,
                onUnlock = { pwd ->
                    if (pwd.isBlank()) {
                        lockError = lockErrorText
                    } else {
                        lockError = null
                        viewModel.unlockWithPrimary()
                    }
                },
            )
        }
        return
    }

    val connectedHostIds = remember(sessions) { sessions.map { it.host.id }.toSet() }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas)
            .safeDrawingPadding(),
        containerColor = OrbitMidnight.Canvas,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            Column {
                HorizontalDivider(color = OrbitMidnight.Border)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(OrbitMidnight.NavBar)
                        .padding(vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    BottomTabItem(
                        label = stringResource(R.string.tab_hosts),
                        selected = state.currentTab == MainTab.HOSTS,
                        onClick = { viewModel.selectTab(MainTab.HOSTS) },
                    )
                    BottomTabItem(
                        label = if (sessions.isNotEmpty()) {
                            "${stringResource(R.string.tab_sessions)} (${sessions.size})"
                        } else {
                            stringResource(R.string.tab_sessions)
                        },
                        selected = state.currentTab == MainTab.SESSIONS,
                        onClick = { viewModel.selectTab(MainTab.SESSIONS) },
                    )
                    BottomTabItem(
                        label = stringResource(R.string.tab_vault),
                        selected = state.currentTab == MainTab.VAULT,
                        onClick = { viewModel.selectTab(MainTab.VAULT) },
                    )
                    BottomTabItem(
                        label = stringResource(R.string.tab_settings),
                        selected = state.currentTab == MainTab.SETTINGS,
                        onClick = { viewModel.selectTab(MainTab.SETTINGS) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (state.currentTab) {
                MainTab.HOSTS -> HostsScreen(
                    state = state,
                    connectedHostIds = connectedHostIds,
                    onToggleSpace = viewModel::toggleHostSpace,
                    onAddHost = { showNewHostDialog = true },
                    onQueryChange = viewModel::setHostQuery,
                    onFilterSelect = viewModel::setHostFilter,
                    onGroupSelect = viewModel::setHostGroup,
                    onToggleFavorite = viewModel::toggleFavorite,
                    onConnectHost = { host, openSftp ->
                        connectError = null
                        pendingConnectHost = host to openSftp
                    },
                    onEditHost = { host -> editingHost = host },
                )

                MainTab.SESSIONS -> SessionsScreen(
                    state = state,
                    sessions = sessions,
                    onSelectSession = { id -> viewModel.setActiveSession(id, state.activeSessionSftpMode) },
                    onCloseSession = { id ->
                        service?.closeSession(id)
                        if (state.activeSessionId == id) {
                            val next = sessions.firstOrNull { it.id != id }?.id
                            viewModel.setActiveSession(next, false)
                        }
                    },
                    onToggleSftpMode = viewModel::toggleSftpMode,
                    onFontSizeDelta = viewModel::adjustFontSize,
                    onOpenSnippets = { showSnippetsDialog = true },
                    onGoHosts = { viewModel.selectTab(MainTab.HOSTS) },
                    onLoadSftp = { sessionId, path ->
                        service?.openOrRefreshSftp(sessionId, path)
                    },
                    onReadSftpFile = { sessionId, path ->
                        service?.readSftpText(sessionId, path)
                            ?: Result.failure(IllegalStateException("Service unavailable"))
                    },
                    onSaveSftpFile = { sessionId, path, content ->
                        service?.saveSftpTextAtomic(sessionId, path, content)
                            ?: Result.failure(IllegalStateException("Service unavailable"))
                    },
                    onCreateSftpDir = { sessionId, parent, name ->
                        service?.createSftpDir(sessionId, parent, name)
                            ?: Result.failure(IllegalStateException("Service unavailable"))
                    },
                    onBannerMessage = { msg ->
                        scope.launch { snackbarHostState.showSnackbar(msg) }
                    },
                )

                MainTab.VAULT -> VaultScreen(
                    state = state,
                    onSelectSection = viewModel::selectVaultSection,
                    onGenerateKey = {
                        viewModel.generateEd25519Key {
                            scope.launch { snackbarHostState.showSnackbar(keyGeneratedText) }
                        }
                    },
                    onCopyPubKey = {
                        scope.launch { snackbarHostState.showSnackbar(pubkeyCopiedText) }
                    },
                    onRunSnippet = { snippet ->
                        val activeId = state.activeSessionId ?: sessions.firstOrNull()?.id
                        if (activeId == null) {
                            scope.launch { snackbarHostState.showSnackbar(noSessionsText) }
                        } else {
                            service?.sendTextToSession(activeId, "${snippet.command}\r")
                            viewModel.setActiveSession(activeId, false)
                        }
                    },
                    onToggleForward = viewModel::toggleForward,
                )

                MainTab.SETTINGS -> SettingsScreen(
                    state = state,
                    onLockNow = viewModel::lockWorkspace,
                    onBiometricToggle = viewModel::setBiometricEnabled,
                    onThemeSelect = { theme ->
                        viewModel.setTerminalTheme(theme)
                        service?.applyThemeToAll(theme)
                    },
                    onFontSizeDelta = viewModel::adjustFontSize,
                )
            }
        }
    }

    if (showNewHostDialog || editingHost != null) {
        val existing = editingHost
        HostFormDialog(
            existing = existing,
            keys = state.keys,
            onDismiss = {
                showNewHostDialog = false
                editingHost = null
            },
            onSave = { name, hostname, port, username, group, authKeyId, jump ->
                val host = if (existing != null) {
                    existing.copy(
                        name = name.trim().ifEmpty { hostname.trim() },
                        hostname = hostname.trim(),
                        port = port,
                        username = username.trim(),
                        group = group,
                        authKeyId = authKeyId,
                        jumpHostLabel = jump,
                    )
                } else {
                    viewModel.createNewHost(name, hostname, port, username, group, authKeyId, jump)
                }
                viewModel.saveHost(host)
                showNewHostDialog = false
                editingHost = null
            },
            onDelete = existing?.let { host ->
                {
                    viewModel.deleteHost(host.id)
                    editingHost = null
                }
            },
        )
    }

    val connectTarget = pendingConnectHost
    if (connectTarget != null) {
        val (host, openSftp) = connectTarget
        val savedKey = host.authKeyId?.let { keyId -> state.keys.firstOrNull { it.id == keyId } }
        val startConnect: (SshCredential) -> Unit = { credential ->
            val svc = service
            if (svc == null) {
                connectError = "Session service is starting…"
            } else {
                connectBusy = true
                connectError = null
                val mainHandler = Handler(Looper.getMainLooper())
                val approval = object : HostKeyApproval {
                    override fun verify(
                        verifyHost: String,
                        verifyPort: Int,
                        algorithm: String,
                        fingerprintSha256: String,
                    ): HostKeyDecision {
                        val trustKey = "[${verifyHost.trim().lowercase()}]:$verifyPort"
                        return when (viewModel.checkHostKey(trustKey, fingerprintSha256)) {
                            HostKeyTrustOutcome.MATCHED_PIN -> HostKeyDecision.ACCEPT
                            HostKeyTrustOutcome.KEY_CHANGED_BLOCKED -> {
                                val pinned = viewModel.state.value.knownHostPins[trustKey]?.fingerprintSha256.orEmpty()
                                mainHandler.post {
                                    keyChangedAlert = KeyChangedAlert(
                                        host = verifyHost,
                                        port = verifyPort,
                                        pinnedFingerprint = pinned,
                                        actualFingerprint = fingerprintSha256,
                                    )
                                }
                                HostKeyDecision.CHANGED
                            }
                            HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION -> {
                                val deferred = CompletableDeferred<HostKeyDecision>()
                                mainHandler.post {
                                    tofuPrompt = PendingTofuPrompt(
                                        host = verifyHost,
                                        port = verifyPort,
                                        trustKey = trustKey,
                                        algorithm = algorithm,
                                        fingerprintSha256 = fingerprintSha256,
                                        decision = deferred,
                                    )
                                }
                                runBlocking { deferred.await() }
                            }
                        }
                    }
                }
                scope.launch {
                    runCatching {
                        svc.connectAndOpenSession(
                            host = host,
                            credential = credential,
                            approval = approval,
                            theme = state.terminalTheme,
                        )
                    }.onSuccess { live ->
                        connectBusy = false
                        pendingConnectHost = null
                        viewModel.markHostConnected(host.id)
                        viewModel.setActiveSession(live.id, openSftp)
                    }.onFailure { err ->
                        connectBusy = false
                        connectError = err.message ?: "Connection failed"
                    }
                }
            }
        }

        ConnectAuthDialog(
            host = host,
            savedKey = savedKey,
            busy = connectBusy,
            error = connectError,
            onDismiss = {
                if (!connectBusy) pendingConnectHost = null
            },
            onSubmitPassword = { password ->
                startConnect(SshCredential.Password(password))
            },
            onSubmitKey = { key, passphrase ->
                startConnect(SshCredential.PrivateKey(key.privateKeyOpenSsh, passphrase))
            },
        )
    }

    val tofu = tofuPrompt
    if (tofu != null) {
        TofuFingerprintDialog(
            host = tofu.host,
            port = tofu.port,
            algorithm = tofu.algorithm,
            fingerprintSha256 = tofu.fingerprintSha256,
            onReject = {
                tofu.decision.complete(HostKeyDecision.REJECT)
                tofuPrompt = null
            },
            onAccept = {
                viewModel.pinHostKey(tofu.trustKey, tofu.algorithm, tofu.fingerprintSha256)
                tofu.decision.complete(HostKeyDecision.ACCEPT)
                tofuPrompt = null
            },
        )
    }

    val alert = keyChangedAlert
    if (alert != null) {
        HostKeyChangedDialog(
            host = alert.host,
            port = alert.port,
            pinnedFingerprint = alert.pinnedFingerprint,
            actualFingerprint = alert.actualFingerprint,
            onDismiss = { keyChangedAlert = null },
        )
    }

    if (showSnippetsDialog) {
        AlertDialog(
            onDismissRequest = { showSnippetsDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.vault_snippets),
                    color = OrbitMidnight.Foreground,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    state.snippets.forEach { snippet ->
                        Surface(
                            onClick = {
                                val targetId = state.activeSessionId ?: sessions.firstOrNull()?.id
                                if (targetId != null) {
                                    service?.sendTextToSession(targetId, "${snippet.command}\r")
                                }
                                showSnippetsDialog = false
                            },
                            shape = RoundedCornerShape(8.dp),
                            color = OrbitMidnight.Canvas,
                            border = BorderStroke(1.dp, OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(snippet.title, color = OrbitMidnight.Foreground, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                Text(snippet.command, color = OrbitMidnight.Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace, maxLines = 2)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showSnippetsDialog = false }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Primary)
                }
            },
        )
    }
}

@Composable
private fun BottomTabItem(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = if (selected) OrbitMidnight.Primary.copy(alpha = 0.14f) else OrbitMidnight.NavBar,
    ) {
        Text(
            text = label,
            color = if (selected) OrbitMidnight.Primary else OrbitMidnight.Muted,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
        )
    }
}
