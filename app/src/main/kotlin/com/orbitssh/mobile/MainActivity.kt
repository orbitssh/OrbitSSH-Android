package com.orbitssh.mobile

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.orbitssh.core.model.HostProfile
import com.orbitssh.mobile.security.BiometricUnlockHelper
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

class MainActivity : FragmentActivity() {

    private val viewModel: OrbitViewModel by viewModels { OrbitViewModel.factory(applicationContext) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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
                    activity = this,
                    viewModel = viewModel,
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.bindSessions()
        viewModel.onAppForegrounded()
    }

    override fun onStop() {
        viewModel.onAppBackgrounded()
        viewModel.unbindSessions()
        super.onStop()
    }
}

@Composable
private fun OrbitAndroidApp(
    activity: FragmentActivity,
    viewModel: OrbitViewModel,
) {
    val context = LocalContext.current
    val state by viewModel.state.collectAsState()
    val sessions by viewModel.sessions.collectAsState()
    val activeForwards by viewModel.activeForwards.collectAsState()

    val snackbarHostState = remember { SnackbarHostState() }
    val notificationPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* User preference respected; foreground session still runs */ }

    var editingHost by remember { mutableStateOf<HostProfile?>(null) }
    var showNewHostDialog by remember { mutableStateOf(false) }
    var showSnippetsDialog by remember { mutableStateOf(false) }
    var lockError by remember { mutableStateOf<String?>(null) }

    val pubkeyCopiedText = stringResource(R.string.pubkey_copied)
    val keyGeneratedText = stringResource(R.string.key_generated)
    val keyImportedText = stringResource(R.string.key_imported)
    val passwordSavedText = stringResource(R.string.password_saved)
    val lockErrorText = stringResource(R.string.lock_error)
    val lockMinCharsText = stringResource(R.string.lock_min_chars)
    val lockSavedText = stringResource(R.string.lock_saved)
    val lockClearedText = stringResource(R.string.lock_cleared)
    val duressSavedText = stringResource(R.string.duress_saved)
    val duressClearedText = stringResource(R.string.duress_cleared)
    val biometricUnavailableText = stringResource(R.string.biometric_unavailable)
    val biometricTitle = stringResource(R.string.biometric_prompt_title)
    val biometricSub = stringResource(R.string.biometric_prompt_sub)
    val usePasswordLabel = stringResource(R.string.use_password)
    val noSessionsText = stringResource(R.string.no_sessions)
    val connectFailedText = stringResource(R.string.connect_failed)

    LaunchedEffect(state.bannerMessage) {
        val msg = state.bannerMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    val triggerBiometric: () -> Unit = {
        BiometricUnlockHelper.promptUnlock(
            activity = activity,
            title = biometricTitle,
            subtitle = biometricSub,
            negativeButtonText = usePasswordLabel,
            onAuthenticated = {
                lockError = null
                viewModel.unlockWithPrimary()
            },
            onError = { err -> lockError = err },
        )
    }

    if (state.workspaceLocked) {
        val canBio = state.biometricEnabled && remember(context) { BiometricUnlockHelper.canAuthenticate(context) }
        LaunchedEffect(state.workspaceLocked, canBio) {
            if (canBio) triggerBiometric()
        }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(OrbitMidnight.Canvas)
                .safeDrawingPadding(),
            contentAlignment = Alignment.Center,
        ) {
            LockOverlayDialog(
                showBiometricButton = canBio,
                error = lockError,
                onUnlock = { attempt ->
                    viewModel.unlockWithPassword(attempt) {
                        lockError = lockErrorText
                    }
                },
                onBiometricClick = triggerBiometric,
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
                    onAddHost = { showNewHostDialog = true },
                    onQueryChange = viewModel::setHostQuery,
                    onFilterSelect = viewModel::setHostFilter,
                    onGroupSelect = viewModel::setHostGroup,
                    onToggleFavorite = viewModel::toggleFavorite,
                    onConnectHost = { host, openSftp ->
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                            PackageManager.PERMISSION_GRANTED
                        ) {
                            notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                        viewModel.beginConnectHost(host, openSftp)
                    },
                    onEditHost = { host -> editingHost = host },
                )

                MainTab.SESSIONS -> SessionsScreen(
                    state = state,
                    sessions = sessions,
                    onSelectSession = { id -> viewModel.setActiveSession(id, state.activeSessionSftpMode) },
                    onCloseSession = viewModel::closeSession,
                    onToggleSftpMode = viewModel::toggleSftpMode,
                    onFontSizeDelta = viewModel::adjustFontSize,
                    onOpenSnippets = { showSnippetsDialog = true },
                    onGoHosts = { viewModel.selectTab(MainTab.HOSTS) },
                    onLoadSftp = viewModel::loadSftp,
                    onReadSftpFile = viewModel::readSftpFile,
                    onSaveSftpFile = viewModel::saveSftpFile,
                    onCreateSftpDir = viewModel::createSftpDir,
                    onBannerMessage = viewModel::postBanner,
                )

                MainTab.VAULT -> {
                    val forwardNeedSessionFmt = stringResource(R.string.forward_need_session, "%s")
                    val forwardStartedFmt = stringResource(R.string.forward_started, 0)
                    VaultScreen(
                        state = state,
                        activeForwards = activeForwards,
                        onSelectSection = viewModel::selectVaultSection,
                        onGenerateKey = { viewModel.generateEd25519Key(keyGeneratedText) },
                        onImportKey = { name, pem, passphrase ->
                            viewModel.importPrivateKey(name, pem, passphrase, keyImportedText)
                        },
                        onDeleteKey = viewModel::deleteKey,
                        onSavePassword = { label, user, pwd ->
                            viewModel.savePasswordCredential(label, user, pwd, passwordSavedText)
                        },
                        onDeletePassword = viewModel::deletePasswordCredential,
                        onCopyPubKey = { viewModel.postBanner(pubkeyCopiedText) },
                        onAddSnippet = viewModel::addSnippet,
                        onDeleteSnippet = viewModel::deleteSnippet,
                        onRunSnippet = { snippet ->
                            viewModel.sendSnippetToActiveSession(snippet, noSessionsText)
                        },
                        onAddForward = viewModel::addLocalForwardRule,
                        onDeleteForward = viewModel::deleteForwardRule,
                        onToggleForward = { rule ->
                            viewModel.toggleForward(
                                rule = rule,
                                needSessionMessageFmt = { hostName -> forwardNeedSessionFmt.replace("%s", hostName) },
                                startedMessageFmt = { port -> forwardStartedFmt.replace("0", port.toString()) },
                            )
                        },
                        onBannerMessage = viewModel::postBanner,
                    )
                }

                MainTab.SETTINGS -> SettingsScreen(
                    state = state,
                    onSetPrimaryLockPassword = { pwd ->
                        viewModel.configurePrimaryLockPassword(pwd, lockMinCharsText, lockSavedText)
                    },
                    onDisableAppLock = { viewModel.disableAppLock(lockClearedText) },
                    onSetDuressPassword = { pwd ->
                        viewModel.configureDuressPassword(pwd, lockMinCharsText, duressSavedText)
                    },
                    onRemoveDuressPassword = { viewModel.removeDuressPassword(duressClearedText) },
                    onLockNow = {
                        lockError = null
                        viewModel.lockWorkspace(biometricUnavailableText)
                    },
                    onBiometricToggle = { enabled ->
                        viewModel.setBiometricEnabled(
                            enabled = enabled,
                            unavailableMessage = biometricUnavailableText,
                            deviceCanAuthenticate = BiometricUnlockHelper.canAuthenticate(context),
                        )
                    },
                    onRevokeHostPin = viewModel::revokeHostPin,
                    onThemeSelect = viewModel::setTerminalTheme,
                    onFontSizeDelta = viewModel::adjustFontSize,
                )
            }
        }
    }

    if (showNewHostDialog || editingHost != null) {
        val existing = editingHost
        HostFormDialog(
            existing = existing,
            allHosts = state.hosts,
            keys = state.keys,
            passwords = state.passwords,
            onDismiss = {
                showNewHostDialog = false
                editingHost = null
            },
            onSave = { name, hostname, port, username, group, tagsCsv, authKeyId, authPasswordId, jumpHostId ->
                val tags = tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                val host = if (existing != null) {
                    existing.copy(
                        name = name.trim().ifEmpty { hostname.trim() },
                        hostname = hostname.trim(),
                        port = port,
                        username = username.trim(),
                        group = group,
                        tags = tags,
                        authKeyId = authKeyId,
                        authPasswordId = authPasswordId,
                        jumpHostId = jumpHostId,
                    )
                } else {
                    viewModel.createNewHost(name, hostname, port, username, group, tagsCsv, authKeyId, authPasswordId, jumpHostId)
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

    val pendingConnect = state.pendingConnect
    if (pendingConnect != null) {
        val host = pendingConnect.host
        val jump = pendingConnect.jumpHost
        val savedKey = host.authKeyId?.let { id -> state.keys.firstOrNull { it.id == id } }
        val savedPwd = host.authPasswordId?.let { id -> state.passwords.firstOrNull { it.id == id } }
        val jumpHasCred = jump != null && (jump.authKeyId != null || jump.authPasswordId != null)

        ConnectAuthDialog(
            host = host,
            jumpHost = jump,
            savedKey = savedKey,
            savedPassword = savedPwd,
            jumpHasSavedCred = jumpHasCred,
            busy = state.connectBusy,
            error = state.connectError,
            onDismiss = viewModel::dismissConnectDialog,
            onSubmit = { secret, jumpSecret ->
                viewModel.submitConnect(secret, jumpSecret, connectFailedText)
            },
        )
    }

    val tofu = state.tofuPrompt
    if (tofu != null) {
        TofuFingerprintDialog(
            host = tofu.host,
            port = tofu.port,
            algorithm = tofu.algorithm,
            fingerprintSha256 = tofu.fingerprintSha256,
            onReject = viewModel::rejectTofu,
            onAccept = viewModel::acceptTofu,
        )
    }

    val alert = state.keyChangedAlert
    if (alert != null) {
        HostKeyChangedDialog(
            host = alert.host,
            port = alert.port,
            pinnedFingerprint = alert.pinnedFingerprint,
            actualFingerprint = alert.actualFingerprint,
            onDismiss = viewModel::dismissKeyChangedAlert,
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
                                viewModel.sendSnippetToActiveSession(snippet, noSessionsText)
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
