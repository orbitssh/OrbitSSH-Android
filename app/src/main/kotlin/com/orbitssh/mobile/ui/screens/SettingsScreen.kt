package com.orbitssh.mobile.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun SettingsScreen(
    state: OrbitUiState,
    onCloudSignIn: (email: String, password: String) -> Unit,
    onCloudVerifyMfa: (code: String, useYubiOtp: Boolean) -> Unit,
    onCloudDismissMfa: () -> Unit,
    onCloudSignOut: () -> Unit,
    onCloudSyncNow: (masterPassword: String?, rememberMaster: Boolean) -> Unit,
    onCloudUnlockTeams: (accountPassword: String) -> Unit,
    onCloudLoadHistory: () -> Unit,
    onCloudRestoreVersion: (revision: String, masterPassword: String?) -> Unit,
    onConfigureDuressCloudProtection: (DuressCloudAction) -> Unit,
    onSetPrimaryLockPassword: (String) -> Unit,
    onDisableAppLock: () -> Unit,
    onSetDuressPassword: (String) -> Unit,
    onRemoveDuressPassword: () -> Unit,
    onLockNow: () -> Unit,
    onBiometricToggle: (Boolean) -> Unit,
    onRevokeHostPin: (String) -> Unit,
    onThemeSelect: (TerminalThemeId) -> Unit,
    onFontSizeDelta: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    var showCloudLoginDialog by remember { mutableStateOf(false) }
    var showMasterPasswordDialog by remember { mutableStateOf(false) }
    var showTeamUnlockDialog by remember { mutableStateOf(false) }
    var showCloudHistoryDialog by remember { mutableStateOf(false) }
    var pendingRestoreRevision by remember { mutableStateOf<String?>(null) }
    var showPrimaryLockDialog by remember { mutableStateOf(false) }
    var showDuressDialog by remember { mutableStateOf(false) }
    var showPinsDialog by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        Text(
            text = stringResource(R.string.tab_settings),
            color = OrbitMidnight.Foreground,
            fontSize = 18.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
        )
        HorizontalDivider(color = OrbitMidnight.Border)

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { Spacer(Modifier.height(4.dp)) }
            if (state.resumeBrowserLogin && !state.alternateWorkspaceActive) {
                item { Text(stringResource(R.string.cloud_resume_after_lock), color = OrbitMidnight.Foreground) }
            }

            if (state.alternateWorkspaceActive) {
                item {
                    Surface(
                        onClick = onLockNow,
                        shape = RoundedCornerShape(12.dp),
                        color = OrbitMidnight.Warning.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, OrbitMidnight.Warning.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.exit_alt_workspace),
                                color = OrbitMidnight.Warning,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text("›", color = OrbitMidnight.Warning, fontSize = 18.sp)
                        }
                    }
                }
            }

            // Orbit Cloud E2EE Sync & Team Shared Vaults Card — strictly ZERO payment, pricing, or upgrade UI
            if (!state.alternateWorkspaceActive) {
                item {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = OrbitMidnight.Panel,
                        border = BorderStroke(1.dp, OrbitMidnight.Border),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.cloud_title),
                                    color = OrbitMidnight.Foreground,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                if (state.cloudBusy) {
                                    CircularProgressIndicator(
                                        color = OrbitMidnight.Primary,
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp,
                                    )
                                }
                            }

                            val account = state.cloudAccount
                            if (account == null) {
                                Text(
                                    text = stringResource(R.string.cloud_signed_out),
                                    color = OrbitMidnight.Muted,
                                    fontSize = 12.sp,
                                )
                                Button(
                                    enabled = !state.cloudBusy,
                                    onClick = { showCloudLoginDialog = true },
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = OrbitMidnight.Primary,
                                        contentColor = OrbitMidnight.OnPrimary,
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.cloud_sign_in_btn))
                                }
                            } else {
                                Text(
                                    text = account.email,
                                    color = OrbitMidnight.Foreground,
                                    fontSize = 13.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium,
                                )
                                Text(
                                    text = if (account.syncAllowed) {
                                        stringResource(R.string.cloud_status_ready)
                                    } else {
                                        stringResource(R.string.cloud_status_not_enabled)
                                    },
                                    color = if (account.syncAllowed) OrbitMidnight.Success else OrbitMidnight.Muted,
                                    fontSize = 12.sp,
                                )
                                val syncedVer = account.lastSyncedVersion
                                Text(
                                    text = if (syncedVer != null && syncedVer > 0) {
                                        stringResource(R.string.cloud_last_sync_fmt, syncedVer)
                                    } else {
                                        stringResource(R.string.cloud_never_synced)
                                    },
                                    color = OrbitMidnight.Muted,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                )

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Button(
                                        enabled = !state.cloudBusy,
                                        onClick = {
                                            if (state.hasSavedCloudMasterPassword) {
                                                onCloudSyncNow(null, false)
                                            } else {
                                                showMasterPasswordDialog = true
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = OrbitMidnight.Primary,
                                            contentColor = OrbitMidnight.OnPrimary,
                                        ),
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text(
                                            text = stringResource(
                                                if (state.cloudBusy) R.string.cloud_syncing else R.string.cloud_sync_now_btn,
                                            ),
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Surface(
                                        onClick = { if (!state.cloudBusy) showTeamUnlockDialog = true },
                                        shape = RoundedCornerShape(20.dp),
                                        color = OrbitMidnight.Control,
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Box(
                                            contentAlignment = Alignment.Center,
                                            modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
                                        ) {
                                            Text(
                                                text = stringResource(R.string.cloud_teams_btn),
                                                color = OrbitMidnight.Foreground,
                                                fontSize = 12.sp,
                                                fontWeight = FontWeight.Medium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                }

                                if (state.teams.isNotEmpty()) {
                                    Text(
                                        text = stringResource(
                                            R.string.cloud_teams_loaded_fmt,
                                            state.teams.size,
                                            state.teamSharedHosts.size,
                                        ),
                                        color = OrbitMidnight.Primary,
                                        fontSize = 11.sp,
                                    )
                                }

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        TextButton(
                                            enabled = !state.cloudBusy,
                                            onClick = {
                                                showCloudHistoryDialog = true
                                                onCloudLoadHistory()
                                            },
                                        ) {
                                            Text(
                                                text = stringResource(R.string.cloud_history_btn),
                                                color = OrbitMidnight.Primary,
                                                fontSize = 12.sp,
                                            )
                                        }
                                        if (state.hasSavedCloudMasterPassword) {
                                            TextButton(
                                                enabled = !state.cloudBusy,
                                                onClick = { showMasterPasswordDialog = true },
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.cloud_master_title),
                                                    color = OrbitMidnight.Muted,
                                                    fontSize = 12.sp,
                                                )
                                            }
                                        }
                                    }
                                    TextButton(
                                        enabled = !state.cloudBusy,
                                        onClick = onCloudSignOut,
                                    ) {
                                        Text(
                                            text = stringResource(R.string.cloud_sign_out_btn),
                                            color = OrbitMidnight.Danger,
                                            fontSize = 12.sp,
                                        )
                                    }
                                }
                            }

                            HorizontalDivider(color = OrbitMidnight.Border)
                            Text(
                                text = stringResource(R.string.cloud_billing_note),
                                color = OrbitMidnight.Muted,
                                fontSize = 11.sp,
                            )
                        }
                    }
                }
            }

            // Security & Privacy
            item {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = OrbitMidnight.Panel,
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            text = stringResource(R.string.security_title),
                            color = OrbitMidnight.Foreground,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )

                        if (!state.alternateWorkspaceActive) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { showPrimaryLockDialog = true }
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(stringResource(R.string.lock_setup_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                    Text(
                                        text = if (state.hasPrimaryLockPassword) {
                                            stringResource(R.string.lock_status_set, state.autoLockTimeoutSeconds)
                                        } else {
                                            stringResource(R.string.lock_status_unset)
                                        },
                                        color = if (state.hasPrimaryLockPassword) OrbitMidnight.Success else OrbitMidnight.Muted,
                                        fontSize = 12.sp,
                                    )
                                }
                                Text("›", color = OrbitMidnight.Muted, fontSize = 18.sp)
                            }
                            HorizontalDivider(color = OrbitMidnight.Border)
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onLockNow)
                                .padding(vertical = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(stringResource(R.string.lock_now), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                Text(stringResource(R.string.lock_now_sub), color = OrbitMidnight.Muted, fontSize = 12.sp)
                            }
                            Text("›", color = OrbitMidnight.Muted, fontSize = 18.sp)
                        }
                        HorizontalDivider(color = OrbitMidnight.Border)

                        if (!state.alternateWorkspaceActive) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(stringResource(R.string.biometric_unlock), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                    Text(stringResource(R.string.biometric_sub), color = OrbitMidnight.Muted, fontSize = 12.sp)
                                }
                                Switch(
                                    checked = state.biometricEnabled,
                                    onCheckedChange = onBiometricToggle,
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = OrbitMidnight.OnPrimary,
                                        checkedTrackColor = OrbitMidnight.Primary,
                                        uncheckedTrackColor = OrbitMidnight.Control,
                                    ),
                                )
                            }
                            HorizontalDivider(color = OrbitMidnight.Border)
                        }

                        Column {
                            Text(stringResource(R.string.flag_secure_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(stringResource(R.string.flag_secure_sub), color = OrbitMidnight.Success, fontSize = 12.sp)
                        }
                        HorizontalDivider(color = OrbitMidnight.Border)

                        if (!state.alternateWorkspaceActive) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { showPinsDialog = true }
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(stringResource(R.string.pinned_keys_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                    Text(
                                        stringResource(R.string.pinned_keys_count, state.knownHostPins.size),
                                        color = OrbitMidnight.Muted,
                                        fontSize = 12.sp,
                                    )
                                }
                                Text("›", color = OrbitMidnight.Muted, fontSize = 18.sp)
                            }
                            HorizontalDivider(color = OrbitMidnight.Border)

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { showDuressDialog = true }
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(stringResource(R.string.duress_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                    Text(
                                        text = stringResource(
                                            if (state.hasDuressPassword) R.string.duress_status_set
                                            else R.string.duress_status_unset,
                                        ),
                                        color = if (state.hasDuressPassword) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                        fontSize = 12.sp,
                                    )
                                }
                                Text("›", color = OrbitMidnight.Muted, fontSize = 18.sp)
                            }

                            if (state.hasDuressPassword && state.cloudAccount != null) {
                                HorizontalDivider(color = OrbitMidnight.Border)
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(
                                        text = stringResource(R.string.duress_cloud_title),
                                        color = OrbitMidnight.Foreground,
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = stringResource(R.string.duress_cloud_desc),
                                        color = OrbitMidnight.Muted,
                                        fontSize = 11.sp,
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        listOf(
                                            DuressCloudAction.NONE to R.string.duress_cloud_none,
                                            DuressCloudAction.HIDE_72H to R.string.duress_cloud_hide72h,
                                            DuressCloudAction.PURGE to R.string.duress_cloud_purge,
                                        ).forEach { (act, labelRes) ->
                                            val sel = state.duressCloudAction == act
                                            Surface(
                                                onClick = {
                                                    if (!state.cloudBusy && act != state.duressCloudAction) {
                                                        onConfigureDuressCloudProtection(act)
                                                    }
                                                },
                                                shape = RoundedCornerShape(8.dp),
                                                color = if (sel) OrbitMidnight.Primary.copy(alpha = 0.18f) else OrbitMidnight.Control,
                                                border = BorderStroke(
                                                    1.dp,
                                                    if (sel) OrbitMidnight.Primary else OrbitMidnight.Border,
                                                ),
                                                modifier = Modifier.weight(1f),
                                            ) {
                                                Box(
                                                    contentAlignment = Alignment.Center,
                                                    modifier = Modifier.padding(vertical = 8.dp, horizontal = 4.dp),
                                                ) {
                                                    Text(
                                                        text = stringResource(labelRes),
                                                        color = if (sel) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                                        fontSize = 11.sp,
                                                        fontWeight = FontWeight.Medium,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Terminal Appearance & Core version
            item {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = OrbitMidnight.Panel,
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            text = stringResource(R.string.appearance_title),
                            color = OrbitMidnight.Foreground,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TerminalThemeId.entries.forEach { theme ->
                                val active = state.terminalTheme == theme
                                Surface(
                                    onClick = { onThemeSelect(theme) },
                                    shape = RoundedCornerShape(8.dp),
                                    color = if (active) OrbitMidnight.Primary else OrbitMidnight.Control,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 8.dp)) {
                                        Text(
                                            text = theme.displayName,
                                            color = if (active) OrbitMidnight.OnPrimary else OrbitMidnight.Foreground,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                }
                            }
                        }
                        HorizontalDivider(color = OrbitMidnight.Border)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(stringResource(R.string.font_size_label), color = OrbitMidnight.Muted, fontSize = 13.sp)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Surface(onClick = { onFontSizeDelta(-1) }, shape = RoundedCornerShape(8.dp), color = OrbitMidnight.Control) {
                                    Text("-", color = OrbitMidnight.Foreground, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                }
                                Text("${state.terminalFontSizeSp}sp", color = OrbitMidnight.Foreground, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                                Surface(onClick = { onFontSizeDelta(1) }, shape = RoundedCornerShape(8.dp), color = OrbitMidnight.Control) {
                                    Text("+", color = OrbitMidnight.Foreground, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                }
                            }
                        }
                        HorizontalDivider(color = OrbitMidnight.Border)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(stringResource(R.string.core_version_label), color = OrbitMidnight.Muted, fontSize = 13.sp)
                            Text("russh ${state.coreVersion}", color = OrbitMidnight.Primary, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    // Orbit Cloud Zero-Knowledge Sign-In Dialog
    if (showCloudLoginDialog) {
        var email by remember { mutableStateOf("") }
        var password by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showCloudLoginDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.cloud_sign_in_btn), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = email,
                        onValueChange = { email = it },
                        label = { Text(stringResource(R.string.cloud_email_label), fontSize = 12.sp) },
                        singleLine = true,
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text(stringResource(R.string.cloud_account_pwd_label), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = email.trim().contains('@') && password.isNotEmpty(),
                    onClick = {
                        val e = email.trim()
                        val p = password
                        password = ""
                        showCloudLoginDialog = false
                        onCloudSignIn(e, p)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.cloud_sign_in_btn))
                }
            },
            dismissButton = {
                TextButton(onClick = { showCloudLoginDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    // Orbit Cloud TOTP / YubiOTP MFA Challenge Dialog
    val mfaChallenge = state.cloudMfaChallenge
    if (mfaChallenge != null) {
        val supportsYubi = "yubiotp" in mfaChallenge.methods
        var useYubi by remember(mfaChallenge.challenge) {
            mutableStateOf("totp" !in mfaChallenge.methods && supportsYubi)
        }
        var code by remember(mfaChallenge.challenge, useYubi) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = onCloudDismissMfa,
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.cloud_mfa_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(mfaChallenge.email, color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    OutlinedTextField(
                        value = code,
                        onValueChange = { code = it },
                        label = {
                            Text(
                                stringResource(
                                    if (useYubi) R.string.cloud_mfa_yubi_label else R.string.cloud_mfa_totp_label,
                                ),
                                fontSize = 12.sp,
                            )
                        },
                        singleLine = true,
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (supportsYubi && "totp" in mfaChallenge.methods) {
                        TextButton(onClick = { useYubi = !useYubi }) {
                            Text(
                                text = stringResource(
                                    if (useYubi) R.string.cloud_mfa_switch_totp else R.string.cloud_mfa_switch_yubi,
                                ),
                                color = OrbitMidnight.Primary,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !state.cloudBusy && code.trim().length >= 6,
                    onClick = { onCloudVerifyMfa(code.trim(), useYubi) },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.cloud_verify_btn))
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !state.cloudBusy,
                    onClick = onCloudDismissMfa,
                ) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    // Orbit Cloud Vault Master Password E2EE Dialog
    if (showMasterPasswordDialog) {
        var masterPwd by remember { mutableStateOf("") }
        var rememberInKeystore by remember { mutableStateOf(true) }
        AlertDialog(
            onDismissRequest = { showMasterPasswordDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.cloud_master_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(stringResource(R.string.cloud_master_desc), color = OrbitMidnight.Muted, fontSize = 12.sp)
                    OutlinedTextField(
                        value = masterPwd,
                        onValueChange = { masterPwd = it },
                        label = { Text(stringResource(R.string.cloud_master_label), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.cloud_remember_master),
                            color = OrbitMidnight.Foreground,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f),
                        )
                        Switch(
                            checked = rememberInKeystore,
                            onCheckedChange = { rememberInKeystore = it },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = OrbitMidnight.OnPrimary,
                                checkedTrackColor = OrbitMidnight.Primary,
                                uncheckedTrackColor = OrbitMidnight.Control,
                            ),
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = masterPwd.isNotEmpty(),
                    onClick = {
                        val mp = masterPwd
                        masterPwd = ""
                        showMasterPasswordDialog = false
                        onCloudSyncNow(mp, rememberInKeystore)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.cloud_sync_now_btn))
                }
            },
            dismissButton = {
                TextButton(onClick = { showMasterPasswordDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    // Orbit Teams X25519 Envelope Unlock Dialog
    if (showTeamUnlockDialog) {
        var accountPwd by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showTeamUnlockDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.cloud_teams_unlock_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(stringResource(R.string.cloud_teams_unlock_desc), color = OrbitMidnight.Muted, fontSize = 12.sp)
                    OutlinedTextField(
                        value = accountPwd,
                        onValueChange = { accountPwd = it },
                        label = { Text(stringResource(R.string.cloud_account_pwd_label), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = accountPwd.isNotEmpty(),
                    onClick = {
                        val ap = accountPwd
                        accountPwd = ""
                        showTeamUnlockDialog = false
                        onCloudUnlockTeams(ap)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.unlock))
                }
            },
            dismissButton = {
                TextButton(onClick = { showTeamUnlockDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    if (showPrimaryLockDialog) {
        var pwd by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showPrimaryLockDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.lock_setup_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.lock_min_chars), color = OrbitMidnight.Muted, fontSize = 12.sp)
                    OutlinedTextField(
                        value = pwd,
                        onValueChange = { pwd = it },
                        label = { Text(stringResource(R.string.lock_hint), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = pwd.length >= 4,
                    onClick = {
                        onSetPrimaryLockPassword(pwd)
                        pwd = ""
                        showPrimaryLockDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.lock_set_btn))
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (state.hasPrimaryLockPassword) {
                        TextButton(onClick = {
                            onDisableAppLock()
                            showPrimaryLockDialog = false
                        }) {
                            Text(stringResource(R.string.lock_clear_btn), color = OrbitMidnight.Danger)
                        }
                    }
                    TextButton(onClick = { showPrimaryLockDialog = false }) {
                        Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                    }
                }
            },
        )
    }

    if (showDuressDialog) {
        var pwd by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showDuressDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.duress_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.duress_status_set), color = OrbitMidnight.Muted, fontSize = 12.sp)
                    OutlinedTextField(
                        value = pwd,
                        onValueChange = { pwd = it },
                        label = { Text(stringResource(R.string.lock_hint), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = settingsFieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = pwd.length >= 4,
                    onClick = {
                        onSetDuressPassword(pwd)
                        pwd = ""
                        showDuressDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (state.hasDuressPassword) {
                        TextButton(onClick = {
                            onRemoveDuressPassword()
                            showDuressDialog = false
                        }) {
                            Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger)
                        }
                    }
                    TextButton(onClick = { showDuressDialog = false }) {
                        Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                    }
                }
            },
        )
    }

    if (showPinsDialog) {
        val pinList = remember(state.knownHostPins) { state.knownHostPins.values.toList() }
        AlertDialog(
            onDismissRequest = { showPinsDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.pinned_keys_title), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                if (pinList.isEmpty()) {
                    Text(stringResource(R.string.pinned_keys_empty), color = OrbitMidnight.Muted, fontSize = 13.sp)
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(pinList, key = { it.trustKey }) { pin ->
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = OrbitMidnight.Canvas,
                                border = BorderStroke(1.dp, OrbitMidnight.Border),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(pin.trustKey, color = OrbitMidnight.Foreground, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                                        Text(
                                            pin.fingerprintSha256,
                                            color = OrbitMidnight.Primary,
                                            fontSize = 10.sp,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    TextButton(onClick = { onRevokeHostPin(pin.trustKey) }) {
                                        Text(stringResource(R.string.revoke), color = OrbitMidnight.Danger, fontSize = 11.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showPinsDialog = false }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Primary)
                }
            },
        )
    }

    if (showCloudHistoryDialog) {
        AlertDialog(
            onDismissRequest = { showCloudHistoryDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.cloud_history_title),
                    color = OrbitMidnight.Foreground,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                when {
                    state.cloudHistoryLoading -> {
                        Box(
                            modifier = Modifier.fillMaxWidth().height(120.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            CircularProgressIndicator(color = OrbitMidnight.Primary, modifier = Modifier.size(26.dp))
                        }
                    }
                    state.cloudHistoryVersions.isEmpty() -> {
                        Text(
                            stringResource(R.string.cloud_history_empty),
                            color = OrbitMidnight.Muted,
                            fontSize = 13.sp,
                        )
                    }
                    else -> {
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().heightIn(max = 300.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(state.cloudHistoryVersions, key = { it.revision }) { ver ->
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = OrbitMidnight.Canvas,
                                    border = BorderStroke(
                                        1.dp,
                                        if (ver.current) OrbitMidnight.Primary.copy(alpha = 0.5f) else OrbitMidnight.Border,
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = stringResource(
                                                    R.string.cloud_history_item_fmt,
                                                    ver.version,
                                                    RemoteFileEntry.formatByteCount(ver.sizeBytes),
                                                ),
                                                color = OrbitMidnight.Foreground,
                                                fontSize = 13.sp,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Medium,
                                            )
                                            if (!ver.updatedBy.isNullOrBlank()) {
                                                Text(
                                                    text = ver.updatedBy.orEmpty(),
                                                    color = OrbitMidnight.Muted,
                                                    fontSize = 11.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                )
                                            }
                                        }
                                        if (ver.current) {
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = OrbitMidnight.Primary.copy(alpha = 0.16f),
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.cloud_history_current_badge),
                                                    color = OrbitMidnight.Primary,
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.Medium,
                                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                                )
                                            }
                                        } else {
                                            TextButton(
                                                enabled = !state.cloudBusy,
                                                onClick = {
                                                    if (state.hasSavedCloudMasterPassword) {
                                                        showCloudHistoryDialog = false
                                                        onCloudRestoreVersion(ver.revision, null)
                                                    } else {
                                                        pendingRestoreRevision = ver.revision
                                                    }
                                                },
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.cloud_history_restore_btn),
                                                    color = OrbitMidnight.Primary,
                                                    fontSize = 12.sp,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showCloudHistoryDialog = false }) {
                    Text(stringResource(R.string.close), color = OrbitMidnight.Primary)
                }
            },
        )
    }

    val restoreRev = pendingRestoreRevision
    if (restoreRev != null) {
        var masterPwd by remember(restoreRev) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { pendingRestoreRevision = null },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.cloud_master_title),
                    color = OrbitMidnight.Foreground,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                OutlinedTextField(
                    value = masterPwd,
                    onValueChange = { masterPwd = it },
                    label = { Text(stringResource(R.string.cloud_master_label), fontSize = 12.sp) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    colors = settingsFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = masterPwd.isNotEmpty(),
                    onClick = {
                        val mp = masterPwd
                        masterPwd = ""
                        pendingRestoreRevision = null
                        showCloudHistoryDialog = false
                        onCloudRestoreVersion(restoreRev, mp)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.cloud_history_restore_btn))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRestoreRevision = null }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }
}

@Composable
private fun settingsFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = OrbitMidnight.Primary,
    unfocusedBorderColor = OrbitMidnight.Border,
    focusedContainerColor = OrbitMidnight.Canvas,
    unfocusedContainerColor = OrbitMidnight.Canvas,
    focusedTextColor = OrbitMidnight.Foreground,
    unfocusedTextColor = OrbitMidnight.Foreground,
)
