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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun SettingsScreen(
    state: OrbitUiState,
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

            // Offline Encrypted Vault Card — ZERO payment, pricing, or upgrade UI
            item {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = OrbitMidnight.Panel,
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = stringResource(R.string.cloud_title),
                            color = OrbitMidnight.Foreground,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = stringResource(R.string.cloud_signed_out),
                            color = OrbitMidnight.Muted,
                            fontSize = 12.sp,
                        )
                        HorizontalDivider(color = OrbitMidnight.Border)
                        Text(
                            text = stringResource(R.string.cloud_billing_note),
                            color = OrbitMidnight.Muted,
                            fontSize = 12.sp,
                        )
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
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = OrbitMidnight.Primary,
                            unfocusedBorderColor = OrbitMidnight.Border,
                            focusedContainerColor = OrbitMidnight.Canvas,
                            unfocusedContainerColor = OrbitMidnight.Canvas,
                            focusedTextColor = OrbitMidnight.Foreground,
                            unfocusedTextColor = OrbitMidnight.Foreground,
                        ),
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
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = OrbitMidnight.Primary,
                            unfocusedBorderColor = OrbitMidnight.Border,
                            focusedContainerColor = OrbitMidnight.Canvas,
                            unfocusedContainerColor = OrbitMidnight.Canvas,
                            focusedTextColor = OrbitMidnight.Foreground,
                            unfocusedTextColor = OrbitMidnight.Foreground,
                        ),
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
}
