package com.orbitssh.mobile.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.bridge.SshInteractivePromptItem
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostPolicy
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.theme.OrbitMidnight
import java.nio.charset.StandardCharsets

@Composable
fun HostFormDialog(
    existing: HostProfile?,
    allHosts: List<HostProfile>,
    keys: List<KeychainKey>,
    passwords: List<KeychainPassword>,
    onDismiss: () -> Unit,
    onSave: (
        name: String,
        hostname: String,
        port: Int,
        username: String,
        group: HostGroup,
        tagsCsv: String,
        authKeyId: String?,
        authPasswordId: String?,
        jumpHostId: String?,
        keepaliveIntervalSecs: Int,
        totpInput: String,
        clearTotp: Boolean,
    ) -> Unit,
    onDelete: (() -> Unit)?,
) {
    var name by remember { mutableStateOf(existing?.name.orEmpty()) }
    var hostname by remember { mutableStateOf(existing?.hostname.orEmpty()) }
    var portText by remember { mutableStateOf((existing?.port ?: 22).toString()) }
    var username by remember { mutableStateOf(existing?.username ?: "root") }
    var group by remember { mutableStateOf(existing?.group ?: HostGroup.PRODUCTION) }
    var tagsCsv by remember { mutableStateOf(existing?.tags?.joinToString(", ").orEmpty()) }
    var authKeyId by remember { mutableStateOf(existing?.authKeyId) }
    var authPasswordId by remember { mutableStateOf(existing?.authPasswordId) }
    var jumpHostId by remember { mutableStateOf(existing?.jumpHostId) }
    var keepaliveText by remember { mutableStateOf((existing?.keepaliveIntervalSecs ?: 15).toString()) }
    var totpInput by remember { mutableStateOf("") }
    var clearTotp by remember { mutableStateOf(false) }

    val port = portText.toIntOrNull() ?: 0
    val keepaliveSecs = (keepaliveText.toIntOrNull() ?: 15).coerceIn(0, 300)
    val valid = HostPolicy.isValidEndpoint(hostname, port, username)
    val candidateJumpHosts = remember(allHosts, existing) {
        allHosts.filter { it.id != existing?.id }
    }

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = OrbitMidnight.Primary,
        unfocusedBorderColor = OrbitMidnight.Border,
        focusedContainerColor = OrbitMidnight.Canvas,
        unfocusedContainerColor = OrbitMidnight.Canvas,
        focusedTextColor = OrbitMidnight.Foreground,
        unfocusedTextColor = OrbitMidnight.Foreground,
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(
                stringResource(if (existing != null) R.string.edit_host else R.string.add_host),
                color = OrbitMidnight.Foreground,
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hostname,
                        onValueChange = { hostname = it },
                        label = { Text(stringResource(R.string.label_host), fontSize = 12.sp) },
                        singleLine = true,
                        colors = fieldColors,
                        modifier = Modifier.weight(2f),
                    )
                    OutlinedTextField(
                        value = portText,
                        onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                        label = { Text(stringResource(R.string.label_port), fontSize = 12.sp) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        colors = fieldColors,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text(stringResource(R.string.label_user), fontSize = 12.sp) },
                        singleLine = true,
                        colors = fieldColors,
                        modifier = Modifier.weight(1.5f),
                    )
                    OutlinedTextField(
                        value = keepaliveText,
                        onValueChange = { keepaliveText = it.filter(Char::isDigit).take(3) },
                        label = { Text(stringResource(R.string.label_keepalive_secs), fontSize = 11.sp) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        colors = fieldColors,
                        modifier = Modifier.weight(1.2f),
                    )
                }
                OutlinedTextField(
                    value = tagsCsv,
                    onValueChange = { tagsCsv = it },
                    label = { Text(stringResource(R.string.label_tags), fontSize = 12.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (existing?.hasTotp == true && !clearTotp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.host_totp_configured),
                            color = OrbitMidnight.Success,
                            fontSize = 11.sp,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { clearTotp = true }) {
                            Text(stringResource(R.string.host_totp_clear), color = OrbitMidnight.Danger, fontSize = 11.sp)
                        }
                    }
                }
                OutlinedTextField(
                    value = totpInput,
                    onValueChange = {
                        totpInput = it
                        if (it.isNotBlank()) clearTotp = false
                    },
                    label = { Text(stringResource(R.string.label_host_totp), fontSize = 12.sp) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        HostGroup.PRODUCTION to R.string.group_prod,
                        HostGroup.EDGE to R.string.group_edge,
                        HostGroup.DATABASE to R.string.group_db,
                    ).forEach { (g, res) ->
                        val active = group == g
                        Surface(
                            onClick = { group = g },
                            shape = RoundedCornerShape(8.dp),
                            color = if (active) OrbitMidnight.Primary.copy(alpha = 0.16f) else OrbitMidnight.Control,
                        ) {
                            Text(
                                text = stringResource(res),
                                color = if (active) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                            )
                        }
                    }
                }

                if (keys.isNotEmpty()) {
                    Text(stringResource(R.string.label_auth_key), color = OrbitMidnight.Muted, fontSize = 11.sp)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        SelectorChip(
                            label = stringResource(R.string.option_none),
                            selected = authKeyId == null,
                            onClick = { authKeyId = null },
                        )
                        keys.forEach { k ->
                            SelectorChip(
                                label = k.name,
                                selected = authKeyId == k.id,
                                onClick = {
                                    authKeyId = k.id
                                    authPasswordId = null
                                },
                            )
                        }
                    }
                }

                if (passwords.isNotEmpty() && authKeyId == null) {
                    Text(stringResource(R.string.label_auth_password), color = OrbitMidnight.Muted, fontSize = 11.sp)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        SelectorChip(
                            label = stringResource(R.string.option_none),
                            selected = authPasswordId == null,
                            onClick = { authPasswordId = null },
                        )
                        passwords.forEach { p ->
                            SelectorChip(
                                label = p.name,
                                selected = authPasswordId == p.id,
                                onClick = { authPasswordId = p.id },
                            )
                        }
                    }
                }

                if (candidateJumpHosts.isNotEmpty()) {
                    Text(stringResource(R.string.label_jump_host), color = OrbitMidnight.Muted, fontSize = 11.sp)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        SelectorChip(
                            label = stringResource(R.string.option_none),
                            selected = jumpHostId == null,
                            onClick = { jumpHostId = null },
                        )
                        candidateJumpHosts.forEach { jh ->
                            SelectorChip(
                                label = jh.name,
                                selected = jumpHostId == jh.id,
                                onClick = { jumpHostId = jh.id },
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = valid,
                onClick = {
                    onSave(
                        name,
                        hostname,
                        port,
                        username,
                        group,
                        tagsCsv,
                        authKeyId,
                        authPasswordId,
                        jumpHostId,
                        keepaliveSecs,
                        totpInput,
                        clearTotp,
                    )
                },
                colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
            ) {
                Text(stringResource(R.string.save))
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (onDelete != null) {
                    TextButton(onClick = onDelete) {
                        Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger)
                    }
                }
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            }
        },
    )
}

@Composable
private fun SelectorChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(8.dp),
        color = if (selected) OrbitMidnight.Primary.copy(alpha = 0.18f) else OrbitMidnight.Control,
        border = BorderStroke(1.dp, if (selected) OrbitMidnight.Primary else OrbitMidnight.Border),
    ) {
        Text(
            text = label,
            color = if (selected) OrbitMidnight.Primary else OrbitMidnight.Muted,
            fontSize = 11.sp,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
        )
    }
}

@Composable
fun ConnectAuthDialog(
    host: HostProfile,
    jumpHost: HostProfile?,
    savedKey: KeychainKey?,
    savedPassword: KeychainPassword?,
    jumpHasSavedCred: Boolean,
    busy: Boolean,
    error: String?,
    onDismiss: () -> Unit,
    onSubmit: (secret: String, jumpSecret: String, allowEmptyInteractive: Boolean) -> Unit,
) {
    var secret by remember(host.id) { mutableStateOf("") }
    var jumpSecret by remember(host.id, jumpHost?.id) { mutableStateOf("") }
    var interactiveMfaMode by remember(host.id) { mutableStateOf(host.hasTotp && savedKey == null && savedPassword == null) }

    val mainSatisfied = savedKey != null || savedPassword != null || secret.isNotEmpty() || interactiveMfaMode
    val jumpSatisfied = jumpHost == null || jumpHasSavedCred || jumpSecret.isNotEmpty() || interactiveMfaMode

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = OrbitMidnight.Primary,
        unfocusedBorderColor = OrbitMidnight.Border,
        focusedContainerColor = OrbitMidnight.Canvas,
        unfocusedContainerColor = OrbitMidnight.Canvas,
        focusedTextColor = OrbitMidnight.Foreground,
        unfocusedTextColor = OrbitMidnight.Foreground,
    )

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(stringResource(R.string.auth_dialog_title, host.name), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("${host.username}@${host.hostname}:${host.port}", color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                if (jumpHost != null) {
                    Text(stringResource(R.string.via_jump, jumpHost.name), color = OrbitMidnight.Primary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
                if (savedKey != null) {
                    Text(stringResource(R.string.auth_use_key, savedKey.name), color = OrbitMidnight.Primary, fontSize = 12.sp)
                } else if (savedPassword != null) {
                    Text(stringResource(R.string.auth_use_saved_pwd, savedPassword.name), color = OrbitMidnight.Primary, fontSize = 12.sp)
                }
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = {
                        Text(
                            stringResource(if (savedKey != null) R.string.label_passphrase else R.string.label_password),
                            fontSize = 12.sp,
                        )
                    },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (jumpHost != null && !jumpHasSavedCred) {
                    OutlinedTextField(
                        value = jumpSecret,
                        onValueChange = { jumpSecret = it },
                        label = {
                            Text(stringResource(R.string.label_jump_password, jumpHost.name), fontSize = 12.sp)
                        },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = fieldColors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (savedKey == null && savedPassword == null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.auth_interactive_mfa_mode),
                            color = OrbitMidnight.Muted,
                            fontSize = 11.sp,
                            modifier = Modifier.weight(1f),
                        )
                        Switch(
                            checked = interactiveMfaMode,
                            onCheckedChange = { interactiveMfaMode = it },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = OrbitMidnight.OnPrimary,
                                checkedTrackColor = OrbitMidnight.Primary,
                                uncheckedTrackColor = OrbitMidnight.Control,
                            ),
                        )
                    }
                }
                if (!error.isNullOrBlank()) {
                    Text(error, color = OrbitMidnight.Danger, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy && mainSatisfied && jumpSatisfied,
                onClick = { onSubmit(secret, jumpSecret, interactiveMfaMode) },
                colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
            ) {
                Text(stringResource(if (busy) R.string.connecting else R.string.connect))
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
            }
        },
    )
}

@Composable
fun TofuFingerprintDialog(
    host: String,
    port: Int,
    algorithm: String,
    fingerprintSha256: String,
    onReject: () -> Unit,
    onAccept: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onReject,
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(stringResource(R.string.tofu_title), color = OrbitMidnight.Warning, fontWeight = FontWeight.SemiBold)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.tofu_desc), color = OrbitMidnight.Muted, fontSize = 12.sp)
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = OrbitMidnight.Canvas,
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("$host:$port", color = OrbitMidnight.Foreground, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Text(algorithm, color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Text(fingerprintSha256, color = OrbitMidnight.Primary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onAccept,
                colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
            ) {
                Text(stringResource(R.string.tofu_accept))
            }
        },
        dismissButton = {
            TextButton(onClick = onReject) {
                Text(stringResource(R.string.tofu_reject), color = OrbitMidnight.Foreground)
            }
        },
    )
}

@Composable
fun HostKeyChangedDialog(
    host: String,
    port: Int,
    pinnedFingerprint: String,
    actualFingerprint: String,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(stringResource(R.string.changed_title), color = OrbitMidnight.Danger, fontWeight = FontWeight.SemiBold)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.changed_desc), color = OrbitMidnight.Foreground, fontSize = 12.sp)
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = OrbitMidnight.Canvas,
                    border = BorderStroke(1.dp, OrbitMidnight.Danger.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("$host:$port", color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Text(
                            stringResource(R.string.changed_pinned_fmt, pinnedFingerprint),
                            color = OrbitMidnight.Success,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                        Text(
                            stringResource(R.string.changed_actual_fmt, actualFingerprint),
                            color = OrbitMidnight.Danger,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onDismiss,
                colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Danger, contentColor = OrbitMidnight.Foreground),
            ) {
                Text(stringResource(R.string.changed_dismiss))
            }
        },
    )
}

@Composable
fun LockOverlayDialog(
    showBiometricButton: Boolean,
    error: String?,
    onUnlock: (String) -> Unit,
    onBiometricClick: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(OrbitMidnight.Canvas)
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.lock_title), color = OrbitMidnight.Foreground, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
        Text(stringResource(R.string.lock_desc), color = OrbitMidnight.Muted, fontSize = 13.sp)
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.lock_hint)) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = OrbitMidnight.Primary,
                unfocusedBorderColor = OrbitMidnight.Border,
                focusedContainerColor = OrbitMidnight.Panel,
                unfocusedContainerColor = OrbitMidnight.Panel,
                focusedTextColor = OrbitMidnight.Foreground,
                unfocusedTextColor = OrbitMidnight.Foreground,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
        if (!error.isNullOrBlank()) {
            Text(error, color = OrbitMidnight.Danger, fontSize = 12.sp)
        }
        Button(
            onClick = {
                val attempt = password
                password = ""
                onUnlock(attempt)
            },
            colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.unlock))
        }
        if (showBiometricButton) {
            OutlinedButton(
                onClick = onBiometricClick,
                border = BorderStroke(1.dp, OrbitMidnight.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.unlock_biometric), color = OrbitMidnight.Primary)
            }
        }
    }
}

@Composable
fun KeyboardInteractiveChallengeDialog(
    host: String,
    name: String,
    instructions: String,
    prompts: List<SshInteractivePromptItem>,
    onCancel: () -> Unit,
    onSubmit: (List<String>) -> Unit,
) {
    val answers = remember(host, prompts) {
        mutableStateListOf(*Array(prompts.size) { "" })
    }
    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = OrbitMidnight.Primary,
        unfocusedBorderColor = OrbitMidnight.Border,
        focusedContainerColor = OrbitMidnight.Canvas,
        unfocusedContainerColor = OrbitMidnight.Canvas,
        focusedTextColor = OrbitMidnight.Foreground,
        unfocusedTextColor = OrbitMidnight.Foreground,
    )

    AlertDialog(
        onDismissRequest = onCancel,
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(
                text = name.takeIf { it.isNotBlank() } ?: stringResource(R.string.ki_dialog_default_title),
                color = OrbitMidnight.Foreground,
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(host, color = OrbitMidnight.Primary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                if (instructions.isNotBlank()) {
                    Text(instructions, color = OrbitMidnight.Muted, fontSize = 12.sp)
                }
                prompts.forEachIndexed { idx, item ->
                    OutlinedTextField(
                        value = answers.getOrElse(idx) { "" },
                        onValueChange = { value ->
                            if (idx < answers.size) answers[idx] = value
                        },
                        label = { Text(item.prompt.trim(), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = if (item.echo) VisualTransformation.None else PasswordVisualTransformation(),
                        colors = fieldColors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSubmit(answers.toList()) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = OrbitMidnight.Primary,
                    contentColor = OrbitMidnight.OnPrimary,
                ),
            ) {
                Text(stringResource(R.string.ki_submit_btn))
            }
        },
        dismissButton = {
            TextButton(onClick = onCancel) {
                Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
            }
        },
    )
}

@Composable
fun ImportSshConfigDialog(
    onDismiss: () -> Unit,
    onImport: (String) -> Unit,
) {
    val context = LocalContext.current
    var configText by remember { mutableStateOf("") }
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                val bytes = stream.readBytes()
                if (bytes.size <= 512 * 1024) {
                    configText = String(bytes, StandardCharsets.UTF_8)
                }
            }
        }
    }
    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = OrbitMidnight.Primary,
        unfocusedBorderColor = OrbitMidnight.Border,
        focusedContainerColor = OrbitMidnight.Canvas,
        unfocusedContainerColor = OrbitMidnight.Canvas,
        focusedTextColor = OrbitMidnight.Foreground,
        unfocusedTextColor = OrbitMidnight.Foreground,
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(
                stringResource(R.string.import_ssh_config_title),
                color = OrbitMidnight.Foreground,
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(stringResource(R.string.import_ssh_config_desc), color = OrbitMidnight.Muted, fontSize = 12.sp)
                OutlinedButton(
                    onClick = { filePicker.launch(arrayOf("*/*")) },
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.import_ssh_config_pick_file), color = OrbitMidnight.Primary, fontSize = 12.sp)
                }
                OutlinedTextField(
                    value = configText,
                    onValueChange = { configText = it },
                    placeholder = {
                        Text(
                            stringResource(R.string.import_ssh_config_hint),
                            color = OrbitMidnight.Muted,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    },
                    colors = fieldColors,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(170.dp),
                )
            }
        },
        confirmButton = {
            Button(
                enabled = configText.isNotBlank(),
                onClick = { onImport(configText) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = OrbitMidnight.Primary,
                    contentColor = OrbitMidnight.OnPrimary,
                ),
            ) {
                Text(stringResource(R.string.import_ssh_config_submit))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
            }
        },
    )
}
