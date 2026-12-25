package com.orbitssh.mobile.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostPolicy
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun HostFormDialog(
    existing: HostProfile?,
    keys: List<KeychainKey>,
    onDismiss: () -> Unit,
    onSave: (name: String, hostname: String, port: Int, username: String, group: HostGroup, authKeyId: String?, jump: String?) -> Unit,
    onDelete: (() -> Unit)?,
) {
    var name by remember { mutableStateOf(existing?.name.orEmpty()) }
    var hostname by remember { mutableStateOf(existing?.hostname.orEmpty()) }
    var portText by remember { mutableStateOf((existing?.port ?: 22).toString()) }
    var username by remember { mutableStateOf(existing?.username ?: "root") }
    var group by remember { mutableStateOf(existing?.group ?: HostGroup.PRODUCTION) }
    var authKeyId by remember { mutableStateOf(existing?.authKeyId ?: keys.firstOrNull()?.id) }
    val port = portText.toIntOrNull() ?: 0
    val valid = HostPolicy.isValidEndpoint(hostname, port, username)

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
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text(stringResource(R.string.label_user), fontSize = 12.sp) },
                    singleLine = true,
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
            }
        },
        confirmButton = {
            Button(
                enabled = valid,
                onClick = { onSave(name, hostname, port, username, group, authKeyId, existing?.jumpHostLabel) },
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
fun ConnectAuthDialog(
    host: HostProfile,
    savedKey: KeychainKey?,
    busy: Boolean,
    error: String?,
    onDismiss: () -> Unit,
    onSubmitPassword: (String) -> Unit,
    onSubmitKey: (KeychainKey, String?) -> Unit,
) {
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = OrbitMidnight.Panel,
        title = {
            Text(stringResource(R.string.auth_dialog_title, host.name), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("${host.username}@${host.hostname}:${host.port}", color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = {
                        Text(stringResource(if (savedKey != null) R.string.label_passphrase else R.string.label_password), fontSize = 12.sp)
                    },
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
                if (savedKey != null) {
                    Text(stringResource(R.string.auth_use_key, savedKey.name), color = OrbitMidnight.Primary, fontSize = 12.sp)
                }
                if (!error.isNullOrBlank()) {
                    Text(error, color = OrbitMidnight.Danger, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy && (savedKey != null || password.isNotEmpty()),
                onClick = {
                    if (savedKey != null) onSubmitKey(savedKey, password.ifBlank { null })
                    else onSubmitPassword(password)
                },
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
                        Text("Pinned: $pinnedFingerprint", color = OrbitMidnight.Success, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        Text("Actual: $actualFingerprint", color = OrbitMidnight.Danger, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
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
    error: String?,
    onUnlock: (String) -> Unit,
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
            onClick = { onUnlock(password); password = "" },
            colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.unlock))
        }
    }
}
