package com.orbitssh.mobile.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.HostPolicy
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.SshKeyAlgorithmOption
import com.orbitssh.core.model.VaultSection
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun VaultScreen(
    state: OrbitUiState,
    activeForwards: Map<String, Int>,
    onSelectSection: (VaultSection) -> Unit,
    onGenerateKey: (algorithm: SshKeyAlgorithmOption, customName: String) -> Unit,
    onImportKey: (name: String, pem: String, passphrase: String) -> Unit,
    onDeleteKey: (String) -> Unit,
    onSavePassword: (label: String, username: String, password: String) -> Unit,
    onDeletePassword: (String) -> Unit,
    onCopyPubKey: () -> Unit,
    onAddSnippet: (title: String, category: String, command: String) -> Unit,
    onDeleteSnippet: (String) -> Unit,
    onRunSnippet: (SnippetItem) -> Unit,
    onAddForward: (
        type: PortForwardType,
        name: String,
        hostId: String,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ) -> Unit,
    onDeleteForward: (String) -> Unit,
    onToggleForward: (PortForwardRule) -> Unit,
    onBannerMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val clipboard = remember(context) { context.getSystemService(ClipboardManager::class.java) }
    val hostNames = remember(state.hosts) { state.hosts.associate { it.id to it.name } }

    var showGenerateKeyDialog by remember { mutableStateOf(false) }
    var showImportKeyDialog by remember { mutableStateOf(false) }
    var showAddPasswordDialog by remember { mutableStateOf(false) }
    var showAddSnippetDialog by remember { mutableStateOf(false) }
    var showAddForwardDialog by remember { mutableStateOf(false) }

    val needHostForForwardMsg = stringResource(R.string.forward_need_host)

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = stringResource(R.string.tab_vault),
                    color = OrbitMidnight.Foreground,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = OrbitMidnight.Panel,
                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                ) {
                    Text(
                        text = "AES-256-GCM",
                        color = OrbitMidnight.Muted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                    )
                }
            }

            Surface(
                shape = RoundedCornerShape(10.dp),
                color = OrbitMidnight.Panel,
                border = BorderStroke(1.dp, OrbitMidnight.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(modifier = Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(
                        VaultSection.KEYCHAIN to R.string.vault_keychain,
                        VaultSection.SNIPPETS to R.string.vault_snippets,
                        VaultSection.FORWARDING to R.string.vault_forwarding,
                    ).forEach { (section, labelRes) ->
                        val active = state.vaultSection == section
                        Surface(
                            onClick = { onSelectSection(section) },
                            shape = RoundedCornerShape(8.dp),
                            color = if (active) OrbitMidnight.Primary else OrbitMidnight.Panel,
                            modifier = Modifier.weight(1f),
                        ) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier.padding(vertical = 8.dp),
                            ) {
                                Text(
                                    text = stringResource(labelRes),
                                    color = if (active) OrbitMidnight.OnPrimary else OrbitMidnight.Muted,
                                    fontSize = 12.sp,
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

        HorizontalDivider(color = OrbitMidnight.Border)

        if (state.alternateWorkspaceActive) {
            Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.alt_workspace_banner), color = OrbitMidnight.Muted, fontSize = 13.sp)
            }
            return
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item { Spacer(Modifier.height(4.dp)) }

            when (state.vaultSection) {
                VaultSection.KEYCHAIN -> {
                    item {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Surface(
                                onClick = { showGenerateKeyDialog = true },
                                enabled = !state.generatingKey,
                                shape = RoundedCornerShape(10.dp),
                                color = OrbitMidnight.Primary,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                                ) {
                                    if (state.generatingKey) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            color = OrbitMidnight.OnPrimary,
                                            strokeWidth = 2.dp,
                                        )
                                    } else {
                                        Icon(Icons.Default.Add, contentDescription = null, tint = OrbitMidnight.OnPrimary, modifier = Modifier.size(18.dp))
                                    }
                                    Text(
                                        text = stringResource(R.string.generate_ed25519),
                                        color = OrbitMidnight.OnPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Surface(
                                    onClick = { showImportKeyDialog = true },
                                    shape = RoundedCornerShape(10.dp),
                                    color = OrbitMidnight.Panel,
                                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 10.dp)) {
                                        Text(stringResource(R.string.import_key), color = OrbitMidnight.Foreground, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                    }
                                }
                                Surface(
                                    onClick = { showAddPasswordDialog = true },
                                    shape = RoundedCornerShape(10.dp),
                                    color = OrbitMidnight.Panel,
                                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 10.dp)) {
                                        Text(stringResource(R.string.add_password), color = OrbitMidnight.Foreground, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                    }
                                }
                            }
                        }
                    }

                    items(state.keys, key = { it.id }) { key ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = OrbitMidnight.Panel,
                            border = BorderStroke(1.dp, OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(key.name, color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                        Text(
                                            key.fingerprintSha256,
                                            color = OrbitMidnight.Muted,
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    Surface(shape = RoundedCornerShape(6.dp), color = OrbitMidnight.Primary.copy(alpha = 0.14f)) {
                                        Text(
                                            text = key.algorithm,
                                            color = OrbitMidnight.Primary,
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                        )
                                    }
                                }
                                HorizontalDivider(color = OrbitMidnight.Border)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    TextButton(onClick = { onDeleteKey(key.id) }) {
                                        Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger, fontSize = 12.sp)
                                    }
                                    Surface(
                                        onClick = {
                                            clipboard?.setPrimaryClip(ClipData.newPlainText("ssh-pubkey", key.publicKeyOpenSsh))
                                            onCopyPubKey()
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        color = OrbitMidnight.Control,
                                    ) {
                                        Text(
                                            text = stringResource(R.string.copy_pubkey),
                                            color = OrbitMidnight.Foreground,
                                            fontSize = 12.sp,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (state.passwords.isNotEmpty()) {
                        item {
                            Text(
                                text = stringResource(R.string.passwords_header),
                                color = OrbitMidnight.Muted,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.padding(top = 6.dp),
                            )
                        }
                        items(state.passwords, key = { it.id }) { pwd ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = OrbitMidnight.Panel,
                                border = BorderStroke(1.dp, OrbitMidnight.Border),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(pwd.name, color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                        Text("${pwd.username} · ••••••••", color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                                    }
                                    TextButton(onClick = { onDeletePassword(pwd.id) }) {
                                        Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger, fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                    }
                }

                VaultSection.SNIPPETS -> {
                    item {
                        Surface(
                            onClick = { showAddSnippetDialog = true },
                            shape = RoundedCornerShape(10.dp),
                            color = OrbitMidnight.Primary,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                            ) {
                                Icon(Icons.Default.Add, contentDescription = null, tint = OrbitMidnight.OnPrimary, modifier = Modifier.size(18.dp))
                                Text(stringResource(R.string.add_snippet), color = OrbitMidnight.OnPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }

                    items(state.snippets, key = { it.id }) { snippet ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = OrbitMidnight.Panel,
                            border = BorderStroke(1.dp, OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(snippet.title, color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                    Surface(shape = RoundedCornerShape(6.dp), color = OrbitMidnight.Control) {
                                        Text(snippet.category, color = OrbitMidnight.Muted, fontSize = 11.sp, modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp))
                                    }
                                }
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = OrbitMidnight.Canvas,
                                    border = BorderStroke(1.dp, OrbitMidnight.Border),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        snippet.command,
                                        color = OrbitMidnight.Muted,
                                        fontSize = 12.sp,
                                        fontFamily = FontFamily.Monospace,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    )
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    TextButton(onClick = { onDeleteSnippet(snippet.id) }) {
                                        Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger, fontSize = 12.sp)
                                    }
                                    Surface(
                                        onClick = { onRunSnippet(snippet) },
                                        shape = RoundedCornerShape(8.dp),
                                        color = OrbitMidnight.Primary,
                                    ) {
                                        Text(
                                            text = stringResource(R.string.run),
                                            color = OrbitMidnight.OnPrimary,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                VaultSection.FORWARDING -> {
                    item {
                        Surface(
                            onClick = {
                                if (state.hosts.isEmpty()) {
                                    onBannerMessage(needHostForForwardMsg)
                                } else {
                                    showAddForwardDialog = true
                                }
                            },
                            shape = RoundedCornerShape(10.dp),
                            color = OrbitMidnight.Primary,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                            ) {
                                Icon(Icons.Default.Add, contentDescription = null, tint = OrbitMidnight.OnPrimary, modifier = Modifier.size(18.dp))
                                Text(stringResource(R.string.add_forward), color = OrbitMidnight.OnPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }

                    items(state.forwards, key = { it.id }) { rule ->
                        val boundPort = activeForwards[rule.id]
                        val enabled = boundPort != null
                        val hostLabel = hostNames[rule.hostId] ?: rule.hostId
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = OrbitMidnight.Panel,
                            border = BorderStroke(1.dp, if (enabled) OrbitMidnight.Success.copy(alpha = 0.45f) else OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = if (enabled) OrbitMidnight.Success.copy(alpha = 0.16f) else OrbitMidnight.Control,
                                            ) {
                                                Text(
                                                    text = when (rule.type) {
                                                        PortForwardType.LOCAL -> "L"
                                                        PortForwardType.DYNAMIC -> "D"
                                                        PortForwardType.REMOTE -> "R"
                                                    },
                                                    color = if (enabled) OrbitMidnight.Success else OrbitMidnight.Muted,
                                                    fontSize = 12.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    fontFamily = FontFamily.Monospace,
                                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                                )
                                            }
                                            Text(
                                                text = rule.summary,
                                                color = OrbitMidnight.Foreground,
                                                fontSize = 12.sp,
                                                fontFamily = FontFamily.Monospace,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                        Text(
                                            text = "$hostLabel · ${stringResource(if (enabled) R.string.status_active else R.string.status_stopped)}",
                                            color = OrbitMidnight.Muted,
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Switch(
                                        checked = enabled,
                                        onCheckedChange = { onToggleForward(rule) },
                                        colors = SwitchDefaults.colors(
                                            checkedThumbColor = OrbitMidnight.Foreground,
                                            checkedTrackColor = OrbitMidnight.Success,
                                            uncheckedTrackColor = OrbitMidnight.Control,
                                        ),
                                    )
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                    TextButton(onClick = { onDeleteForward(rule.id) }) {
                                        Text(stringResource(R.string.delete_host), color = OrbitMidnight.Danger, fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(12.dp)) }
        }
    }

    if (showGenerateKeyDialog) {
        var selectedAlg by remember { mutableStateOf(SshKeyAlgorithmOption.ED25519) }
        var keyLabel by remember { mutableStateOf("") }
        val colors = vaultFieldColors()
        AlertDialog(
            onDismissRequest = { showGenerateKeyDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = {
                Text(
                    stringResource(R.string.generate_key_title),
                    color = OrbitMidnight.Foreground,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(stringResource(R.string.label_key_algorithm), color = OrbitMidnight.Muted, fontSize = 11.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        SshKeyAlgorithmOption.entries.forEach { opt ->
                            val active = selectedAlg == opt
                            Surface(
                                onClick = { selectedAlg = opt },
                                shape = RoundedCornerShape(8.dp),
                                color = if (active) OrbitMidnight.Primary.copy(alpha = 0.18f) else OrbitMidnight.Control,
                                border = BorderStroke(1.dp, if (active) OrbitMidnight.Primary else OrbitMidnight.Border),
                            ) {
                                Text(
                                    text = opt.displayLabel,
                                    color = if (active) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = keyLabel,
                        onValueChange = { keyLabel = it },
                        label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onGenerateKey(selectedAlg, keyLabel)
                        showGenerateKeyDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = OrbitMidnight.Primary,
                        contentColor = OrbitMidnight.OnPrimary,
                    ),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showGenerateKeyDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    if (showImportKeyDialog) {
        var name by remember { mutableStateOf("") }
        var pem by remember { mutableStateOf("") }
        var passphrase by remember { mutableStateOf("") }
        val colors = vaultFieldColors()
        AlertDialog(
            onDismissRequest = { showImportKeyDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.import_key), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = pem,
                        onValueChange = { pem = it },
                        label = { Text(stringResource(R.string.import_key_pem), fontSize = 12.sp) },
                        colors = colors,
                        modifier = Modifier.fillMaxWidth().height(130.dp),
                    )
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        label = { Text(stringResource(R.string.label_passphrase), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = pem.isNotBlank(),
                    onClick = {
                        onImportKey(name, pem, passphrase)
                        pem = ""
                        passphrase = ""
                        showImportKeyDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportKeyDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    if (showAddPasswordDialog) {
        var name by remember { mutableStateOf("") }
        var username by remember { mutableStateOf("root") }
        var pwd by remember { mutableStateOf("") }
        val colors = vaultFieldColors()
        AlertDialog(
            onDismissRequest = { showAddPasswordDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.add_password), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text(stringResource(R.string.label_user), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = pwd,
                        onValueChange = { pwd = it },
                        label = { Text(stringResource(R.string.label_password), fontSize = 12.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = username.isNotBlank() && pwd.isNotEmpty(),
                    onClick = {
                        onSavePassword(name, username, pwd)
                        pwd = ""
                        showAddPasswordDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddPasswordDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    if (showAddSnippetDialog) {
        var title by remember { mutableStateOf("") }
        var category by remember { mutableStateOf("System") }
        var command by remember { mutableStateOf("") }
        val colors = vaultFieldColors()
        AlertDialog(
            onDismissRequest = { showAddSnippetDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.add_snippet), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = category,
                        onValueChange = { category = it },
                        label = { Text(stringResource(R.string.label_category), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = command,
                        onValueChange = { command = it },
                        label = { Text(stringResource(R.string.label_command), fontSize = 12.sp) },
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = command.isNotBlank(),
                    onClick = {
                        onAddSnippet(title, category, command)
                        showAddSnippetDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddSnippetDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }

    if (showAddForwardDialog && state.hosts.isNotEmpty()) {
        var forwardType by remember { mutableStateOf(PortForwardType.LOCAL) }
        var name by remember { mutableStateOf("") }
        var selectedHostId by remember { mutableStateOf(state.hosts.first().id) }
        var bindHost by remember { mutableStateOf("127.0.0.1") }
        var localPortText by remember { mutableStateOf("15432") }
        var remoteHost by remember { mutableStateOf("127.0.0.1") }
        var remotePortText by remember { mutableStateOf("5432") }
        val lPort = localPortText.toIntOrNull() ?: 0
        val rPort = if (forwardType == PortForwardType.DYNAMIC) 1080 else (remotePortText.toIntOrNull() ?: 0)
        val valid = HostPolicy.isValidForward(forwardType, bindHost, lPort, remoteHost, rPort)
        val colors = vaultFieldColors()

        AlertDialog(
            onDismissRequest = { showAddForwardDialog = false },
            containerColor = OrbitMidnight.Panel,
            title = { Text(stringResource(R.string.add_forward), color = OrbitMidnight.Foreground, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(
                            PortForwardType.LOCAL to R.string.forward_type_local,
                            PortForwardType.DYNAMIC to R.string.forward_type_dynamic,
                            PortForwardType.REMOTE to R.string.forward_type_remote,
                        ).forEach { (ft, labelRes) ->
                            val sel = forwardType == ft
                            Surface(
                                onClick = {
                                    forwardType = ft
                                    if (ft == PortForwardType.DYNAMIC && localPortText == "15432") {
                                        localPortText = "1080"
                                    }
                                },
                                shape = RoundedCornerShape(8.dp),
                                color = if (sel) OrbitMidnight.Primary.copy(alpha = 0.18f) else OrbitMidnight.Control,
                                border = BorderStroke(1.dp, if (sel) OrbitMidnight.Primary else OrbitMidnight.Border),
                            ) {
                                Text(
                                    text = stringResource(labelRes),
                                    color = if (sel) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }
                    Text(stringResource(R.string.label_via_host), color = OrbitMidnight.Muted, fontSize = 11.sp)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        state.hosts.forEach { h ->
                            val sel = h.id == selectedHostId
                            Surface(
                                onClick = { selectedHostId = h.id },
                                shape = RoundedCornerShape(8.dp),
                                color = if (sel) OrbitMidnight.Primary.copy(alpha = 0.18f) else OrbitMidnight.Control,
                                border = BorderStroke(1.dp, if (sel) OrbitMidnight.Primary else OrbitMidnight.Border),
                            ) {
                                Text(
                                    text = h.name,
                                    color = if (sel) OrbitMidnight.Primary else OrbitMidnight.Muted,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.label_name), fontSize = 12.sp) },
                        singleLine = true,
                        colors = colors,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = bindHost,
                            onValueChange = { bindHost = it },
                            label = {
                                Text(
                                    stringResource(
                                        if (forwardType == PortForwardType.REMOTE) R.string.label_remote_bind_host
                                        else R.string.label_bind_host,
                                    ),
                                    fontSize = 11.sp,
                                )
                            },
                            singleLine = true,
                            colors = colors,
                            modifier = Modifier.weight(1.4f),
                        )
                        OutlinedTextField(
                            value = localPortText,
                            onValueChange = { localPortText = it.filter(Char::isDigit).take(5) },
                            label = {
                                Text(
                                    stringResource(
                                        if (forwardType == PortForwardType.REMOTE) R.string.label_remote_listen_port
                                        else R.string.label_local_port,
                                    ),
                                    fontSize = 11.sp,
                                )
                            },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            colors = colors,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (forwardType != PortForwardType.DYNAMIC) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = remoteHost,
                                onValueChange = { remoteHost = it },
                                label = { Text(stringResource(R.string.label_remote_host), fontSize = 11.sp) },
                                singleLine = true,
                                colors = colors,
                                modifier = Modifier.weight(1.4f),
                            )
                            OutlinedTextField(
                                value = remotePortText,
                                onValueChange = { remotePortText = it.filter(Char::isDigit).take(5) },
                                label = { Text(stringResource(R.string.label_remote_port), fontSize = 11.sp) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                colors = colors,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = valid,
                    onClick = {
                        onAddForward(forwardType, name, selectedHostId, bindHost, lPort, remoteHost, rPort)
                        showAddForwardDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = OrbitMidnight.Primary, contentColor = OrbitMidnight.OnPrimary),
                ) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddForwardDialog = false }) {
                    Text(stringResource(R.string.cancel), color = OrbitMidnight.Muted)
                }
            },
        )
    }
}

@Composable
private fun vaultFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = OrbitMidnight.Primary,
    unfocusedBorderColor = OrbitMidnight.Border,
    focusedContainerColor = OrbitMidnight.Canvas,
    unfocusedContainerColor = OrbitMidnight.Canvas,
    focusedTextColor = OrbitMidnight.Foreground,
    unfocusedTextColor = OrbitMidnight.Foreground,
)
