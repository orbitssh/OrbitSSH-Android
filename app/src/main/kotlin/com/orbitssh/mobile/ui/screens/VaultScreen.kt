package com.orbitssh.mobile.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.VaultSection
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun VaultScreen(
    state: OrbitUiState,
    onSelectSection: (VaultSection) -> Unit,
    onGenerateKey: () -> Unit,
    onCopyPubKey: () -> Unit,
    onRunSnippet: (SnippetItem) -> Unit,
    onToggleForward: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val clipboard = LocalClipboardManager.current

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
                        text = "Rust Ed25519",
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
                        Surface(
                            onClick = onGenerateKey,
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
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                    Surface(
                                        onClick = {
                                            clipboard.setText(AnnotatedString(key.publicKeyOpenSsh))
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
                                    modifier = Modifier.padding(12.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column {
                                        Text(pwd.name, color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                        Text("${pwd.username} · ••••••••", color = OrbitMidnight.Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                                    }
                                    Text(pwd.updatedDate, color = OrbitMidnight.Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }
                    }
                }

                VaultSection.SNIPPETS -> {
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
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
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
                    items(state.forwards, key = { it.id }) { rule ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = OrbitMidnight.Panel,
                            border = BorderStroke(1.dp, if (rule.enabled) OrbitMidnight.Success.copy(alpha = 0.45f) else OrbitMidnight.Border),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = if (rule.enabled) OrbitMidnight.Success.copy(alpha = 0.16f) else OrbitMidnight.Control,
                                        ) {
                                            Text(
                                                text = rule.type.code,
                                                color = if (rule.enabled) OrbitMidnight.Success else OrbitMidnight.Muted,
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
                                        text = "${rule.hostLabel} · ${stringResource(if (rule.enabled) R.string.status_active else R.string.status_stopped)}",
                                        color = OrbitMidnight.Muted,
                                        fontSize = 12.sp,
                                    )
                                }
                                Switch(
                                    checked = rule.enabled,
                                    onCheckedChange = { onToggleForward(rule.id) },
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = OrbitMidnight.Foreground,
                                        checkedTrackColor = OrbitMidnight.Success,
                                        uncheckedTrackColor = OrbitMidnight.Control,
                                    ),
                                )
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(12.dp)) }
        }
    }
}
