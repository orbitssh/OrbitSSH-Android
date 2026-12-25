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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun SettingsScreen(
    state: OrbitUiState,
    onLockNow: () -> Unit,
    onBiometricToggle: (Boolean) -> Unit,
    onThemeSelect: (TerminalThemeId) -> Unit,
    onFontSizeDelta: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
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

            // Orbit Cloud Sync Card — intentionally ZERO payment, pricing, or upgrade UI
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

                        Column {
                            Text(stringResource(R.string.pinned_keys_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(
                                stringResource(R.string.pinned_keys_count, state.knownHostPins.size),
                                color = OrbitMidnight.Muted,
                                fontSize = 12.sp,
                            )
                        }
                        HorizontalDivider(color = OrbitMidnight.Border)

                        Column {
                            Text(stringResource(R.string.duress_title), color = OrbitMidnight.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(stringResource(R.string.duress_sub), color = OrbitMidnight.Muted, fontSize = 12.sp)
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
}
