package com.orbitssh.mobile.ui.screens

import androidx.annotation.StringRes
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.core.os.LocaleListCompat
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.theme.OrbitMidnight

private enum class LanguageOption(val tag: String, @StringRes val label: Int) {
    SYSTEM("", R.string.language_system),
    ENGLISH("en", R.string.language_english),
    SIMPLIFIED_CHINESE("zh-CN", R.string.language_chinese),
}

@Composable
internal fun AppLanguagePicker() {
    var showOptions by remember { mutableStateOf(false) }
    // Read Android's per-app preference, not the effective system locale. Empty means follow
    // the system, even when the current system language happens to be English or Chinese.
    val selected = when (AppCompatDelegate.getApplicationLocales()[0]?.language) {
        "en" -> LanguageOption.ENGLISH
        "zh" -> LanguageOption.SIMPLIFIED_CHINESE
        else -> LanguageOption.SYSTEM
    }
    Surface(
        onClick = { showOptions = true },
        color = OrbitMidnight.Panel,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(14.dp)) {
            Text(stringResource(R.string.app_language), color = OrbitMidnight.Foreground)
            Text(stringResource(selected.label), color = OrbitMidnight.Muted)
        }
    }
    if (showOptions) {
        AlertDialog(
            onDismissRequest = { showOptions = false },
            title = { Text(stringResource(R.string.app_language)) },
            text = {
                Column(Modifier.selectableGroup()) {
                    LanguageOption.entries.forEach { option ->
                        Row(
                            Modifier.fillMaxWidth().selectable(
                                selected = selected == option,
                                role = Role.RadioButton,
                                onClick = {
                                    showOptions = false
                                    if (selected != option) {
                                        AppCompatDelegate.setApplicationLocales(
                                            LocaleListCompat.forLanguageTags(option.tag),
                                        )
                                    }
                                },
                            ).padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = selected == option, onClick = null)
                            Text(stringResource(option.label), Modifier.padding(start = 12.dp))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showOptions = false }) { Text(stringResource(R.string.close)) }
            },
        )
    }
}
