package com.orbitssh.mobile.ui.screens

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.orbitssh.mobile.R
import com.orbitssh.mobile.cloud.CloudBrowserPrompt
import com.orbitssh.mobile.cloud.VerificationStage
import com.orbitssh.mobile.ui.theme.OrbitMidnight

// Select from handlers of a generic HTTPS address, not arbitrary apps claiming our deep link.
// The generic URL is only used in a package-manager lookup and is never opened.
private fun openVerificationBrowser(context: Context, url: String): Boolean = try {
    fun view(address: String) = Intent(Intent.ACTION_VIEW, Uri.parse(address)).addCategory(Intent.CATEGORY_BROWSABLE)
    val generic = view("https://example.invalid/")
    val pm = context.packageManager
    val packages = pm.queryIntentActivities(generic, PackageManager.MATCH_DEFAULT_ONLY)
        .map { it.activityInfo.packageName }.filter { it != context.packageName }.distinct()
    val default = pm.resolveActivity(generic, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
    when {
        default != null && default in packages -> { context.startActivity(view(url).setPackage(default)); true }
        packages.isEmpty() -> false
        else -> {
            val choices = packages.map { view(url).setPackage(it) }
            val chooser = Intent.createChooser(choices.first(), null)
            if (choices.size > 1) chooser.putExtra(Intent.EXTRA_INITIAL_INTENTS, choices.drop(1).toTypedArray())
            context.startActivity(chooser)
            true
        }
    }
} catch (_: android.content.ActivityNotFoundException) { false }
  catch (_: SecurityException) { false }

@Composable
fun CloudVerificationDialog(prompt: CloudBrowserPrompt, opened: () -> Unit, check: () -> Unit, cancel: () -> Unit) {
    val context = LocalContext.current
    var unavailable by remember(prompt.url) { mutableStateOf(false) }
    val first = prompt.stage == VerificationStage.OPEN_BROWSER
    val checking = prompt.stage == VerificationStage.CHECKING
    val launch = {
        unavailable = !openVerificationBrowser(context, prompt.url)
        if (!unavailable) opened()
    }
    AlertDialog(
        onDismissRequest = cancel,
        containerColor = OrbitMidnight.Panel,
        title = { Text(stringResource(R.string.cloud_captcha_title), color = OrbitMidnight.Foreground) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.cloud_captcha_intro), color = OrbitMidnight.Foreground)
                if (unavailable || prompt.stage == VerificationStage.NOT_READY || prompt.stage == VerificationStage.CHECK_FAILED) {
                    Text(stringResource(if (unavailable) R.string.cloud_captcha_no_browser else if (prompt.stage == VerificationStage.NOT_READY) R.string.cloud_captcha_pending else R.string.cloud_captcha_poll_error), color = OrbitMidnight.Muted)
                }
                if (!first && !checking) TextButton(onClick = launch) { Text(stringResource(R.string.cloud_captcha_reopen)) }
            }
        },
        confirmButton = {
            Button(enabled = !checking, onClick = if (first) launch else check) {
                Text(stringResource(if (first) R.string.cloud_captcha_open else if (checking) R.string.cloud_captcha_checking else R.string.cloud_captcha_continue))
            }
        },
        dismissButton = { TextButton(onClick = cancel) { Text(stringResource(R.string.cancel)) } },
    )
}
