package com.orbitssh.mobile

import android.app.LocaleManager
import android.app.NotificationManager
import android.content.res.Configuration
import android.os.SystemClock
import android.os.LocaleList
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.mobile.ui.SftpEditorController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AppLanguageInstrumentedTest {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()

    @Test
    fun firstRunLanguageUsesAndroidResourceMatchingAndEnglishFallback() {
        val app = instrumentation.targetContext
        fun hosts(tags: String): String {
            val config = Configuration(app.resources.configuration)
            config.setLocales(LocaleList.forLanguageTags(tags))
            return app.createConfigurationContext(config).getString(R.string.tab_hosts)
        }
        assertEquals("Hosts", hosts("en-US"))
        assertEquals("主机", hosts("zh-CN"))
        assertEquals("Hosts", hosts("de-DE"))
        assertEquals("Hosts", hosts("ja-JP"))
        assertEquals("Hosts", hosts("en-US,zh-CN"))
        assertEquals("主机", hosts("zh-CN,en-US"))
    }

    @Test
    fun appLocaleSurvivesActivityRecreationAndCanReturnToSystem() {
        val original = AppCompatDelegate.getApplicationLocales()
        fun select(tags: String) {
            instrumentation.runOnMainSync {
                AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tags))
            }
            instrumentation.waitForIdleSync()
        }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            try {
                select("zh-CN")
                scenario.recreate()
                scenario.onActivity { assertEquals("主机", it.getString(R.string.tab_hosts)) }
                awaitChannelName("活跃 SSH 会话")
                select("en")
                scenario.recreate()
                scenario.onActivity { assertEquals("Hosts", it.getString(R.string.tab_hosts)) }
                awaitChannelName("Active SSH sessions")
                select("")
                assertEquals("", AppCompatDelegate.getApplicationLocales().toLanguageTags())
            } finally {
                select(original.toLanguageTags())
            }
        }
    }

    // Test fixture uses the production in-memory editor controller with a
    // deterministic remote stub, hosted in the same Activity ViewModelStore.
    class RetainedEditorFixture : ViewModel() {
        internal val editor = SftpEditorController(
            viewModelScope,
            read = { _, _ -> Result.success("old content") },
            write = { _, _, _, _ -> Result.success(Unit) },
        )
    }

    @Test
    @SdkSuppress(minSdkVersion = 33)
    fun systemAppLanguageChangeRetainsUnsavedInMemoryEditor() {
        val manager = requireNotNull(instrumentation.targetContext.getSystemService(LocaleManager::class.java))
        val original = manager.applicationLocales
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var before: RetainedEditorFixture
            try {
                scenario.onActivity { activity ->
                    before = ViewModelProvider(activity)[RetainedEditorFixture::class.java]
                    before.editor.open("session", RemoteFileEntry("config", "/config", false, 11, 384))
                    before.editor.edit("session", "unsaved content")
                    assertEquals("unsaved content", before.editor.state.value["session"]?.content)
                }
                instrumentation.runOnMainSync {
                    manager.applicationLocales = LocaleList.forLanguageTags("zh-CN")
                }
                instrumentation.waitForIdleSync()
                scenario.recreate()
                scenario.onActivity { activity ->
                    assertEquals("主机", activity.getString(R.string.tab_hosts))
                    val after = ViewModelProvider(activity)[RetainedEditorFixture::class.java]
                    assertSame(before, after)
                    assertEquals("unsaved content", after.editor.state.value["session"]?.content)
                }
            } finally {
                instrumentation.runOnMainSync { manager.applicationLocales = original }
                instrumentation.waitForIdleSync()
            }
        }
    }

    private fun awaitChannelName(expected: String) {
        val manager = requireNotNull(instrumentation.targetContext.getSystemService(NotificationManager::class.java))
        val deadline = SystemClock.elapsedRealtime() + 5_000
        while (SystemClock.elapsedRealtime() < deadline) {
            if (manager.getNotificationChannel("orbitssh_live_sessions")?.name?.toString() == expected) return
            instrumentation.waitForIdleSync()
            Thread.sleep(40)
        }
        assertEquals(expected, manager.getNotificationChannel("orbitssh_live_sessions")?.name?.toString())
    }

}
