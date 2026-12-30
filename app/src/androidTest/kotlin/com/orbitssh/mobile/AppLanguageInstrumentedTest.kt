package com.orbitssh.mobile

import android.content.res.Configuration
import android.os.LocaleList
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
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
                select("en")
                scenario.recreate()
                scenario.onActivity { assertEquals("Hosts", it.getString(R.string.tab_hosts)) }
                select("")
                assertEquals("", AppCompatDelegate.getApplicationLocales().toLanguageTags())
            } finally {
                select(original.toLanguageTags())
            }
        }
    }
}
