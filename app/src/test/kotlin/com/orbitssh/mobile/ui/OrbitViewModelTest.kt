package com.orbitssh.mobile.ui

import com.orbitssh.core.bridge.HostKeyApproval
import com.orbitssh.core.bridge.KeyboardInteractiveApproval
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.HostFilter
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostKeyTrustOutcome
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.ImportedSshConfigHost
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.core.model.TerminalThemeId
import com.orbitssh.core.storage.InMemoryVaultStorage
import com.orbitssh.service.session.LiveSshSession
import com.orbitssh.service.session.NoOpSessionRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException

@OptIn(ExperimentalCoroutinesApi::class)
class OrbitViewModelTest {
    private val testDispatcher = StandardTestDispatcher()

    private class FakeCoreBridge : OrbitCoreBridge() {
        override suspend fun loadCoreVersion(): String = "0.1.0-test"

        override suspend fun parseSshConfig(configText: String): List<ImportedSshConfigHost> {
            return listOf(
                ImportedSshConfigHost("bastion", "203.0.113.10", 22, "ec2-user", null),
                ImportedSshConfigHost("prod-worker", "10.20.1.19", 2222, "ops", "bastion"),
            )
        }
    }

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun lockAndDuressPurgeRetainedSftpEditorState() = runTest(testDispatcher) {
        val repo = object : NoOpSessionRepository() {
            override suspend fun readSftpText(sessionId: String, path: String) = Result.success("private")
        }
        val vm = OrbitViewModel(InMemoryVaultStorage(), repo, FakeCoreBridge(), ioDispatcher = testDispatcher)
        advanceUntilIdle()
        vm.configurePrimaryLockPassword("Orbit#Primary", "min", "saved")
        advanceUntilIdle()
        val entry = RemoteFileEntry("config", "/config", false, 8, 384)
        vm.sftpEditor.open("real-session", entry)
        advanceUntilIdle()
        vm.editSftpEditor("real-session", "unsaved private configuration")
        assertEquals("unsaved private configuration", vm.sftpEditorDrafts.value["real-session"]?.content)
        vm.lockWorkspace()
        assertTrue(vm.sftpEditorDrafts.value.isEmpty())
        vm.unlockWithPrimary()
        advanceUntilIdle()
        vm.sftpEditor.open("real-session", entry)
        advanceUntilIdle()
        vm.enterDuressWorkspace()
        assertTrue(vm.sftpEditorDrafts.value.isEmpty())
        assertTrue(vm.state.value.alternateWorkspaceActive)
        vm.sftpEditor.open("decoy-session", entry)
        advanceUntilIdle()
        vm.unlockWithPrimary()
        assertTrue(vm.sftpEditorDrafts.value.isEmpty())
    }

    @Test
    fun startsWithZeroFakeHostsOrPinsAndPersistsCrud() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val repo = NoOpSessionRepository()
        val vm = OrbitViewModel(store, repo, FakeCoreBridge(), ioDispatcher = testDispatcher)
        advanceUntilIdle()

        assertTrue(vm.state.value.hosts.isEmpty())
        assertTrue(vm.state.value.knownHostPins.isEmpty())
        assertEquals("0.1.0-test", vm.state.value.coreVersion)

        vm.saveHost(HostProfile("h1", "prod-api", "10.20.1.14", 22, "ops", HostGroup.PRODUCTION, listOf("eu"), favorite = true))
        vm.saveHost(HostProfile("h2", "db-replica", "10.20.4.55", 22, "postgres", HostGroup.DATABASE, listOf("pg"), favorite = false))
        advanceUntilIdle()

        assertEquals(2, vm.state.value.visibleHosts.size)
        vm.setHostFilter(HostFilter.FAVORITES)
        assertEquals(listOf("prod-api"), vm.state.value.visibleHosts.map { it.name })

        vm.setHostFilter(HostFilter.ALL)
        vm.setHostGroup(HostGroup.DATABASE)
        vm.setHostQuery("replica")
        assertEquals(listOf("db-replica"), vm.state.value.visibleHosts.map { it.name })
    }

    @Test
    fun enforcesTofuPinningKeyChangeBlockingAndRevocation() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val vm = OrbitViewModel(store, NoOpSessionRepository(), FakeCoreBridge(), ioDispatcher = testDispatcher)
        advanceUntilIdle()

        assertEquals(
            HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:first-seen"),
        )
        vm.pinHostKey("[10.20.1.14]:22", "ssh-ed25519", "SHA256:first-seen")
        advanceUntilIdle()

        assertEquals(
            HostKeyTrustOutcome.MATCHED_PIN,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:first-seen"),
        )
        assertEquals(
            HostKeyTrustOutcome.KEY_CHANGED_BLOCKED,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:tampered"),
        )

        vm.revokeHostPin("[10.20.1.14]:22")
        advanceUntilIdle()
        assertEquals(
            HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:first-seen"),
        )
    }

    @Test
    fun enforcesRealPbkdf2LockAutoLockAndDuressDisconnect() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val repo = NoOpSessionRepository()
        var nowMs = 1_000L
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = repo,
            coreBridge = FakeCoreBridge(),
            clockElapsedMs = { nowMs },
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        vm.saveHost(HostProfile("h1", "prod-api", "10.20.1.14", 22, "ops"))
        vm.configurePrimaryLockPassword("Orbit#Primary", "min", "saved")
        advanceUntilIdle()
        assertTrue(vm.state.value.hasPrimaryLockPassword)

        vm.configureDuressPassword("Orbit!Duress", "min", "duress-saved")
        advanceUntilIdle()
        assertTrue(vm.state.value.hasDuressPassword)

        // Simulate app going to background past 60s auto-lock timeout
        vm.onAppBackgrounded()
        nowMs += 65_000L
        vm.onAppForegrounded()
        assertTrue("Workspace must auto-lock after timeout", vm.state.value.workspaceLocked)

        // Wrong password must NOT unlock
        var invalidCalled = false
        vm.unlockWithPassword("random-non-empty", onInvalid = { invalidCalled = true })
        advanceUntilIdle()
        assertTrue(invalidCalled)
        assertTrue(vm.state.value.workspaceLocked)

        // Duress password must disconnect live sessions and open empty isolated workspace
        vm.setActiveSession("s1")
        vm.unlockWithPassword("Orbit!Duress", onInvalid = {})
        advanceUntilIdle()
        assertFalse(vm.state.value.workspaceLocked)
        assertTrue(vm.state.value.alternateWorkspaceActive)
        assertEquals(1, repo.disconnectAllCount)
        assertTrue(vm.state.value.visibleHosts.isEmpty())

        // Re-lock and unlock with primary password restores primary hosts
        vm.lockWorkspace()
        assertTrue(vm.state.value.workspaceLocked)
        vm.unlockWithPassword("Orbit#Primary", onInvalid = {})
        advanceUntilIdle()
        assertFalse(vm.state.value.workspaceLocked)
        assertFalse(vm.state.value.alternateWorkspaceActive)
        assertEquals(1, vm.state.value.visibleHosts.size)
    }

    @Test
    fun importsSshConfigWithProxyJumpWiringAndAllThreeForwardTypes() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val vm = OrbitViewModel(store, NoOpSessionRepository(), FakeCoreBridge(), ioDispatcher = testDispatcher)
        advanceUntilIdle()

        vm.importOpenSshConfig("Host bastion\n  HostName 203.0.113.10", { "IMPORTED:$it" }, "EMPTY")
        advanceUntilIdle()
        assertEquals("IMPORTED:2", vm.state.value.bannerMessage)
        assertEquals(2, vm.state.value.hosts.size)
        val bastion = vm.state.value.hosts.first { it.name == "bastion" }
        val worker = vm.state.value.hosts.first { it.name == "prod-worker" }
        assertEquals(bastion.id, worker.jumpHostId)

        vm.addForwardRule(PortForwardType.LOCAL, "pg", worker.id, "127.0.0.1", 15432, "127.0.0.1", 5432)
        vm.addForwardRule(PortForwardType.DYNAMIC, "socks", worker.id, "127.0.0.1", 1080, "", 0)
        vm.addForwardRule(PortForwardType.REMOTE, "expose", worker.id, "0.0.0.0", 80, "127.0.0.1", 8080)
        advanceUntilIdle()
        assertEquals(3, vm.state.value.forwards.size)
        assertEquals(
            setOf(PortForwardType.LOCAL, PortForwardType.DYNAMIC, PortForwardType.REMOTE),
            vm.state.value.forwards.map { it.type }.toSet(),
        )
    }

    @Test
    fun reconnectFailureNeverEmitsSuccessBannerAndSurfacesConnectError() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        store.savePassword(
            KeychainPassword("p1", "ops-pwd", "ops", 1000L),
            "secret".encodeToByteArray(),
        )
        val host = HostProfile("h1", "prod-api", "10.20.1.14", 22, "ops", authPasswordId = "p1")
        store.upsertHost(host)

        val failingRepo = object : NoOpSessionRepository() {
            override val sessions: StateFlow<List<LiveSshSession>> = MutableStateFlow(
                listOf(
                    // Minimal disconnected session fixture is not needed when reconnect throws before returning,
                    // or we can mock sessions list via sun.misc.Unsafe? No: let's test reconnect failure via submitConnect!
                ),
            )

            override suspend fun reconnectSession(
                sessionId: String,
                host: HostProfile,
                credential: SshCredential,
                approval: HostKeyApproval,
                jumpHost: HostProfile?,
                jumpCredential: SshCredential?,
                hostTotpUri: String?,
                jumpTotpUri: String?,
                interactiveApproval: KeyboardInteractiveApproval?,
            ): LiveSshSession {
                credential.close()
                jumpCredential?.close()
                throw IOException("SSH shell open failed: connection reset")
            }

            override suspend fun connectAndOpenSession(
                host: HostProfile,
                credential: SshCredential,
                approval: HostKeyApproval,
                theme: TerminalThemeId,
                jumpHost: HostProfile?,
                jumpCredential: SshCredential?,
                hostTotpUri: String?,
                jumpTotpUri: String?,
                interactiveApproval: KeyboardInteractiveApproval?,
            ): LiveSshSession {
                credential.close()
                jumpCredential?.close()
                throw IOException("SSH shell open failed: connection reset")
            }
        }

        val vm = OrbitViewModel(store, failingRepo, FakeCoreBridge(), ioDispatcher = testDispatcher)
        advanceUntilIdle()

        vm.beginConnectHost(host, openSftp = false)
        vm.submitConnect(
            secretInput = "",
            jumpSecretInput = "",
            fallbackErrorMessage = "FALLBACK_ERR",
            reconnectedToast = "RECONNECTED_OK",
        )
        advanceUntilIdle()

        assertNotEquals("RECONNECTED_OK", vm.state.value.bannerMessage)
        assertNull(vm.state.value.bannerMessage)
        assertEquals("SSH shell open failed: connection reset", vm.state.value.connectError)
    }

    @Test
    fun autoLockBoundariesInPrimaryAndDuressModesAndTabSwitchPreservesSftpTransfers() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        var cancelSftpCalls = 0
        val trackingRepo = object : NoOpSessionRepository() {
            override fun cancelSftpTransfer(sessionId: String) {
                cancelSftpCalls++
            }
        }
        var nowMs = 10_000L
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = trackingRepo,
            coreBridge = FakeCoreBridge(),
            clockElapsedMs = { nowMs },
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        vm.configurePrimaryLockPassword("Orbit#Primary", "min", "saved")
        vm.configureDuressPassword("Orbit!Duress", "min", "duress-saved")
        advanceUntilIdle()
        assertEquals(60, vm.state.value.autoLockTimeoutSeconds)

        // Backgrounding for 30s (< 60s timeout) must NOT lock
        vm.onAppBackgrounded()
        nowMs += 30_000L
        vm.onAppForegrounded()
        assertFalse("30s background must not trigger 60s auto-lock", vm.state.value.workspaceLocked)

        // Backgrounding for 61s (> 60s timeout) MUST lock
        vm.onAppBackgrounded()
        nowMs += 61_000L
        vm.onAppForegrounded()
        assertTrue("61s background must lock primary workspace", vm.state.value.workspaceLocked)

        // Unlock into duress workspace and verify tab/SFTP toggles never cancel transfers
        vm.unlockWithPassword("Orbit!Duress", onInvalid = {})
        advanceUntilIdle()
        assertFalse(vm.state.value.workspaceLocked)
        assertTrue(vm.state.value.alternateWorkspaceActive)

        vm.setActiveSession("s1", sftpMode = true)
        vm.toggleSftpMode()
        vm.toggleSftpMode()
        vm.selectTab(MainTab.HOSTS)
        vm.selectTab(MainTab.SESSIONS)
        assertEquals("Switching SFTP/Terminal mode or tabs must never cancel transfers", 0, cancelSftpCalls)

        // Backgrounding for 61s inside duress workspace MUST also lock and suppress biometric auto-unlock
        vm.onAppBackgrounded()
        nowMs += 61_000L
        vm.onAppForegrounded()
        assertTrue("61s background must lock duress workspace", vm.state.value.workspaceLocked)
        assertFalse("Locking inside duress must suppress BiometricPrompt", vm.state.value.biometricEnabled)
        assertTrue("Locked state must purge hosts from heap", vm.state.value.hosts.isEmpty())
    }

    @Test
    fun coldStartAndRuntimeLockPurgeHeapAndDuressSignInReturnsBadCredentialsWithoutNetwork() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        store.upsertHost(HostProfile("h-secret", "Prod DB", "10.0.0.5", 22, "postgres", HostGroup.DATABASE))
        store.savePreferences(com.orbitssh.core.model.AppPreferences(biometricEnabled = true))
        store.setPrimaryLockPassword("Orbit#Primary".toCharArray())
        store.setDuressPassword("Orbit!Duress".toCharArray())

        // Brand-new cold-start ViewModel must lock and NOT load primary vault into UI heap before unlock
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = NoOpSessionRepository(),
            coreBridge = FakeCoreBridge(),
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()
        assertTrue(vm.state.value.workspaceLocked)
        assertTrue("Cold-start locked state must keep hosts empty", vm.state.value.hosts.isEmpty())
        assertNull("Cold-start locked state must keep cloudAccount null", vm.state.value.cloudAccount)

        // Unlock primary loads secret host & biometric preference
        vm.unlockWithPassword("Orbit#Primary", onInvalid = {})
        advanceUntilIdle()
        assertFalse(vm.state.value.workspaceLocked)
        assertEquals(1, vm.state.value.hosts.size)
        assertTrue(vm.state.value.biometricEnabled)

        // Runtime lock purges hosts from heap immediately
        vm.lockWorkspace()
        assertTrue(vm.state.value.workspaceLocked)
        assertTrue(vm.state.value.hosts.isEmpty())

        // Enter duress workspace and try signing in to Orbit Cloud -> plausible-deniability invalidCredentials
        vm.unlockWithPassword("Orbit!Duress", onInvalid = {})
        advanceUntilIdle()
        assertTrue(vm.state.value.alternateWorkspaceActive)
        val cloudErrors = CloudErrorMessages(
            invalidCredentials = "ERR_CRED",
            invalidMfa = "ERR_MFA",
            sessionExpired = "ERR_EXP",
            syncNotEnabled = "ERR_NOT_ENABLED",
            badMasterPassword = "ERR_MASTER",
            conflict = "ERR_CONFLICT",
            rateLimited = "ERR_RATE",
            duressProtectionPending = "ERR_DURESS",
        )
        vm.signInOrbitCloud("ops@orbitssh.com", "Account#Pass", "SIGNED_IN", cloudErrors)
        assertEquals("ERR_CRED", vm.state.value.bannerMessage)

        // Locking during duress suppresses biometric unlock
        vm.lockWorkspace()
        assertFalse(vm.state.value.biometricEnabled)
    }
}
