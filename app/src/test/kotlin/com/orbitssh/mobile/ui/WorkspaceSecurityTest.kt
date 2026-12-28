package com.orbitssh.mobile.ui

import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.model.*
import com.orbitssh.core.storage.*
import com.orbitssh.mobile.cloud.*
import com.orbitssh.service.session.NoOpSessionRepository
import java.lang.reflect.Proxy
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class WorkspaceSecurityTest {
    private fun random() = UUID.randomUUID().toString()
    private val email = "${random()}@example.invalid"
    private val key = random()
    private val subject = random()
    private val token = random()
    private val messages = CloudErrorMessages("invalid", "mfa", "expired", "denied", "decrypt", "conflict", "limited")
    private fun challenge(now: Long = System.currentTimeMillis()): CloudLoginChallenge {
        val id = random()
        val proof = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
        return CloudLoginChallenge.parse(mapOf("challengeId" to id, "pollToken" to proof,
            "challengeUrl" to "${CloudLoginChallenge.ORIGIN}/login-verification.html#$id",
            "expiresAt" to now + CloudLoginChallenge.TTL_MS), CloudLoginChallenge.ORIGIN, now)
    }

    // No real network transport or credential is used, even when a regression calls an unexpected endpoint.
    private fun denied(onUnexpected: (String) -> Unit = {}): OrbitCloudTransport = Proxy.newProxyInstance(
        OrbitCloudTransport::class.java.classLoader, arrayOf(OrbitCloudTransport::class.java)
    ) { _, method, _ -> onUnexpected(method.name); error("Unexpected endpoint: ${method.name}") } as OrbitCloudTransport
    private val bridge = object : OrbitCoreBridge() {
        override suspend fun loadCoreVersion() = "fixture"
        override suspend fun deriveAuthKey(email: String, passwordUtf8: ByteArray) = key
    }
    private class CountingStore(val memory: InMemoryVaultStorage = InMemoryVaultStorage()) : VaultStorage by memory {
        var snapshots = 0
        var saves = 0
        override suspend fun loadSnapshot(): VaultSnapshot { snapshots++; return memory.loadSnapshot() }
        override suspend fun saveCloudSession(account: OrbitCloudAccountState, bearerTokenUtf8: ByteArray) {
            saves++; memory.saveCloudSession(account, bearerTokenUtf8)
        }
    }
    @After fun reset() { Dispatchers.resetMain() }

    @Test fun lockedStartupAndDuressDoNotReadThePrimaryVaultOrUpdateItsSettings() = runTest {
        val d = StandardTestDispatcher(testScheduler); Dispatchers.setMain(d)
        val store = CountingStore(); val a = random(); val b = random(); val server = random()
        store.setPrimaryLockPassword(a.toCharArray()); store.setDuressPassword(b.toCharArray())
        store.savePreferences(AppPreferences(biometricEnabled = true))
        store.memory.upsertHost(HostProfile(server, server, "localhost", 22, "test"))
        store.memory.saveCloudSession(OrbitCloudAccountState(subject, email, true, random()), token.toByteArray())
        val access = WorkspaceAccess()
        val vm = OrbitViewModel(store, NoOpSessionRepository(), bridge, denied(), { testScheduler.currentTime }, d, access)
        runCurrent()
        assertTrue(vm.state.value.workspaceLocked); assertEquals(0, store.snapshots)
        assertNull(vm.state.value.cloudAccount); assertTrue(vm.state.value.hosts.isEmpty())
        vm.unlockWithPassword(b) { fail() }; runCurrent()
        assertTrue(vm.state.value.alternateWorkspaceActive); assertFalse(vm.state.value.biometricEnabled)
        vm.syncOrbitCloudNow(null, false, { _, _ -> error("No summary in alternate workspace") }, messages)
        vm.restoreCloudVersion(random(), null, { _ -> error("No history in alternate workspace") }, messages)
        vm.loadCloudVersionHistory(messages); vm.signOutOrbitCloud("signed out")
        vm.configureDuressCloudProtection(DuressCloudAction.NONE, "configured", messages)
        vm.unlockOrbitTeams(random(), { _, _ -> error("No team unlock") }, "none", messages)
        vm.setBiometricEnabled(false, "not available", true); vm.disableAppLock("removed")
        vm.saveHost(HostProfile(random(), random(), "localhost", 22, "test")); runCurrent()
        assertEquals(0, store.snapshots); assertNull(vm.state.value.bannerMessage); assertNull(vm.state.value.cloudAccount)
        assertTrue(store.loadLockSettings().biometric); assertTrue(store.loadLockSettings().enabled)
        assertEquals(1, store.memory.loadSnapshot().hosts.size)
        vm.lockWorkspace(); vm.unlockWithPassword(a) { fail() }; runCurrent()
        assertEquals(1, store.snapshots); assertEquals(server, vm.state.value.hosts.single().id)
        assertEquals(email, vm.state.value.cloudAccount?.email)
    }

    @Test fun oldUnlockAndCanceledLoginCannotCommitInAnUnlockedWorkspace() = runTest {
        val access = WorkspaceAccess(); access.transition(true)
        val old = access.lease(); val login = access.beginLogin(); var writes = 0
        access.commit(old + login) { writes++ }; access.invalidateLogin()
        assertTrue(runCatching { access.commit(old + login) { writes++ } }.exceptionOrNull() is CancellationException)
        access.commit(old) { writes++ } // Non-login work in the same primary generation is unaffected.
        access.transition(false); access.transition(true)
        assertTrue(runCatching { access.commit(old) { writes++ } }.exceptionOrNull() is CancellationException)
        val canceled = Job().apply { cancel() }
        assertTrue(runCatching { access.commit(access.lease() + canceled) { writes++ } }.exceptionOrNull() is CancellationException)
        assertEquals(2, writes)
    }

    @Test fun deniedOrAmbiguousProfileNeverSavesAndRevokesOnlyNewToken() = runTest {
        for (reason in listOf(OrbitCloudErrorCode.SESSION_EXPIRED, OrbitCloudErrorCode.SYNC_NOT_ENABLED,
            OrbitCloudErrorCode.NETWORK_OR_SERVER, OrbitCloudErrorCode.RATE_LIMITED)) {
            var revoked = 0
            val transport = object : OrbitCloudTransport by denied() {
                override suspend fun login(email: String, authKeyB64: String, deviceName: String) =
                    OrbitLoginOutcome.Authenticated(token, subject, email)
                override suspend fun fetchMe(token: String): OrbitMeInfo = throw OrbitCloudException(reason, "denied")
                override suspend fun logout(token: String) { assertEquals(this@WorkspaceSecurityTest.token, token); revoked++ }
            }
            val store = CountingStore(); val access = WorkspaceAccess().apply { transition(true) }
            val engine = OrbitCloudSyncEngine(store, bridge, transport, workspace = access)
            withContext(access.lease() + access.beginLogin()) {
                assertEquals(reason, (runCatching { engine.signIn(email, random().toCharArray()) }.exceptionOrNull() as OrbitCloudException).code)
            }
            assertEquals(1, revoked); assertEquals(0, store.saves)
        }
    }

    @Test fun unavailableProfileFallsBackWithoutSyncPermissionButNeverOnAccountMismatch() = runTest {
        val store = CountingStore(); val access = WorkspaceAccess().apply { transition(true) }; var mismatch = false
        val transport = object : OrbitCloudTransport by denied() {
            override suspend fun login(email: String, authKeyB64: String, deviceName: String) =
                OrbitLoginOutcome.Authenticated(token, subject, email)
            override suspend fun fetchMe(token: String): OrbitMeInfo {
                if (mismatch) return OrbitMeInfo(random(), email, true)
                throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "offline", transientAvailability = true)
            }
            override suspend fun logout(token: String) = Unit
        }
        val engine = OrbitCloudSyncEngine(store, bridge, transport, workspace = access)
        withContext(access.lease() + access.beginLogin()) {
            val s = engine.signIn(email, random().toCharArray()) as OrbitCloudSyncEngine.SignInResult.SignedIn
            assertFalse(s.account.syncAllowed)
            mismatch = true
            assertTrue(runCatching { engine.signIn(email, random().toCharArray()) }.isFailure)
        }
        assertEquals(1, store.saves)
    }

    @Test fun beforeAndAfterUnlockFailedAccessAtEngineBoundaryMakesNoCalls() = runTest {
        val store = CountingStore(); val access = WorkspaceAccess()
        val engine = OrbitCloudSyncEngine(store, bridge, denied(), workspace = access)
        suspend fun blocked() {
            val calls: List<suspend () -> Unit> = listOf(
                { engine.fetchBackupVersions() }, { engine.syncPersonalVault(null, false) },
                { engine.restoreBackupVersion(random(), null) }, { engine.signOut() },
                { engine.signIn(email, random().toCharArray()) }, { engine.unlockAndLoadTeams(random().toCharArray()) },
                { engine.configureDuressCloudProtection(DuressCloudAction.NONE) },
                { engine.openEphemeralTeamCredential(random(), random(), random().toCharArray()) },
                { engine.verifyMfa(random(), random(), false) },
            )
            for (call in calls) assertTrue(runCatching { call() }.exceptionOrNull() is CancellationException)
        }
        blocked(); access.transition(true); val old = access.lease(); access.transition(false); access.transition(true)
        withContext(old) { blocked() }; assertEquals(0, store.snapshots); assertEquals(0, store.saves)
    }

    @Test fun automaticLockPreservesOnlyMatchingProofAndRequiresFreshExplicitLogin() = runTest {
        val d = StandardTestDispatcher(testScheduler); Dispatchers.setMain(d)
        val store = CountingStore(); val localPassword = random()
        store.setPrimaryLockPassword(localPassword.toCharArray())
        val c = challenge(); var initial = 0; var resubmits = 0; var polls = 0
        val transport = object : OrbitCloudTransport by denied() {
            override suspend fun login(email: String, authKeyB64: String, deviceName: String): OrbitLoginOutcome {
                initial++; throw LoginVerificationRequired(c)
            }
            override suspend fun pollLoginVerification(challenge: CloudLoginChallenge): Boolean { polls++; return true }
            override suspend fun loginWithVerification(email: String, authKeyB64: String, deviceName: String, challenge: CloudLoginChallenge): OrbitLoginOutcome {
                assertSame(c, challenge); resubmits++; return OrbitLoginOutcome.Authenticated(token, subject, email)
            }
            override suspend fun fetchMe(token: String) = OrbitMeInfo(subject, email, false)
        }
        val vm = OrbitViewModel(store, NoOpSessionRepository(), bridge, transport, { testScheduler.currentTime }, d)
        runCurrent(); vm.unlockWithPassword(localPassword) { fail() }; runCurrent()
        vm.signInOrbitCloud(email, random(), "done", messages); runCurrent()
        vm.cloudBrowserOpened(); vm.onAppBackgrounded(); advanceTimeBy(61_000); runCurrent()
        assertTrue(vm.state.value.workspaceLocked); assertNull(vm.cloudBrowserPrompt.value); assertEquals(0, store.saves)
        vm.onAppForegrounded(); vm.unlockWithPassword(localPassword) { fail() }; runCurrent()
        assertTrue(vm.state.value.resumeBrowserLogin); assertEquals(0, polls); assertEquals(0, resubmits)
        vm.signInOrbitCloud(email, random(), "done", messages); runCurrent()
        assertEquals(VerificationStage.AWAITING_USER, vm.cloudBrowserPrompt.value?.stage)
        vm.continueCloudVerification(); runCurrent()
        assertEquals(1, initial); assertEquals(1, resubmits); assertEquals(1, store.saves)
    }

    @Test fun delayedProfileAfterApprovalCannotCommitWhenAppBackgrounded() = runTest {
        val d = StandardTestDispatcher(testScheduler); Dispatchers.setMain(d)
        val c = challenge(); val arrived = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>()
        val store = CountingStore(); var revoked = 0
        val transport = object : OrbitCloudTransport by denied() {
            override suspend fun login(email: String, authKeyB64: String, deviceName: String): OrbitLoginOutcome =
                throw LoginVerificationRequired(c)
            override suspend fun pollLoginVerification(challenge: CloudLoginChallenge) = true
            override suspend fun loginWithVerification(email: String, authKeyB64: String, deviceName: String, challenge: CloudLoginChallenge) =
                OrbitLoginOutcome.Authenticated(token, subject, email)
            override suspend fun fetchMe(token: String): OrbitMeInfo {
                arrived.complete(Unit); withContext(NonCancellable) { release.await() }
                return OrbitMeInfo(subject, email, true)
            }
            override suspend fun logout(token: String) { revoked++ }
        }
        val vm = OrbitViewModel(store, NoOpSessionRepository(), bridge, transport, { testScheduler.currentTime }, d)
        runCurrent(); vm.signInOrbitCloud(email, random(), "done", messages)
        vm.cloudBrowserOpened(); vm.continueCloudVerification(); runCurrent()
        assertTrue(arrived.isCompleted); assertNull(vm.cloudBrowserPrompt.value)
        vm.onAppBackgrounded(); release.complete(Unit); runCurrent()
        assertEquals(1, revoked); assertEquals(0, store.saves); assertNull(vm.state.value.cloudAccount)
    }

    @Test fun lateHistoryAndSyncCannotReadNewSnapshotOrPublishRealCountsIntoDuress() = runTest {
        val d = StandardTestDispatcher(testScheduler); Dispatchers.setMain(d)
        val store = CountingStore(); val normal = random(); val decoy = random()
        store.setPrimaryLockPassword(normal.toCharArray()); store.setDuressPassword(decoy.toCharArray())
        store.memory.saveCloudSession(OrbitCloudAccountState(subject, email, true, random()), token.toByteArray())
        store.memory.saveCloudMasterPassword(random().toByteArray())
        val release = CompletableDeferred<Unit>()
        val unexpected = java.util.concurrent.atomic.AtomicInteger()
        val transport = object : OrbitCloudTransport by denied({ unexpected.incrementAndGet() }) {
            override suspend fun listBackupVersions(token: String): List<CloudBackupVersionItem> {
                withContext(NonCancellable) { release.await() }
                return listOf(CloudBackupVersionItem(random(), 1, 1, true, subject, 1))
            }
            override suspend fun fetchMe(token: String): OrbitMeInfo {
                withContext(NonCancellable) { release.await() }; return OrbitMeInfo(subject, email, true)
            }
        }
        val vm = OrbitViewModel(store, NoOpSessionRepository(), bridge, transport, { testScheduler.currentTime }, d)
        runCurrent(); vm.unlockWithPassword(normal) { fail() }; runCurrent()
        vm.loadCloudVersionHistory(messages); vm.syncOrbitCloudNow(null, false, { _, _ -> error("No counts after lock") }, messages)
        runCurrent(); assertTrue(vm.state.value.cloudHistoryLoading); assertTrue(vm.state.value.cloudBusy)
        vm.lockWorkspace(); vm.unlockWithPassword(decoy) { fail() }; runCurrent()
        val before = store.snapshots
        release.complete(Unit); runCurrent()
        assertTrue(vm.state.value.alternateWorkspaceActive); assertTrue(vm.state.value.cloudHistoryVersions.isEmpty())
        assertNull(vm.state.value.bannerMessage); assertNull(vm.state.value.cloudAccount)
        assertEquals(before, store.snapshots)
        vm.lockWorkspace(); vm.unlockWithPassword(normal) { fail() }; runCurrent()
        assertEquals(email, vm.state.value.cloudAccount?.email)
        assertEquals(0, unexpected.get()); assertEquals(0, store.saves)
    }

    @Test fun purposeLimitedDuressTicketCannotReadOrWritePrimaryAndIsInvalidOnRelock() {
        val access = WorkspaceAccess(); access.transition(false, toDuress = true)
        val rescue = access.duressLease(); var count = 0
        access.duressTicket(rescue) { count++ }
        assertTrue(runCatching { access.commit(rescue) { count++ } }.exceptionOrNull() is CancellationException)
        access.transition(true)
        assertTrue(runCatching { access.duressTicket(rescue) { count++ } }.exceptionOrNull() is CancellationException)
        assertEquals(1, count)
    }

    @Test fun detachedProofIsBoundToPurposeAndAccountAndNeverSurvivesExpiryOrDuressClear() {
        var now = System.currentTimeMillis()
        val c = challenge(now); val slot = BrowserResume { now }
        fun detach() { slot.waiting(email, "account", c); slot.detach() }
        detach(); assertNull(slot.take(email, "team"))
        detach(); assertNull(slot.take(random(), "account"))
        detach(); slot.clear(); assertNull(slot.take(email, "account"))
        detach(); now = c.expiresAt; assertFalse(slot.hasDetached())
    }
}
