package com.orbitssh.mobile.cloud

import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.model.CloudBackupVersionItem
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.OrbitTeamSummary
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.storage.InMemoryVaultStorage
import com.orbitssh.mobile.ui.CloudErrorMessages
import com.orbitssh.mobile.ui.OrbitViewModel
import com.orbitssh.service.session.NoOpSessionRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import uniffi.orbitssh_core.CloudSyncForward
import uniffi.orbitssh_core.CloudSyncHost
import uniffi.orbitssh_core.DecryptedTeamHostSummary
import uniffi.orbitssh_core.EncryptedPersonalBlob
import uniffi.orbitssh_core.LocalVaultSyncInput
import uniffi.orbitssh_core.MergedCloudVaultOutput
import uniffi.orbitssh_core.ParsedCloudVault

@OptIn(ExperimentalCoroutinesApi::class)
class OrbitCloudSyncEngineTest {
    private val testDispatcher = StandardTestDispatcher()

    private class FakeCloudCoreBridge : OrbitCoreBridge() {
        override suspend fun loadCoreVersion(): String = "0.2.0-test"

        override suspend fun deriveAuthKey(email: String, passwordUtf8: ByteArray): String {
            return "authKey:${email.trim().lowercase()}:${String(passwordUtf8)}"
        }

        override suspend fun decryptPersonalVaultPayload(
            masterPasswordUtf8: ByteArray,
            ivB64: String,
            saltB64: String,
            kdf: String,
            kdfIterations: Int?,
            payloadB64: String,
        ): String {
            val mp = String(masterPasswordUtf8)
            if (mp != "Master#2026") throw IllegalArgumentException("Bad master password")
            return payloadB64
        }

        override suspend fun encryptPersonalVaultPayload(
            masterPasswordUtf8: ByteArray,
            plaintextJson: String,
            kdfIterations: Int?,
        ): EncryptedPersonalBlob {
            return EncryptedPersonalBlob(
                ivB64 = "iv-test",
                saltB64 = "salt-test",
                kdf = "PBKDF2",
                kdfIterations = 600_000u,
                payloadB64 = plaintextJson,
            )
        }

        override suspend fun mergeAndBuildSyncPayload(
            baselinePayloadJson: String?,
            remotePayloadJson: String?,
            remoteSchemaVersion: Int?,
            localSnapshot: LocalVaultSyncInput,
            deviceId: String,
            nowEpochMs: Long,
        ): MergedCloudVaultOutput {
            val remoteHosts = if (remotePayloadJson?.contains("h-desktop") == true) {
                listOf(
                    CloudSyncHost(
                        id = "h-desktop",
                        name = "Desktop K8s",
                        hostname = "10.8.0.1",
                        port = 2222u,
                        username = "ubuntu",
                        groupRaw = "AWS/Tokyo",
                        tags = listOf("k8s"),
                        favorite = true,
                        lastConnectedAt = null,
                        authKeyId = null,
                        authPasswordId = null,
                        inlinePasswordUtf8 = null,
                        jumpHostId = null,
                        keepaliveIntervalSecs = 30u,
                        totpUri = "otpauth://totp/Desktop?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
                    ),
                )
            } else {
                emptyList()
            }
            val combined = remoteHosts + localSnapshot.hosts.filterNot { lh -> remoteHosts.any { it.id == lh.id } }
            return MergedCloudVaultOutput(
                mergedVault = ParsedCloudVault(
                    hosts = combined,
                    keys = emptyList(),
                    passwords = emptyList(),
                    snippets = emptyList(),
                    forwards = localSnapshot.forwards + listOf(
                        CloudSyncForward(
                            id = "f-socks",
                            name = "Desktop SOCKS",
                            forwardType = "dynamic",
                            hostId = "h-desktop",
                            bindHost = "127.0.0.1",
                            localPort = 1080u,
                            remoteHost = "127.0.0.1",
                            remotePort = 1080u,
                        ),
                    ),
                    pins = emptyList(),
                    hasConvergentV2 = remoteSchemaVersion == 2,
                ),
                outgoingPayloadJson = "{\"hosts\":[${combined.joinToString(",") { "\"${it.id}\"" }}]}",
                outputSchemaVersion = remoteSchemaVersion?.toUInt(),
                needsUpload = true,
            )
        }

        override suspend fun parseSyncPayload(payloadJson: String): ParsedCloudVault {
            return ParsedCloudVault(
                hosts = listOf(
                    CloudSyncHost(
                        id = "h-restored-v1",
                        name = "Restored Snapshot Host",
                        hostname = "10.99.0.1",
                        port = 22u,
                        username = "admin",
                        groupRaw = "prod",
                        tags = listOf("restored"),
                        favorite = true,
                        lastConnectedAt = null,
                        authKeyId = null,
                        authPasswordId = null,
                        inlinePasswordUtf8 = null,
                        jumpHostId = null,
                        keepaliveIntervalSecs = 20u,
                        totpUri = null,
                    ),
                ),
                keys = emptyList(),
                passwords = emptyList(),
                snippets = emptyList(),
                forwards = emptyList(),
                pins = emptyList(),
                hasConvergentV2 = true,
            )
        }

        override suspend fun verifyTeamIdentity(
            email: String,
            accountPasswordUtf8: ByteArray,
            publicKeyB64: String,
            encPrivateKeyB64: String,
        ) {
            if (String(accountPasswordUtf8) != "Account#Pass") {
                throw IllegalArgumentException("Bad password")
            }
        }

        override suspend fun decryptTeamHosts(
            email: String,
            accountPasswordUtf8: ByteArray,
            identityPublicKeyB64: String,
            identityEncPrivateKeyB64: String,
            sealedTeamKeyB64: String,
            vaultCiphertextB64: String?,
            vaultVersion: Long,
        ): List<DecryptedTeamHostSummary> {
            return listOf(
                DecryptedTeamHostSummary(
                    id = "th-1",
                    label = "Shared Bastion",
                    address = "172.16.0.10",
                    port = 22u,
                    username = "sre",
                    protocol = "ssh",
                    hasCredential = true,
                ),
            )
        }
    }

    private class FakeOrbitCloudTransport : OrbitCloudTransport {
        var requireMfa = false
        var syncAllowed = true
        var failFirstUploadWith412 = false
        var uploadAttempts = 0
        var downloadAttempts = 0
        var failDuressActivationOffline = false
        var onFirstUploadInFlight: (suspend () -> Unit)? = null
        var remoteFile: OrbitSyncedFile? = OrbitSyncedFile(
            meta = OrbitSyncedFileMeta(
                version = 3,
                updatedAt = 1700000000000L,
                deviceId = "desk-1",
                deviceName = "OrbitSSH (Mac)",
                appVersion = "1.0.0",
                ivB64 = "iv",
                saltB64 = "salt",
                algorithm = "AES-256-GCM",
                kdf = "PBKDF2",
                kdfIterations = 600_000,
                syncSchemaVersion = 2,
            ),
            payloadB64 = "{\"hosts\":[\"h-desktop\"]}",
        )

        override suspend fun login(email: String, authKeyB64: String, deviceName: String): OrbitLoginOutcome {
            if (!authKeyB64.endsWith(":Account#Pass")) {
                throw OrbitCloudException(OrbitCloudErrorCode.INVALID_CREDENTIALS, "401")
            }
            return if (requireMfa) {
                OrbitLoginOutcome.MfaChallenge("chal-123", listOf("totp", "yubiotp"))
            } else {
                OrbitLoginOutcome.Authenticated(
                    token = "tok-live",
                    userId = "11111111-2222-3333-4444-555555555555",
                    email = email,
                )
            }
        }

        override suspend fun verifyTotp(challenge: String, code: String): OrbitLoginOutcome.Authenticated {
            if (challenge != "chal-123" || code != "654321") {
                throw OrbitCloudException(OrbitCloudErrorCode.MFA_INVALID, "Bad TOTP")
            }
            return OrbitLoginOutcome.Authenticated(
                token = "tok-mfa-ok",
                userId = "11111111-2222-3333-4444-555555555555",
                email = "ops@orbitssh.com",
            )
        }

        override suspend fun verifyYubiOtp(challenge: String, otp: String): OrbitLoginOutcome.Authenticated {
            throw UnsupportedOperationException()
        }

        override suspend fun logout(token: String) = Unit

        override suspend fun fetchMe(token: String): OrbitMeInfo {
            return OrbitMeInfo(
                userId = "11111111-2222-3333-4444-555555555555",
                email = "ops@orbitssh.com",
                syncAllowed = syncAllowed,
            )
        }

        override suspend fun downloadPersonalVault(token: String, knownEtag: String?): RemotePersonalVaultResponse {
            downloadAttempts++
            val file = remoteFile ?: return RemotePersonalVaultResponse.Empty
            return RemotePersonalVaultResponse.Present(
                etag = "\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\"",
                syncedFile = file,
            )
        }

        override suspend fun uploadPersonalVault(
            token: String,
            deviceHeader: String,
            syncedFile: OrbitSyncedFile,
            expectedEtag: String?,
        ): String {
            uploadAttempts++
            if (uploadAttempts == 1) {
                onFirstUploadInFlight?.invoke()
            }
            if (failFirstUploadWith412 && uploadAttempts == 1) {
                throw OrbitCloudException(OrbitCloudErrorCode.CONFLICT_PRECONDITION, "412")
            }
            remoteFile = syncedFile
            return "\"99999999-8888-7777-6666-555555555555\""
        }

        override suspend fun listTeams(token: String): List<OrbitTeamSummary> {
            return listOf(
                OrbitTeamSummary(
                    id = "t-0123456789abcdef0123456789abcdef",
                    name = "Platform SRE",
                    role = "admin",
                ),
            )
        }

        override suspend fun fetchIdentity(token: String): OrbitRemoteTeamIdentity {
            return OrbitRemoteTeamIdentity("pub-b64", "enc-priv-b64")
        }

        override suspend fun putIdentity(token: String, publicKeyB64: String, encPrivateKeyB64: String) = Unit

        override suspend fun fetchTeamKeys(token: String, teamId: String): OrbitTeamKeysEnvelope {
            return OrbitTeamKeysEnvelope("admin", "sealed-team", "sealed-cred")
        }

        override suspend fun fetchTeamVault(token: String, teamId: String): OrbitTeamVaultSnapshot {
            return OrbitTeamVaultSnapshot(1L, 1700000000000L, "cipher-b64")
        }

        var activatedTicket: String? = null
        private val issuedTicket = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ABCDE" // 43 chars

        override suspend fun listBackupVersions(token: String): List<CloudBackupVersionItem> {
            return listOf(
                CloudBackupVersionItem(
                    revision = "99999999-8888-7777-6666-555555555555",
                    version = 4,
                    sizeBytes = 2048L,
                    current = true,
                    updatedBy = "Android 12345678",
                    updatedAtEpochMs = 1700000005000L,
                ),
                CloudBackupVersionItem(
                    revision = "11111111-2222-3333-4444-666666666666",
                    version = 1,
                    sizeBytes = 1024L,
                    current = false,
                    updatedBy = "Mac deadbeef",
                    updatedAtEpochMs = 1700000001000L,
                ),
            )
        }

        override suspend fun downloadBackupVersion(token: String, revision: String): OrbitSyncedFile {
            return OrbitSyncedFile(
                meta = OrbitSyncedFileMeta(
                    version = 1,
                    updatedAt = 1700000001000L,
                    deviceId = "mac-1",
                    deviceName = "OrbitSSH (Mac)",
                    appVersion = "1.0.0",
                    ivB64 = "iv-v1",
                    saltB64 = "salt-v1",
                    algorithm = "AES-256-GCM",
                    kdf = "PBKDF2",
                    kdfIterations = 600_000,
                    syncSchemaVersion = 2,
                ),
                payloadB64 = "{\"snapshot\":\"v1\"}",
            )
        }

        override suspend fun prepareDuressProtection(
            token: String,
            protectionDeviceId48Hex: String,
            action: DuressCloudAction,
        ): String? {
            assertEquals(48, protectionDeviceId48Hex.length)
            return if (action == DuressCloudAction.NONE) null else issuedTicket
        }

        override suspend fun activateDuressProtection(ticket: String): Boolean {
            if (failDuressActivationOffline) return false
            activatedTicket = ticket
            return ticket == issuedTicket
        }
    }

    private val errors = CloudErrorMessages(
        invalidCredentials = "ERR_CRED",
        invalidMfa = "ERR_MFA",
        sessionExpired = "ERR_EXP",
        syncNotEnabled = "ERR_NOT_ENABLED",
        badMasterPassword = "ERR_MASTER",
        conflict = "ERR_CONFLICT",
        rateLimited = "ERR_RATE",
        duressProtectionPending = "ERR_DURESS_PENDING",
    )

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun miniJsonAndSyncedFileEnvelopeRoundTripCleanly() {
        val sf = OrbitSyncedFile(
            meta = OrbitSyncedFileMeta(
                version = 7,
                updatedAt = 1712345678900L,
                deviceId = "dev-uuid",
                deviceName = "OrbitSSH (Android)",
                appVersion = "0.2.0",
                ivB64 = "aXY=",
                saltB64 = "c2FsdA==",
                algorithm = "AES-256-GCM",
                kdf = "PBKDF2",
                kdfIterations = 600_000,
                syncSchemaVersion = 2,
            ),
            payloadB64 = "cGF5bG9hZA==",
        )
        val json = sf.toJsonString()
        val parsed = OrbitSyncedFile.fromJsonString(json)
        assertEquals(sf, parsed)
    }

    @Test
    fun handlesMfaLoginThreeWaySyncWith412RetryTeamUnlockAndDuressWipe() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val repo = NoOpSessionRepository()
        val transport = FakeOrbitCloudTransport().apply {
            requireMfa = true
            failFirstUploadWith412 = true
        }
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = repo,
            coreBridge = FakeCloudCoreBridge(),
            cloudTransport = transport,
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        // Local host created prior to cloud sign-in
        vm.saveHost(HostProfile("h-local", "Mobile Edge", "192.168.10.5", 22, "root", HostGroup.EDGE))
        advanceUntilIdle()

        // 1. Sign in triggers TOTP MFA challenge
        vm.signInOrbitCloud("Ops@OrbitSSH.com ", "Account#Pass", "SIGNED_IN", errors)
        advanceUntilIdle()
        assertNull(vm.state.value.cloudAccount)
        assertNotNull(vm.state.value.cloudMfaChallenge)

        // 2. Complete TOTP verification
        vm.verifyOrbitCloudMfa("654321", useYubiOtp = false, signedInToast = "SIGNED_IN", errors = errors)
        advanceUntilIdle()
        assertNull(vm.state.value.cloudMfaChallenge)
        assertEquals("ops@orbitssh.com", vm.state.value.cloudAccount?.email)

        // 3. Sync personal vault (automatically retries once on 412 conflict & merges Desktop + Mobile hosts!)
        vm.syncOrbitCloudNow(
            masterPasswordInput = "Master#2026",
            rememberMasterPassword = true,
            doneMessageFmt = { h, k -> "SYNCED:$h:$k" },
            errors = errors,
        )
        advanceUntilIdle()

        assertEquals(2, transport.uploadAttempts)
        assertEquals("SYNCED:2:0", vm.state.value.bannerMessage)
        assertEquals(2, vm.state.value.hosts.size)
        val importedDesktop = vm.state.value.hosts.first { it.id == "h-desktop" }
        assertEquals("AWS/Tokyo", importedDesktop.effectiveGroupRaw)
        assertEquals(30, importedDesktop.keepaliveIntervalSecs)
        assertTrue(importedDesktop.hasTotp)
        assertEquals(PortForwardType.DYNAMIC, vm.state.value.forwards.single().type)
        assertEquals(4, vm.state.value.cloudAccount?.lastSyncedVersion)
        assertTrue(vm.state.value.hasSavedCloudMasterPassword)

        // 4. Load cloud version history and restore historical revision v1
        vm.loadCloudVersionHistory(errors)
        advanceUntilIdle()
        assertEquals(2, vm.state.value.cloudHistoryVersions.size)

        vm.restoreCloudVersion(
            revision = "11111111-2222-3333-4444-666666666666",
            masterPasswordInput = null,
            restoredFmt = { v -> "RESTORED:v$v" },
            errors = errors,
        )
        advanceUntilIdle()
        assertEquals("RESTORED:v5", vm.state.value.bannerMessage)
        assertEquals(listOf("h-restored-v1"), vm.state.value.hosts.map { it.id })

        // 5. Pre-issue Duress Cloud Protection ticket & verify entering duress workspace activates it
        vm.configureDuressCloudProtection(DuressCloudAction.HIDE_72H, "DURESS_PROTECTED", errors)
        advanceUntilIdle()
        assertEquals(DuressCloudAction.HIDE_72H, vm.state.value.duressCloudAction)
        assertTrue(vm.state.value.hasDuressCloudTicket)

        // 6. Load Team shared hosts & verify duress unlock wipes unlocked team state AND fires protection ticket
        vm.unlockOrbitTeams("Account#Pass", { t, h -> "TEAMS:$t:$h" }, "EMPTY", errors)
        advanceUntilIdle()
        assertEquals(1, vm.state.value.teamSharedHosts.size)
        assertEquals("Shared Bastion", vm.state.value.visibleTeamHosts.single().name)

        vm.enterDuressWorkspace()
        advanceUntilIdle()
        assertTrue("Duress workspace must hide all team shared hosts", vm.state.value.visibleTeamHosts.isEmpty())
        assertEquals("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ABCDE", transport.activatedTicket)
        assertNull("Consumed duress ticket must be wiped after 204 activation", store.readDuressCloudTicketUtf8())
    }

    @Test
    fun reportsNeutralNonCommercialStatusWhenCloudSyncIsNotEnabledOnAccount() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val transport = FakeOrbitCloudTransport().apply {
            syncAllowed = false
        }
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = NoOpSessionRepository(),
            coreBridge = FakeCloudCoreBridge(),
            cloudTransport = transport,
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        vm.signInOrbitCloud("free@orbitssh.com", "Account#Pass", "SIGNED_IN", errors)
        advanceUntilIdle()
        assertEquals(false, vm.state.value.cloudAccount?.syncAllowed)

        vm.syncOrbitCloudNow("Master#2026", false, { h, k -> "$h:$k" }, errors)
        advanceUntilIdle()
        assertEquals("ERR_NOT_ENABLED", vm.state.value.bannerMessage)
        assertEquals(0, transport.uploadAttempts)
    }

    @Test
    fun duressIsolationPurgesMemoryBlocksAllCloudSyncAndEnforcesOfflinePendingBarrier() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val transport = FakeOrbitCloudTransport().apply {
            failDuressActivationOffline = true // Simulate offline airplane mode during duress unlock!
        }
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = NoOpSessionRepository(),
            coreBridge = FakeCloudCoreBridge(),
            cloudTransport = transport,
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        vm.saveHost(HostProfile("h-secret", "Prod Core DB", "10.0.0.99", 22, "postgres", HostGroup.DATABASE))
        vm.signInOrbitCloud("ops@orbitssh.com", "Account#Pass", "SIGNED_IN", errors)
        advanceUntilIdle()
        vm.syncOrbitCloudNow("Master#2026", rememberMasterPassword = true, doneMessageFmt = { h, k -> "SYNC:$h:$k" }, errors = errors)
        advanceUntilIdle()
        vm.configureDuressCloudProtection(DuressCloudAction.PURGE, "PROTECTED", errors)
        advanceUntilIdle()

        val uploadsBeforeDuress = transport.uploadAttempts
        val downloadsBeforeDuress = transport.downloadAttempts

        // Enter Duress Workspace while device is offline
        vm.clearBanner()
        vm.enterDuressWorkspace()
        advanceUntilIdle()

        // 1. Real vault state MUST be purged from OrbitUiState memory (not just hidden in UI!)
        assertTrue(vm.state.value.alternateWorkspaceActive)
        assertTrue("Real hosts must be wiped from state memory", vm.state.value.hosts.isEmpty())
        assertNull("Real cloudAccount must be wiped from state memory", vm.state.value.cloudAccount)
        assertEquals(false, vm.state.value.hasSavedCloudMasterPassword)

        // 2. Attempting to trigger cloud sync (e.g. via quick badge or programmatic call) MUST be blocked at business layer!
        vm.syncOrbitCloudNow(null, false, { h, k -> "LEAKED:$h:$k" }, errors)
        advanceUntilIdle()
        assertNull("Duress mode must never leak host/key sync counts", vm.state.value.bannerMessage)
        assertEquals(uploadsBeforeDuress, transport.uploadAttempts)
        assertEquals(downloadsBeforeDuress, transport.downloadAttempts)

        // 3. Adding a decoy host in duress mode must NEVER touch primary storage
        vm.saveHost(HostProfile("h-decoy", "Decoy Dev Box", "192.168.1.50", 22, "guest"))
        advanceUntilIdle()
        val primarySnap = store.loadSnapshot()
        assertTrue("Decoy host must never be written to primary storage", primarySnap.hosts.none { it.id == "h-decoy" })
        assertTrue("Primary secret host must remain intact in primary storage", primarySnap.hosts.any { it.id == "h-secret" })
        assertTrue("Pending offline duress protection barrier must be persisted", store.isDuressCloudTicketPendingActivation())

        // 4. Exit duress and unlock primary while STILL offline -> sync must be blocked by pending duress barrier!
        vm.lockWorkspace()
        vm.unlockWithPrimary()
        advanceUntilIdle()
        assertEquals(2, vm.state.value.hosts.size) // h-desktop + h-secret restored

        vm.syncOrbitCloudNow(null, false, { h, k -> "SYNC:$h:$k" }, errors)
        advanceUntilIdle()
        assertEquals("ERR_DURESS_PENDING", vm.state.value.bannerMessage)

        // 5. Network comes back online -> sync flushes pending duress ticket (204) first and then proceeds!
        transport.failDuressActivationOffline = false
        vm.syncOrbitCloudNow(null, false, { h, k -> "SYNC:$h:$k" }, errors)
        advanceUntilIdle()
        assertEquals("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ABCDE", transport.activatedTicket)
        assertEquals("SYNC:2:0", vm.state.value.bannerMessage)
    }

    @Test
    fun concurrentLocalHostEditDuringNetworkUploadIsNeverOverwrittenByStaleSyncSnapshot() = runTest(testDispatcher) {
        val store = InMemoryVaultStorage()
        val transport = FakeOrbitCloudTransport()
        val vm = OrbitViewModel(
            storage = store,
            sessionRepo = NoOpSessionRepository(),
            coreBridge = FakeCloudCoreBridge(),
            cloudTransport = transport,
            ioDispatcher = testDispatcher,
        )
        advanceUntilIdle()

        vm.saveHost(HostProfile("h-initial", "Initial Host", "10.1.0.1", 22, "root"))
        vm.signInOrbitCloud("ops@orbitssh.com", "Account#Pass", "SIGNED_IN", errors)
        advanceUntilIdle()

        // Inject a concurrent local host creation WHILE the first cloud upload PUT is in flight!
        transport.onFirstUploadInFlight = {
            store.upsertHost(HostProfile("h-mid-sync", "Created Mid-Sync", "10.1.0.99", 2222, "sre"))
        }

        vm.syncOrbitCloudNow("Master#2026", rememberMasterPassword = true, doneMessageFmt = { h, k -> "SYNCED:$h:$k" }, errors = errors)
        advanceUntilIdle()

        // CAS detected the concurrent local write during upload #1, refused to clobber `h-mid-sync`,
        // and automatically re-merged & uploaded #2 containing all 3 hosts (`h-desktop`, `h-initial`, `h-mid-sync`)!
        assertEquals(2, transport.uploadAttempts)
        val finalHostIds = store.loadSnapshot().hosts.map { it.id }.toSet()
        assertEquals(setOf("h-desktop", "h-initial", "h-mid-sync"), finalHostIds)
        assertEquals("SYNCED:3:0", vm.state.value.bannerMessage)
    }
}
