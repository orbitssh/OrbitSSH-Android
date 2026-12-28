package com.orbitssh.mobile.cloud

import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.bridge.SshCredential
import com.orbitssh.core.model.CloudBackupVersionItem
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.KnownHostPin
import com.orbitssh.core.model.OrbitCloudAccountState
import com.orbitssh.core.model.OrbitTeamSummary
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.TeamSharedHost
import com.orbitssh.core.storage.NewSyncedKeyRecord
import com.orbitssh.core.storage.NewSyncedPasswordRecord
import com.orbitssh.core.storage.VaultStorage
import com.orbitssh.mobile.ui.OrbitViewModel
import kotlinx.coroutines.currentCoroutineContext
import com.orbitssh.core.storage.WorkspaceAccess
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import uniffi.orbitssh_core.CloudSyncForward
import uniffi.orbitssh_core.CloudSyncHost
import uniffi.orbitssh_core.CloudSyncKey
import uniffi.orbitssh_core.CloudSyncPassword
import uniffi.orbitssh_core.CloudSyncPin
import uniffi.orbitssh_core.CloudSyncSnippet
import uniffi.orbitssh_core.LocalVaultSyncInput
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class SyncCycleSummary(
    val updatedAccount: OrbitCloudAccountState,
    val uploadedChanges: Boolean,
    val hostCount: Int,
    val keyCount: Int,
)

data class TeamUnlockSummary(
    val teams: List<OrbitTeamSummary>,
    val sharedHosts: List<TeamSharedHost>,
)

private data class CachedEncryptedTeamBundle(
    val email: String,
    val identityPublicKeyB64: String,
    val identityEncPrivateKeyB64: String,
    val role: String,
    val sealedTeamKeyB64: String,
    val sealedCredKeyB64: String?,
    val vaultCiphertextB64: String,
)

/**
 * Coordinates zero-knowledge Orbit Cloud authentication, E2EE Personal Vault 3-way sync
 * (v1 & Convergent Sync v2), and Orbit Team X25519 shared host discovery/ephemeral connection.
 *
 * Strictly zero commercial/billing/upgrade prompts or links.
 */
class OrbitCloudSyncEngine(
    private val storage: VaultStorage,
    private val coreBridge: OrbitCoreBridge,
    private val transport: OrbitCloudTransport = HttpsOrbitCloudTransport(),
    private val appVersion: String = "0.2.0",
    private val clockEpochMs: () -> Long = { System.currentTimeMillis() },
    private val workspace: WorkspaceAccess? = null,
    private val browserResume: BrowserResume = BrowserResume(),
    private val approveLogin: suspend (CloudLoginChallenge) -> Unit = {
        throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Interactive verification required")
    },
) {
    private val syncMutex = Mutex()
    private val cachedTeamEnvelopes = ConcurrentHashMap<String, CachedEncryptedTeamBundle>()

    sealed interface SignInResult {
        data class SignedIn(val account: OrbitCloudAccountState) : SignInResult
        data class MfaRequired(
            val email: String,
            val challenge: String,
            val methods: List<String>,
        ) : SignInResult
    }

    private suspend fun <T> primary(block: () -> T): T {
        val ctx = currentCoroutineContext()
        ctx.ensureActive()
        return if (workspace != null) workspace.commit(ctx, block) else {
            check(storage is com.orbitssh.core.storage.InMemoryVaultStorage) { "Primary workspace lease required" }
            block()
        }
    }

    // Recheck at each asynchronous boundary: a previously started operation cannot read the
    // next snapshot, contact another endpoint or start another native operation after relock.
    private suspend inline fun <T> primaryCall(block: () -> T): T {
        primary {}
        return block()
    }

    private suspend fun checkedLogin(email: String, authKey: String, deviceName: String): OrbitLoginOutcome {
        val purpose = if (deviceName == "OrbitSSH Team identity") "team" else "account"
        val existing = browserResume.take(email, purpose)
        return withLoginVerification(
            initial = { if (existing != null) throw LoginVerificationRequired(existing); primaryCall { transport.login(email, authKey, deviceName) } },
            verify = { challenge ->
                browserResume.waiting(email, purpose, challenge)
                try { approveLogin(challenge) } finally { browserResume.finish(challenge) }
            },
            resume = { primary {}; primaryCall { transport.loginWithVerification(email, authKey, deviceName, it) } },
        )
    }

    suspend fun signIn(emailInput: String, passwordChars: CharArray): SignInResult {
        primary {}
        val normEmail = emailInput.trim().lowercase()
        val pwBytes = OrbitViewModel.charsToUtf8Bytes(passwordChars)
        // The browser round trip may take minutes. Drop raw password buffers as soon as
        // the account authentication key has been derived.
        val authKeyB64 = try { primaryCall { coreBridge.deriveAuthKey(normEmail, pwBytes) } } finally {
            pwBytes.fill(0)
            passwordChars.fill('\u0000')
        }
        val deviceId = primaryCall { storage.getOrCreateDeviceId() }
        val deviceName = "OrbitSSH · Android (${deviceId.take(8)})"
        return when (val outcome = checkedLogin(normEmail, authKeyB64, deviceName)) {
            is OrbitLoginOutcome.MfaChallenge -> SignInResult.MfaRequired(
                email = normEmail,
                challenge = outcome.challenge,
                methods = outcome.methods,
            )
            is OrbitLoginOutcome.Authenticated -> {
                SignInResult.SignedIn(persistAuthenticatedSession(outcome, deviceId))
            }
        }
    }

    suspend fun verifyMfa(
        challenge: String,
        code: String,
        useYubiOtp: Boolean,
    ): OrbitCloudAccountState {
        primary {}
        val deviceId = primaryCall { storage.getOrCreateDeviceId() }
        val auth = if (useYubiOtp) {
            primaryCall { transport.verifyYubiOtp(challenge, code) }
        } else {
            primaryCall { transport.verifyTotp(challenge, code) }
        }
        return persistAuthenticatedSession(auth, deviceId)
    }

    suspend fun signOut() {
        primary {}
        cachedTeamEnvelopes.clear()
        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
        try {
            if (tokenBytes != null) {
                val token = String(tokenBytes, StandardCharsets.UTF_8)
                primaryCall { transport.logout(token) }
            }
        } finally {
            tokenBytes?.fill(0)
            primaryCall { storage.clearCloudSession() }
        }
    }

    fun clearUnlockedTeams() {
        cachedTeamEnvelopes.clear()
    }

    suspend fun fetchBackupVersions(): List<CloudBackupVersionItem> {
        primary {}
        val snap = primaryCall { storage.loadSnapshot() }
        if (snap.cloudAccount == null) {
            throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Not signed in to Orbit Cloud")
        }
        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud session token missing")
        try {
            val token = String(tokenBytes, StandardCharsets.UTF_8)
            return primaryCall { transport.listBackupVersions(token) }
        } finally {
            tokenBytes.fill(0)
        }
    }

    suspend fun restoreBackupVersion(
        revision: String,
        masterPasswordChars: CharArray?,
    ): SyncCycleSummary = syncMutex.withLock {
        primary {}
        val snap = primaryCall { storage.loadSnapshot() }
        val account = snap.cloudAccount
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Not signed in to Orbit Cloud")
        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud session token missing")
        val masterBytes: ByteArray = if (masterPasswordChars != null && masterPasswordChars.isNotEmpty()) {
            OrbitViewModel.charsToUtf8Bytes(masterPasswordChars)
        } else {
            primaryCall { storage.readCloudMasterPasswordUtf8() }
                ?: run {
                    tokenBytes.fill(0)
                    throw OrbitCloudException(OrbitCloudErrorCode.DECRYPT_FAILED, "Master password required")
                }
        }

        try {
            val token = String(tokenBytes, StandardCharsets.UTF_8)
            val historicalFile = primaryCall { transport.downloadBackupVersion(token, revision) }
            val historicalJson = try {
                primaryCall { coreBridge.decryptPersonalVaultPayload(
                    masterPasswordUtf8 = masterBytes,
                    ivB64 = historicalFile.meta.ivB64,
                    saltB64 = historicalFile.meta.saltB64,
                    kdf = historicalFile.meta.kdf,
                    kdfIterations = historicalFile.meta.kdfIterations,
                    payloadB64 = historicalFile.payloadB64,
                ) }
            } catch (_: Throwable) {
                throw OrbitCloudException(
                    OrbitCloudErrorCode.DECRYPT_FAILED,
                    "Incorrect vault master password",
                )
            }

            val parsed = primaryCall { coreBridge.parseSyncPayload(historicalJson) }
            try {
                val headState = primaryCall { transport.downloadPersonalVault(token, null) }
                val (currentEtag, currentVersion) = when (headState) {
                    is RemotePersonalVaultResponse.Empty -> null to 0
                    is RemotePersonalVaultResponse.NotModified -> headState.etag to (account.lastSyncedVersion ?: 1)
                    is RemotePersonalVaultResponse.Present -> headState.etag to headState.syncedFile.meta.version
                }
                val now = clockEpochMs()
                val nextVersion = maxOf(currentVersion, historicalFile.meta.version) + 1
                val encryptedBlob = primaryCall { coreBridge.encryptPersonalVaultPayload(
                    masterPasswordUtf8 = masterBytes,
                    plaintextJson = historicalJson,
                ) }
                val outgoingFile = OrbitSyncedFile(
                    meta = OrbitSyncedFileMeta(
                        version = nextVersion,
                        updatedAt = now,
                        deviceId = account.deviceId,
                        deviceName = "OrbitSSH (Android)",
                        appVersion = appVersion,
                        ivB64 = encryptedBlob.ivB64,
                        saltB64 = encryptedBlob.saltB64,
                        algorithm = "AES-256-GCM",
                        kdf = encryptedBlob.kdf,
                        kdfIterations = encryptedBlob.kdfIterations.toInt(),
                        syncSchemaVersion = if (parsed.hasConvergentV2) 2 else historicalFile.meta.syncSchemaVersion,
                    ),
                    payloadB64 = encryptedBlob.payloadB64,
                )
                val newEtag = primaryCall { transport.uploadPersonalVault(
                    token = token,
                    deviceHeader = "Android ${account.deviceId.take(8)}",
                    syncedFile = outgoingFile,
                    expectedEtag = currentEtag,
                ) }
                val updatedAccount = account.copy(
                    lastSyncedAtEpochMs = now,
                    lastSyncedEtag = newEtag,
                    lastSyncedVersion = nextVersion,
                )
                persistMergedCloudVault(
                    parsed = parsed,
                    updatedAccount = updatedAccount,
                    newBaselineJson = historicalJson,
                )
                return SyncCycleSummary(
                    updatedAccount = updatedAccount,
                    uploadedChanges = true,
                    hostCount = parsed.hosts.size,
                    keyCount = parsed.keys.size,
                )
            } finally {
                parsed.keys.forEach { it.privateKeyUtf8.fill(0) }
                parsed.passwords.forEach { it.passwordUtf8.fill(0) }
                parsed.hosts.forEach { it.inlinePasswordUtf8?.fill(0) }
            }
        } finally {
            tokenBytes.fill(0)
            masterBytes.fill(0)
        }
    }

    suspend fun configureDuressCloudProtection(action: DuressCloudAction) {
        primary {}
        val snap = primaryCall { storage.loadSnapshot() }
        if (snap.cloudAccount == null) {
            throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Sign in to Orbit Cloud first")
        }
        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud session token missing")
        var ticketBytes: ByteArray? = null
        try {
            val token = String(tokenBytes, StandardCharsets.UTF_8)
            val rawDeviceId = primaryCall { storage.getOrCreateDeviceId() }
            val protectionDeviceId = deriveProtectionDeviceId48Hex(rawDeviceId)
            val ticket = primaryCall { transport.prepareDuressProtection(
                token = token,
                protectionDeviceId48Hex = protectionDeviceId,
                action = action,
            ) }
            ticketBytes = ticket?.toByteArray(StandardCharsets.UTF_8)
            primaryCall { storage.saveDuressCloudProtection(action, ticketBytes) }
        } finally {
            tokenBytes.fill(0)
            ticketBytes?.fill(0)
        }
    }

    suspend fun activateDuressProtectionIfConfigured(): Boolean {
        workspace?.duressTicket(currentCoroutineContext()) {}
        val ticketBytes = storage.readDuressCloudTicketUtf8() ?: return false
        return try {
            val ticket = String(ticketBytes, StandardCharsets.UTF_8)
            val activated = runCatching { transport.activateDuressProtection(ticket) }.getOrDefault(false)
            if (activated) {
                storage.clearDuressCloudTicket()
            }
            activated
        } finally {
            ticketBytes.fill(0)
        }
    }

    private fun deriveProtectionDeviceId48Hex(deviceId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("orbit-duress-protection:$deviceId".toByteArray(StandardCharsets.UTF_8))
        val sb = StringBuilder(64)
        for (b in digest) {
            sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xFF))
        }
        return sb.substring(0, 48)
    }

    suspend fun syncPersonalVault(
        masterPasswordChars: CharArray?,
        rememberMasterPassword: Boolean,
    ): SyncCycleSummary = syncMutex.withLock {
        primary {}
        val snap = primaryCall { storage.loadSnapshot() }
        val currentAccount = snap.cloudAccount
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Not signed in to Orbit Cloud")

        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud session token missing")

        val masterBytes: ByteArray = if (masterPasswordChars != null && masterPasswordChars.isNotEmpty()) {
            OrbitViewModel.charsToUtf8Bytes(masterPasswordChars)
        } else {
            primaryCall { storage.readCloudMasterPasswordUtf8() }
                ?: run {
                    tokenBytes.fill(0)
                    throw OrbitCloudException(OrbitCloudErrorCode.DECRYPT_FAILED, "Master password required")
                }
        }

        try {
            val token = String(tokenBytes, StandardCharsets.UTF_8)
            val me = primaryCall { transport.fetchMe(token) }
            val refreshedAccount = currentAccount.copy(
                userId = me.userId,
                email = me.email,
                syncAllowed = me.syncAllowed,
            )
            primaryCall { storage.updateCloudAccountMetadata(refreshedAccount) }

            if (!me.syncAllowed) {
                throw OrbitCloudException(
                    OrbitCloudErrorCode.SYNC_NOT_ENABLED,
                    "Cloud sync permission is not enabled for this account",
                )
            }

            if (rememberMasterPassword && masterPasswordChars != null && masterPasswordChars.isNotEmpty()) {
                primaryCall { storage.saveCloudMasterPassword(masterBytes) }
            }

            return executeThreeWaySyncWithRetry(
                token = token,
                account = refreshedAccount,
                masterPasswordUtf8 = masterBytes,
                maxConflictRetries = 1,
            )
        } finally {
            tokenBytes.fill(0)
            masterBytes.fill(0)
        }
    }

    private suspend fun executeThreeWaySyncWithRetry(
        token: String,
        account: OrbitCloudAccountState,
        masterPasswordUtf8: ByteArray,
        maxConflictRetries: Int,
    ): SyncCycleSummary {
        var attempt = 0
        while (true) {
            val baselineBytes = primaryCall { storage.readCloudBaselineJsonUtf8() }
            val baselineJson = baselineBytes?.let { String(it, StandardCharsets.UTF_8) }
            baselineBytes?.fill(0)

            // Only pass knownEtag if we already have an established local baseline
            val knownEtag = if (baselineJson != null) account.lastSyncedEtag else null
            val remoteResp = primaryCall { transport.downloadPersonalVault(token, knownEtag) }

            val remoteEtag: String?
            val remoteVersion: Int
            val remoteSchemaVersion: Int?
            val remotePayloadJson: String?

            when (remoteResp) {
                is RemotePersonalVaultResponse.Empty -> {
                    remoteEtag = null
                    remoteVersion = 0
                    remoteSchemaVersion = null
                    remotePayloadJson = null
                }
                is RemotePersonalVaultResponse.NotModified -> {
                    remoteEtag = remoteResp.etag
                    remoteVersion = account.lastSyncedVersion ?: 1
                    remotePayloadJson = baselineJson
                    remoteSchemaVersion = if (baselineJson?.contains("\"convergentSync\"") == true) 2 else null
                }
                is RemotePersonalVaultResponse.Present -> {
                    remoteEtag = remoteResp.etag
                    remoteVersion = remoteResp.syncedFile.meta.version
                    remoteSchemaVersion = remoteResp.syncedFile.meta.syncSchemaVersion
                    remotePayloadJson = try {
                        primaryCall { coreBridge.decryptPersonalVaultPayload(
                            masterPasswordUtf8 = masterPasswordUtf8,
                            ivB64 = remoteResp.syncedFile.meta.ivB64,
                            saltB64 = remoteResp.syncedFile.meta.saltB64,
                            kdf = remoteResp.syncedFile.meta.kdf,
                            kdfIterations = remoteResp.syncedFile.meta.kdfIterations,
                            payloadB64 = remoteResp.syncedFile.payloadB64,
                        ) }
                    } catch (_: Throwable) {
                        throw OrbitCloudException(
                            OrbitCloudErrorCode.DECRYPT_FAILED,
                            "Incorrect vault master password",
                        )
                    }
                }
            }

            val localInput = collectLocalVaultSyncInput()
            val now = clockEpochMs()
            val mergedOutput = try {
                primaryCall { coreBridge.mergeAndBuildSyncPayload(
                    baselinePayloadJson = baselineJson,
                    remotePayloadJson = remotePayloadJson,
                    remoteSchemaVersion = remoteSchemaVersion,
                    localSnapshot = localInput,
                    deviceId = account.deviceId,
                    nowEpochMs = now,
                ) }
            } finally {
                zeroizeLocalVaultInput(localInput)
            }

            try {
                var finalEtag = remoteEtag
                var finalVersion = remoteVersion
                var didUpload = false

                if (mergedOutput.needsUpload) {
                    val encryptedBlob = primaryCall { coreBridge.encryptPersonalVaultPayload(
                        masterPasswordUtf8 = masterPasswordUtf8,
                        plaintextJson = mergedOutput.outgoingPayloadJson,
                    ) }
                    val nextVersion = remoteVersion + 1
                    val syncedFile = OrbitSyncedFile(
                        meta = OrbitSyncedFileMeta(
                            version = nextVersion,
                            updatedAt = now,
                            deviceId = account.deviceId,
                            deviceName = "OrbitSSH (Android)",
                            appVersion = appVersion,
                            ivB64 = encryptedBlob.ivB64,
                            saltB64 = encryptedBlob.saltB64,
                            algorithm = "AES-256-GCM",
                            kdf = encryptedBlob.kdf,
                            kdfIterations = encryptedBlob.kdfIterations.toInt(),
                            syncSchemaVersion = mergedOutput.outputSchemaVersion?.toInt(),
                        ),
                        payloadB64 = encryptedBlob.payloadB64,
                    )
                    val deviceHeader = "Android ${account.deviceId.take(8)}"
                    try {
                        finalEtag = primaryCall { transport.uploadPersonalVault(
                            token = token,
                            deviceHeader = deviceHeader,
                            syncedFile = syncedFile,
                            expectedEtag = remoteEtag,
                        ) }
                        finalVersion = nextVersion
                        didUpload = true
                    } catch (conflict: OrbitCloudException) {
                        if (conflict.code == OrbitCloudErrorCode.CONFLICT_PRECONDITION && attempt < maxConflictRetries) {
                            attempt++
                            continue
                        }
                        throw conflict
                    }
                }

                val updatedAccount = account.copy(
                    lastSyncedAtEpochMs = now,
                    lastSyncedEtag = finalEtag,
                    lastSyncedVersion = finalVersion,
                )

                persistMergedCloudVault(
                    parsed = mergedOutput.mergedVault,
                    updatedAccount = updatedAccount,
                    newBaselineJson = mergedOutput.outgoingPayloadJson,
                )

                return SyncCycleSummary(
                    updatedAccount = updatedAccount,
                    uploadedChanges = didUpload,
                    hostCount = mergedOutput.mergedVault.hosts.size,
                    keyCount = mergedOutput.mergedVault.keys.size,
                )
            } finally {
                mergedOutput.mergedVault.keys.forEach { it.privateKeyUtf8.fill(0) }
                mergedOutput.mergedVault.passwords.forEach { it.passwordUtf8.fill(0) }
                mergedOutput.mergedVault.hosts.forEach { it.inlinePasswordUtf8?.fill(0) }
            }
        }
    }

    suspend fun unlockAndLoadTeams(accountPasswordChars: CharArray): TeamUnlockSummary {
        primary {}
        val snap = primaryCall { storage.loadSnapshot() }
        val account = snap.cloudAccount
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Not signed in to Orbit Cloud")
        val tokenBytes = primaryCall { storage.readCloudBearerTokenUtf8() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud session token missing")
        val pwBytes = OrbitViewModel.charsToUtf8Bytes(accountPasswordChars)

        try {
            val token = String(tokenBytes, StandardCharsets.UTF_8)
            val teams = primaryCall { transport.listTeams(token) }
            if (teams.isEmpty()) {
                primary { cachedTeamEnvelopes.clear() }
                return TeamUnlockSummary(teams = emptyList(), sharedHosts = emptyList())
            }

            val remoteId = primaryCall { transport.fetchIdentity(token) }
            val pubKeyB64: String
            val encPrivKeyB64: String

            if (!remoteId.publicKeyB64.isNullOrBlank() && !remoteId.encPrivateKeyB64.isNullOrBlank()) {
                try {
                    primaryCall { coreBridge.verifyTeamIdentity(
                        email = account.email,
                        accountPasswordUtf8 = pwBytes,
                        publicKeyB64 = remoteId.publicKeyB64,
                        encPrivateKeyB64 = remoteId.encPrivateKeyB64,
                    ) }
                } catch (_: Throwable) {
                    throw OrbitCloudException(OrbitCloudErrorCode.INVALID_CREDENTIALS, "Incorrect Orbit account password")
                }
                pubKeyB64 = remoteId.publicKeyB64
                encPrivKeyB64 = remoteId.encPrivateKeyB64
            } else {
                // Verify account password against /api/auth/login before minting initial irreversible X25519 identity
                val authKey = primaryCall { coreBridge.deriveAuthKey(account.email, pwBytes) }
                when (val check = checkedLogin(account.email, authKey, "OrbitSSH Team identity")) {
                    is OrbitLoginOutcome.Authenticated -> primaryCall { transport.logout(check.token) }
                    is OrbitLoginOutcome.MfaChallenge -> Unit
                }
                val fresh = primaryCall { coreBridge.createTeamIdentity(account.email, pwBytes) }
                primaryCall { transport.putIdentity(token, fresh.publicKeyB64, fresh.encPrivateKeyB64) }
                pubKeyB64 = fresh.publicKeyB64
                encPrivKeyB64 = fresh.encPrivateKeyB64
            }

            val allSharedHosts = mutableListOf<TeamSharedHost>()
            val newBundles = mutableMapOf<String, CachedEncryptedTeamBundle>()

            for (team in teams) {
                val keysEnv = primaryCall { transport.fetchTeamKeys(token, team.id) }
                val vaultSnap = primaryCall { transport.fetchTeamVault(token, team.id) }
                val hostSummaries = primaryCall { coreBridge.decryptTeamHosts(
                    email = account.email,
                    accountPasswordUtf8 = pwBytes,
                    identityPublicKeyB64 = pubKeyB64,
                    identityEncPrivateKeyB64 = encPrivKeyB64,
                    sealedTeamKeyB64 = keysEnv.sealedTeamKeyB64,
                    vaultCiphertextB64 = vaultSnap.ciphertextB64,
                    vaultVersion = vaultSnap.version,
                ) }
                if (!vaultSnap.ciphertextB64.isNullOrBlank()) {
                    newBundles[team.id] = CachedEncryptedTeamBundle(
                        email = account.email,
                        identityPublicKeyB64 = pubKeyB64,
                        identityEncPrivateKeyB64 = encPrivKeyB64,
                        role = keysEnv.role,
                        sealedTeamKeyB64 = keysEnv.sealedTeamKeyB64,
                        sealedCredKeyB64 = keysEnv.sealedCredKeyB64,
                        vaultCiphertextB64 = vaultSnap.ciphertextB64,
                    )
                }
                for (hs in hostSummaries) {
                    if (hs.protocol != "ssh") continue
                    allSharedHosts += TeamSharedHost(
                        teamId = team.id,
                        teamName = team.name,
                        role = keysEnv.role,
                        hostId = hs.id,
                        name = hs.label,
                        hostname = hs.address,
                        port = hs.port.toInt(),
                        username = hs.username,
                        hasCredential = hs.hasCredential,
                    )
                }
            }

            primary { cachedTeamEnvelopes.clear(); cachedTeamEnvelopes.putAll(newBundles) }

            return TeamUnlockSummary(
                teams = teams,
                sharedHosts = allSharedHosts,
            )
        } finally {
            tokenBytes.fill(0)
            pwBytes.fill(0)
        }
    }

    suspend fun openEphemeralTeamCredential(
        teamId: String,
        hostId: String,
        accountPasswordChars: CharArray,
    ): Pair<String, SshCredential> {
        primary {}
        val bundle = cachedTeamEnvelopes[teamId]
            ?: throw OrbitCloudException(OrbitCloudErrorCode.DECRYPT_FAILED, "Unlock team vaults first")
        val sealedCred = bundle.sealedCredKeyB64
            ?: throw OrbitCloudException(OrbitCloudErrorCode.SYNC_NOT_ENABLED, "Viewer role cannot open SSH credentials")
        val pwBytes = OrbitViewModel.charsToUtf8Bytes(accountPasswordChars)
        try {
            val secret = try {
                primaryCall { coreBridge.decryptTeamHostSecret(
                    email = bundle.email,
                    accountPasswordUtf8 = pwBytes,
                    identityPublicKeyB64 = bundle.identityPublicKeyB64,
                    identityEncPrivateKeyB64 = bundle.identityEncPrivateKeyB64,
                    sealedTeamKeyB64 = bundle.sealedTeamKeyB64,
                    sealedCredKeyB64 = sealedCred,
                    vaultCiphertextB64 = bundle.vaultCiphertextB64,
                    hostId = hostId,
                ) }
            } catch (_: Throwable) {
                throw OrbitCloudException(OrbitCloudErrorCode.INVALID_CREDENTIALS, "Incorrect Orbit account password")
            }

            val pem = secret.privateKeyUtf8
            val pwd = secret.passwordUtf8
            try { primary {} } catch (failure: Exception) {
                pem?.fill(0); pwd?.fill(0); throw failure
            }
            return when {
                pem != null && pem.isNotEmpty() -> {
                    pwd?.fill(0)
                    secret.username to SshCredential.PrivateKey(pem)
                }
                pwd != null && pwd.isNotEmpty() -> {
                    secret.username to SshCredential.Password(pwd)
                }
                else -> throw OrbitCloudException(OrbitCloudErrorCode.DECRYPT_FAILED, "No saved SSH credential on team host")
            }
        } finally {
            pwBytes.fill(0)
        }
    }

    private suspend fun persistAuthenticatedSession(
        auth: OrbitLoginOutcome.Authenticated,
        deviceId: String,
    ): OrbitCloudAccountState {
        try {
            primary {}
            val me = optionalLoginProfile { primaryCall { transport.fetchMe(auth.token) } }
            if (me != null && (me.userId != auth.userId || !me.email.equals(auth.email, ignoreCase = true))) {
                throw OrbitCloudException(OrbitCloudErrorCode.SESSION_EXPIRED, "Cloud profile did not match the signed-in account")
            }
            val account = OrbitCloudAccountState(
                userId = me?.userId ?: auth.userId,
                email = me?.email ?: auth.email,
                syncAllowed = me?.syncAllowed ?: false,
                deviceId = deviceId,
            )
            val tokenBytes = auth.token.toByteArray(StandardCharsets.UTF_8)
            try {
                primary {}
                primaryCall { storage.saveCloudSession(account, tokenBytes) }
            } finally {
                tokenBytes.fill(0)
            }
            return account
        } catch (failure: Exception) {
            // Revoke only the token minted by this attempt; never clear a newer local session.
            withContext(NonCancellable) { withTimeoutOrNull(3_000) { runCatching { transport.logout(auth.token) }; Unit } }
            throw failure
        }
    }

    private suspend fun collectLocalVaultSyncInput(): LocalVaultSyncInput {
        val snap = primaryCall { storage.loadSnapshot() }
        val cloudKeys = snap.keys.mapNotNull { k ->
            val pem = primaryCall { storage.readPrivateKeyUtf8(k.id) } ?: return@mapNotNull null
            CloudSyncKey(
                id = k.id,
                name = k.name,
                algorithm = k.algorithm,
                fingerprintSha256 = k.fingerprintSha256,
                publicKeyOpenssh = k.publicKeyOpenSsh,
                privateKeyUtf8 = pem,
            )
        }
        val cloudPasswords = snap.passwords.mapNotNull { p ->
            val pwd = primaryCall { storage.readPasswordUtf8(p.id) } ?: return@mapNotNull null
            CloudSyncPassword(
                id = p.id,
                name = p.name,
                username = p.username,
                updatedAtEpochMs = p.updatedAtEpochMs,
                passwordUtf8 = pwd,
            )
        }
        val cloudHosts = snap.hosts.map { h ->
            val totpBytes = primaryCall { storage.readHostTotpUriUtf8(h.id) }
            val totpStr = try {
                totpBytes?.let { String(it, StandardCharsets.UTF_8) }?.takeIf { it.isNotBlank() }
            } finally {
                totpBytes?.fill(0)
            }
            CloudSyncHost(
                id = h.id,
                name = h.name,
                hostname = h.hostname,
                port = h.port.coerceIn(1, 65535).toUShort(),
                username = h.username,
                groupRaw = h.effectiveGroupRaw,
                tags = h.tags,
                favorite = h.favorite,
                lastConnectedAt = h.lastConnectedAt,
                authKeyId = h.authKeyId,
                authPasswordId = h.authPasswordId,
                inlinePasswordUtf8 = null,
                jumpHostId = h.jumpHostId,
                keepaliveIntervalSecs = h.keepaliveIntervalSecs.coerceIn(0, 300).toUInt(),
                totpUri = totpStr,
            )
        }
        val cloudSnippets = snap.snippets.map { s ->
            CloudSyncSnippet(
                id = s.id,
                title = s.title,
                category = s.category,
                command = s.command,
            )
        }
        val cloudForwards = snap.forwards.map { f ->
            CloudSyncForward(
                id = f.id,
                name = f.name,
                forwardType = f.type.wire,
                hostId = f.hostId,
                bindHost = f.bindHost,
                localPort = f.localPort.coerceIn(1, 65535).toUShort(),
                remoteHost = f.remoteHost,
                remotePort = f.remotePort.coerceIn(1, 65535).toUShort(),
            )
        }
        val cloudPins = snap.knownHostPins.values.map { p ->
            val (hostPart, portNum) = splitTrustKey(p.trustKey)
            CloudSyncPin(
                trustKey = p.trustKey,
                hostname = hostPart,
                port = portNum.toUShort(),
                algorithm = p.algorithm,
                fingerprintSha256 = p.fingerprintSha256,
                pinnedAtEpochMs = p.pinnedAtEpochMs,
            )
        }
        return LocalVaultSyncInput(
            hosts = cloudHosts,
            keys = cloudKeys,
            passwords = cloudPasswords,
            snippets = cloudSnippets,
            forwards = cloudForwards,
            pins = cloudPins,
        )
    }

    private fun zeroizeLocalVaultInput(input: LocalVaultSyncInput) {
        input.keys.forEach { it.privateKeyUtf8.fill(0) }
        input.passwords.forEach { it.passwordUtf8.fill(0) }
        input.hosts.forEach { it.inlinePasswordUtf8?.fill(0) }
    }

    private suspend fun persistMergedCloudVault(
        parsed: uniffi.orbitssh_core.ParsedCloudVault,
        updatedAccount: OrbitCloudAccountState,
        newBaselineJson: String,
    ) {
        val hostTotpUrisUtf8 = linkedMapOf<String, ByteArray>()
        val hosts = parsed.hosts.map { h ->
            val mappedGroup = HostGroup.fromId(h.groupRaw)
            val customRaw = h.groupRaw.takeIf { it.isNotBlank() && it != mappedGroup.id }
            val cleanTotp = h.totpUri?.trim()?.takeIf { it.isNotEmpty() }
            if (cleanTotp != null) {
                hostTotpUrisUtf8[h.id] = cleanTotp.toByteArray(StandardCharsets.UTF_8)
            }
            HostProfile(
                id = h.id,
                name = h.name,
                hostname = h.hostname,
                port = h.port.toInt(),
                username = h.username,
                group = mappedGroup,
                customGroupRaw = customRaw,
                tags = h.tags,
                favorite = h.favorite,
                lastConnectedAt = h.lastConnectedAt,
                authKeyId = h.authKeyId,
                authPasswordId = h.authPasswordId,
                jumpHostId = h.jumpHostId,
                keepaliveIntervalSecs = h.keepaliveIntervalSecs.toInt().coerceIn(0, 300),
                hasTotp = cleanTotp != null,
            )
        }
        val keys = parsed.keys.map { k ->
            NewSyncedKeyRecord(
                metadata = KeychainKey(
                    id = k.id,
                    name = k.name,
                    algorithm = k.algorithm,
                    fingerprintSha256 = k.fingerprintSha256,
                    publicKeyOpenSsh = k.publicKeyOpenssh,
                ),
                privateKeyUtf8 = k.privateKeyUtf8,
            )
        }
        val passwords = parsed.passwords.map { p ->
            NewSyncedPasswordRecord(
                metadata = KeychainPassword(
                    id = p.id,
                    name = p.name,
                    username = p.username,
                    updatedAtEpochMs = p.updatedAtEpochMs,
                ),
                passwordUtf8 = p.passwordUtf8,
            )
        }
        val snippets = parsed.snippets.map { s ->
            SnippetItem(
                id = s.id,
                title = s.title,
                category = s.category,
                command = s.command,
            )
        }.ifEmpty {
            SqliteVaultStorage_defaultSnippetsFallback()
        }
        val forwards = parsed.forwards.map { f ->
            PortForwardRule(
                id = f.id,
                name = f.name,
                hostId = f.hostId,
                bindHost = f.bindHost,
                localPort = f.localPort.toInt(),
                remoteHost = f.remoteHost,
                remotePort = f.remotePort.toInt(),
                type = PortForwardType.fromWire(f.forwardType),
            )
        }
        val pins = parsed.pins.map { p ->
            KnownHostPin(
                trustKey = p.trustKey,
                algorithm = p.algorithm,
                fingerprintSha256 = p.fingerprintSha256,
                pinnedAtEpochMs = p.pinnedAtEpochMs,
            )
        }
        val baselineBytes = newBaselineJson.toByteArray(StandardCharsets.UTF_8)
        try {
            primaryCall { storage.applyMergedCloudVault(
                hosts = hosts,
                hostTotpUrisUtf8 = hostTotpUrisUtf8,
                keys = keys,
                passwords = passwords,
                snippets = snippets,
                forwards = forwards,
                pins = pins,
                updatedAccount = updatedAccount,
                newBaselineJsonUtf8 = baselineBytes,
            ) }
        } finally {
            baselineBytes.fill(0)
            hostTotpUrisUtf8.values.forEach { it.fill(0) }
        }
    }

    private fun SqliteVaultStorage_defaultSnippetsFallback(): List<SnippetItem> =
        com.orbitssh.core.storage.SqliteVaultStorage.defaultSnippets()

    private fun splitTrustKey(trustKey: String): Pair<String, Int> {
        if (trustKey.startsWith("[")) {
            val closeIdx = trustKey.indexOf("]:")
            if (closeIdx > 1) {
                val host = trustKey.substring(1, closeIdx)
                val port = trustKey.substring(closeIdx + 2).toIntOrNull() ?: 22
                return host to port
            }
        }
        val colon = trustKey.lastIndexOf(':')
        if (colon > 0) {
            val host = trustKey.substring(0, colon)
            val port = trustKey.substring(colon + 1).toIntOrNull() ?: 22
            return host to port
        }
        return trustKey to 22
    }
}
