package com.orbitssh.mobile

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.model.AppPreferences
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.OrbitCloudAccountState
import com.orbitssh.core.model.SshKeyAlgorithmOption
import com.orbitssh.core.storage.AndroidKeystoreSecretCipher
import com.orbitssh.core.storage.SqliteVaultStorage
import com.orbitssh.core.storage.ThrottledUnlockOutcome
import com.orbitssh.mobile.ui.OrbitViewModel
import com.orbitssh.service.session.NoOpSessionRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.charset.StandardCharsets
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class ProductionHardeningInstrumentedTest {

    private val appContext
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun androidKeystoreHardwareAesGcmEncryptsAndRejectsTamperedCiphertextOrAad() {
        val cipher = AndroidKeystoreSecretCipher("orbitssh_androidtest_alias_v1")
        val plaintext = "-----BEGIN OPENSSH PRIVATE KEY-----\nhardware-keystore-test\n-----END OPENSSH PRIVATE KEY-----"
            .toByteArray(StandardCharsets.UTF_8)
        val aad = "ssh_key:k-hw-test".toByteArray(StandardCharsets.UTF_8)

        val blob1 = cipher.encrypt(plaintext, aad)
        val blob2 = cipher.encrypt(plaintext, aad)
        assertFalse("Randomized GCM IV must produce distinct ciphertexts", blob1.contentEquals(blob2))
        assertArrayEquals(plaintext, cipher.decrypt(blob1, aad))

        // Swapped AAD must fail GCM tag verification
        val wrongAadResult = runCatching {
            cipher.decrypt(blob1, "ssh_key:k-other".toByteArray(StandardCharsets.UTF_8))
        }
        assertTrue("Expected failure on wrong AAD", wrongAadResult.isFailure)

        // Single-bit ciphertext flip must fail GCM tag verification
        val tampered = blob1.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        val tamperResult = runCatching { cipher.decrypt(tampered, aad) }
        assertTrue("Expected failure on tampered ciphertext", tamperResult.isFailure)
    }

    @Test
    fun sqliteWalStorageEnforcesOptimisticCasAndPersistsBruteForceCooldownAcrossRestarts() = runBlocking {
        val dbName = "test_vault_${UUID.randomUUID()}.db"
        try {
            val store1 = SqliteVaultStorage(
                context = appContext,
                pbkdf2Iterations = 10_000,
                dbName = dbName,
            )
            val host1 = HostProfile("h1", "prod-edge", "10.0.1.10", 22, "ops", HostGroup.EDGE)
            val totpBytes = "otpauth://totp/prod-edge?secret=JBSWY3DPEHPK3PXP".toByteArray(StandardCharsets.UTF_8)
            val pwdBytes = "s3cr3t-ops-pass".toByteArray(StandardCharsets.UTF_8)
            store1.upsertHost(host1)
            store1.saveHostTotpUri("h1", totpBytes)
            store1.savePassword(KeychainPassword("p1", "ops-pw", "ops", 1000L), pwdBytes)

            val snapBefore = store1.loadSnapshot()
            assertTrue(snapBefore.hosts.single().hasTotp)
            assertArrayEquals(totpBytes, store1.readHostTotpUriUtf8("h1"))
            assertArrayEquals(pwdBytes, store1.readPasswordUtf8("p1"))

            // Concurrent local edit advances mutationRevision
            val host2 = HostProfile("h2", "concurrent-db", "10.0.1.20", 22, "postgres", HostGroup.DATABASE)
            store1.upsertHost(host2)
            val account = OrbitCloudAccountState("u1", "ops@orbitssh.com", true, "dev1", 1000L, "\"etag\"", 1)
            val applied = store1.applyMergedCloudVault(
                expectedMutationRevision = snapBefore.mutationRevision,
                hosts = listOf(host1),
                keys = emptyList(),
                passwords = emptyList(),
                snippets = SqliteVaultStorage.defaultSnippets(),
                forwards = emptyList(),
                pins = emptyList(),
                updatedAccount = account,
                newBaselineJsonUtf8 = "{\"v\":1}".toByteArray(StandardCharsets.UTF_8),
            )
            assertFalse("Stale CAS revision must not overwrite concurrent local host", applied)
            assertEquals(setOf("h1", "h2"), store1.loadSnapshot().hosts.map { it.id }.toSet())

            // Brute-force cooldown must persist across brand-new SqliteVaultStorage instances (app restart)
            store1.setPrimaryLockPassword("Primary#2026".toCharArray())
            val t0 = 1_700_000_000_000L
            repeat(4) { i ->
                val out = store1.verifyUnlockPasswordThrottled("wrong-$i".toCharArray(), t0 + i * 100L)
                assertEquals(ThrottledUnlockOutcome.Invalid(0), out)
            }
            val fifth = store1.verifyUnlockPasswordThrottled("wrong-5".toCharArray(), t0 + 500L)
            assertEquals(ThrottledUnlockOutcome.Invalid(5), fifth)

            // Simulate process restart by constructing a new SqliteVaultStorage pointing at same dbName
            val store2 = SqliteVaultStorage(
                context = appContext,
                pbkdf2Iterations = 10_000,
                dbName = dbName,
            )
            val lockedOut = store2.verifyUnlockPasswordThrottled("Primary#2026".toCharArray(), t0 + 1_000L)
            assertTrue("6th attempt inside 5s cooldown must be LockedOut even after restart", lockedOut is ThrottledUnlockOutcome.LockedOut)

            val unlocked = store2.verifyUnlockPasswordThrottled("Primary#2026".toCharArray(), t0 + 6_000L)
            assertEquals(ThrottledUnlockOutcome.Primary, unlocked)
        } finally {
            appContext.deleteDatabase(dbName)
        }
    }

    @Test
    fun nativeUniffiBridgeAndViewModelEnforceColdStartHeapPurgeDuressIsolationAndBiometricSuppression() = runBlocking {
        val dbName = "test_vm_${UUID.randomUUID()}.db"
        try {
            // 1. Exercise real JNI Rust bridge on Android ART
            val bridge = OrbitCoreBridge()
            val ver = bridge.loadCoreVersion()
            assertTrue("Unexpected Rust core version: $ver", ver.isNotBlank() && ver != "unavailable")

            bridge.generateKey(SshKeyAlgorithmOption.ED25519, "hw-key").use { gen ->
                assertTrue(gen.metadata.fingerprintSha256.startsWith("SHA256:"))
                assertTrue(gen.privateKeyUtf8.isNotEmpty())
            }

            val normTotp = bridge.normalizeTotpUri("bastion", "JBSWY3DPEHPK3PXP")
            val totpCode = bridge.computeHostTotpCode(normTotp, 1_700_000_000L)
            assertEquals(6, totpCode.code.length)

            val parsedCfg = bridge.parseSshConfig("Host gw\n  HostName 203.0.113.10\n  User ops\n")
            assertEquals(1, parsedCfg.size)
            assertEquals("gw", parsedCfg.single().alias)

            val master = "Master#Key2026".toByteArray(StandardCharsets.UTF_8)
            val plainJson = "{\"hosts\":[]}"
            val enc = bridge.encryptPersonalVaultPayload(master, plainJson)
            val dec = bridge.decryptPersonalVaultPayload(
                masterPasswordUtf8 = master,
                ivB64 = enc.ivB64,
                saltB64 = enc.saltB64,
                kdf = enc.kdf,
                kdfIterations = enc.kdfIterations.toInt(),
                payloadB64 = enc.payloadB64,
            )
            assertEquals(plainJson, dec)

            // 2. Seed SQLite with secret host + primary/duress passwords + biometric enabled
            val store = SqliteVaultStorage(
                context = appContext,
                pbkdf2Iterations = 10_000,
                dbName = dbName,
            )
            store.upsertHost(HostProfile("h-secret", "Prod Vault", "10.9.9.9", 22, "root", HostGroup.PRODUCTION))
            store.savePreferences(AppPreferences(biometricEnabled = true))
            store.setPrimaryLockPassword("Primary#2026".toCharArray())
            store.setDuressPassword("Duress!9999".toCharArray())

            // 3. Brand-new cold-start OrbitViewModel must lock AND keep heap state purged before unlock!
            val vm = OrbitViewModel(
                storage = store,
                sessionRepo = NoOpSessionRepository(),
                coreBridge = bridge,
                ioDispatcher = Dispatchers.Main.immediate,
            )
            awaitCondition { vm.state.value.vaultLoaded }
            assertTrue("Cold start with primary lock must start locked", vm.state.value.workspaceLocked)
            assertTrue("Locked heap state must contain zero hosts", vm.state.value.hosts.isEmpty())
            assertTrue("Locked heap state must contain zero keys", vm.state.value.keys.isEmpty())
            assertNull("Locked heap state must not hold cloudAccount", vm.state.value.cloudAccount)

            // 4. Unlock with Duress password -> isolated decoy workspace, biometric disabled
            var invalidCalled = false
            vm.unlockWithPassword("Duress!9999", onInvalid = { invalidCalled = true })
            awaitCondition { !vm.state.value.workspaceLocked }
            assertFalse(invalidCalled)
            assertTrue(vm.state.value.alternateWorkspaceActive)
            assertFalse("Biometric must be disabled in duress workspace", vm.state.value.biometricEnabled)

            vm.saveHost(HostProfile("h-decoy", "Decoy Lab", "192.168.1.99", 22, "guest"))
            delay(100)
            assertTrue(
                "Decoy host must never leak into real SQLite",
                store.loadSnapshot().hosts.none { it.id == "h-decoy" },
            )

            // 5. Lock while inside duress workspace -> biometric auto-unlock MUST remain suppressed!
            vm.lockWorkspace()
            assertTrue(vm.state.value.workspaceLocked)
            assertFalse(
                "Locking during duress must NOT re-enable BiometricPrompt for primary vault",
                vm.state.value.biometricEnabled,
            )
            assertTrue("Locked heap must purge decoy hosts too", vm.state.value.hosts.isEmpty())

            // 6. Unlock with Primary password -> restores real secret host & biometric preference
            vm.unlockWithPassword("Primary#2026", onInvalid = { invalidCalled = true })
            awaitCondition { !vm.state.value.workspaceLocked && vm.state.value.hosts.isNotEmpty() }
            assertFalse(vm.state.value.alternateWorkspaceActive)
            assertTrue(vm.state.value.biometricEnabled)
            assertNotNull(vm.state.value.hosts.firstOrNull { it.id == "h-secret" })
            assertTrue(vm.state.value.hosts.none { it.id == "h-decoy" })
        } finally {
            appContext.deleteDatabase(dbName)
        }
    }

    private suspend fun awaitCondition(timeoutMs: Long = 5_000L, predicate: () -> Boolean) {
        val start = System.currentTimeMillis()
        while (!predicate()) {
            if (System.currentTimeMillis() - start > timeoutMs) {
                throw AssertionError("Timed out waiting for condition after ${timeoutMs}ms")
            }
            delay(25)
        }
    }
}
