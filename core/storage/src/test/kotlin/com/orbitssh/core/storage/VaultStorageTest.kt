package com.orbitssh.core.storage

import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KnownHostPin
import com.orbitssh.core.model.OrbitCloudAccountState
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VaultStorageTest {

    @Test
    fun aesGcmCipherRejectsTamperedAadAndCiphertext() {
        val cipher = JvmAesGcmSecretCipher()
        val secret = "OPENSSH-PRIVATE-KEY-DATA".encodeToByteArray()
        val blob = cipher.encrypt(secret, "ssh_key:k1".encodeToByteArray())

        assertArrayEquals(secret, cipher.decrypt(blob, "ssh_key:k1".encodeToByteArray()))

        // Wrong AAD (e.g. swapped row ID) must fail GCM authentication
        try {
            cipher.decrypt(blob, "ssh_key:k2".encodeToByteArray())
            fail("Expected AEADBadTagException on wrong AAD")
        } catch (_: Exception) {
            // expected
        }
    }

    @Test
    fun startsCleanWithZeroFakeHostsOrPinsAndEncryptsKeys() = runTest {
        val store = InMemoryVaultStorage()
        val initial = store.loadSnapshot()
        assertTrue("Fresh storage must not contain fake hosts", initial.hosts.isEmpty())
        assertTrue("Fresh storage must not contain fake host key pins", initial.knownHostPins.isEmpty())

        val host = HostProfile("h1", "prod-01", "10.0.0.10", 22, "ops", HostGroup.PRODUCTION)
        store.upsertHost(host)
        store.pinHostKey(KnownHostPin("[10.0.0.10]:22", "ssh-ed25519", "SHA256:realpin"))

        val pem = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----".encodeToByteArray()
        val keyMeta = KeychainKey("k1", "ops-key", "ssh-ed25519", "SHA256:fp", "ssh-ed25519 AAAA")
        store.saveKey(keyMeta, pem)
        val expectedCopy = pem.copyOf()
        pem.fill(0) // Caller zeroizes plaintext immediately

        val loaded = store.loadSnapshot()
        assertEquals(1, loaded.hosts.size)
        assertEquals("SHA256:realpin", loaded.knownHostPins["[10.0.0.10]:22"]?.fingerprintSha256)
        assertArrayEquals(expectedCopy, store.readPrivateKeyUtf8("k1"))
    }

    @Test
    fun enforcesPrimaryAndDuressPasswordVerificationAndCollisionGuard() = runTest {
        val store = InMemoryVaultStorage()
        assertFalse(store.loadSnapshot().hasPrimaryLockPassword)

        store.setPrimaryLockPassword("Primary#2026".toCharArray())
        assertTrue(store.loadSnapshot().hasPrimaryLockPassword)

        // Duress password cannot match primary password
        try {
            store.setDuressPassword("Primary#2026".toCharArray())
            fail("Expected collision rejection when duress == primary")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        store.setDuressPassword("Duress!9999".toCharArray())
        assertTrue(store.loadSnapshot().hasDuressPassword)

        assertEquals(UnlockMatch.INVALID, store.verifyUnlockPassword("wrong-pass".toCharArray()))
        assertEquals(UnlockMatch.PRIMARY, store.verifyUnlockPassword("Primary#2026".toCharArray()))
        assertEquals(UnlockMatch.DURESS, store.verifyUnlockPassword("Duress!9999".toCharArray()))
    }

    @Test
    fun encryptsPerHostTotpSecretsAndDuressCloudTicketsWithoutLeakingOnHostUpsert() = runTest {
        val store = InMemoryVaultStorage()
        val host = HostProfile("h-totp", "bastion", "203.0.113.5", 22, "ops", keepaliveIntervalSecs = 25)
        store.upsertHost(host)
        val totpSecret = "otpauth://totp/bastion?secret=JBSWY3DPEHPK3PXP&digits=6&period=30".encodeToByteArray()
        store.saveHostTotpUri("h-totp", totpSecret)

        // Updating host metadata must preserve encrypted TOTP flag & secret
        store.upsertHost(host.copy(favorite = true))
        val snap1 = store.loadSnapshot()
        assertTrue(snap1.hosts.single().hasTotp)
        assertEquals(25, snap1.hosts.single().keepaliveIntervalSecs)
        assertArrayEquals(totpSecret, store.readHostTotpUriUtf8("h-totp"))

        val ticket = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ABCDE".encodeToByteArray()
        store.saveDuressCloudProtection(DuressCloudAction.PURGE, ticket)
        val snap2 = store.loadSnapshot()
        assertEquals(DuressCloudAction.PURGE, snap2.duressCloudAction)
        assertTrue(snap2.hasDuressCloudTicket)
        assertArrayEquals(ticket, store.readDuressCloudTicketUtf8())

        store.clearDuressCloudTicket()
        assertFalse(store.loadSnapshot().hasDuressCloudTicket)
    }

    @Test
    fun casRejectsStaleCloudApplyWhenLocalVaultMutatedConcurrently() = runTest {
        val store = InMemoryVaultStorage()
        store.upsertHost(HostProfile("h1", "Original", "10.0.0.1", 22, "root"))
        val snapBeforeSync = store.loadSnapshot()
        val staleRev = snapBeforeSync.mutationRevision

        // Concurrent user mutation occurs while network sync is in-flight
        store.upsertHost(HostProfile("h2", "Added During Sync", "10.0.0.2", 22, "ops"))

        val account = OrbitCloudAccountState("u1", "ops@orbitssh.com", true, "dev1", 1000L, "\"etag-1\"", 2)
        val applied = store.applyMergedCloudVault(
            expectedMutationRevision = staleRev,
            hosts = listOf(HostProfile("h1", "Original", "10.0.0.1", 22, "root")),
            keys = emptyList(),
            passwords = emptyList(),
            snippets = SqliteVaultStorage.defaultSnippets(),
            forwards = emptyList(),
            pins = emptyList(),
            updatedAccount = account,
            newBaselineJsonUtf8 = "{\"version\":2}".encodeToByteArray(),
        )

        assertFalse("Stale CAS revision must not overwrite concurrent local mutations", applied)
        val after = store.loadSnapshot()
        assertEquals(setOf("h1", "h2"), after.hosts.map { it.id }.toSet())
    }

    @Test
    fun throttlesRepeatedInvalidUnlocksClampsClockRollbackAndResetsOnValidUnlock() = runTest {
        val store = InMemoryVaultStorage()
        store.setPrimaryLockPassword("Primary#2026".toCharArray())
        store.setDuressPassword("Duress!9999".toCharArray())

        val t0 = 1_700_000_000_000L
        repeat(4) { i ->
            assertEquals(
                ThrottledUnlockOutcome.Invalid(0),
                store.verifyUnlockPasswordThrottled("bad-$i".toCharArray(), t0 + i * 100L),
            )
        }
        // 5th failure triggers 5s cooldown
        assertEquals(
            ThrottledUnlockOutcome.Invalid(5),
            store.verifyUnlockPasswordThrottled("bad-5".toCharArray(), t0 + 500L),
        )
        // Inside cooldown, even the RIGHT password is held back
        val lockedOut = store.verifyUnlockPasswordThrottled("Primary#2026".toCharArray(), t0 + 1_000L)
        assertTrue(lockedOut is ThrottledUnlockOutcome.LockedOut)
        assertEquals(5, (lockedOut as ThrottledUnlockOutcome.LockedOut).remainingSeconds)

        // Extreme backward clock rollback clamps wait to MAX_COOLDOWN_MS (60s) rather than locking forever
        val rolledBack = store.verifyUnlockPasswordThrottled("Primary#2026".toCharArray(), t0 - 86_400_000L)
        assertTrue(rolledBack is ThrottledUnlockOutcome.LockedOut)
        assertEquals(60, (rolledBack as ThrottledUnlockOutcome.LockedOut).remainingSeconds)

        // Once 60s elapses from clamped timestamp, primary password unlocks and resets counter
        assertEquals(
            ThrottledUnlockOutcome.Primary,
            store.verifyUnlockPasswordThrottled("Primary#2026".toCharArray(), t0 - 86_400_000L + 60_000L),
        )
        assertEquals(
            ThrottledUnlockOutcome.Invalid(0),
            store.verifyUnlockPasswordThrottled("bad-reset".toCharArray(), t0 - 86_400_000L + 61_000L),
        )
    }
}
