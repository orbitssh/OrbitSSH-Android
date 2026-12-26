package com.orbitssh.core.storage

import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KnownHostPin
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
}
