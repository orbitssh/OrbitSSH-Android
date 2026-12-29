package com.orbitssh.core.storage

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

enum class UnlockMatch {
    PRIMARY,
    DURESS,
    INVALID,
}

sealed interface ThrottledUnlockOutcome {
    data object Primary : ThrottledUnlockOutcome
    data object Duress : ThrottledUnlockOutcome
    data class Invalid(val cooldownSeconds: Int = 0) : ThrottledUnlockOutcome
    data class LockedOut(val remainingSeconds: Int) : ThrottledUnlockOutcome
}

/**
 * PBKDF2-HMAC-SHA256 password verifier with constant-time comparison and zeroization.
 * Serialized record layout: `[4-byte big-endian iterations][16-byte salt][32-byte derived key]`.
 */
object AppLockVerifier {
    const val DEFAULT_ITERATIONS = 210_000
    const val MIN_PASSWORD_CHARS = 4
    const val MAX_COOLDOWN_MS = 60_000L
    private const val SALT_BYTES = 16
    private const val HASH_BITS = 256
    private const val RECORD_BYTES = 4 + SALT_BYTES + (HASH_BITS / 8)
    private val random = SecureRandom()

    fun cooldownMsForFailedCount(failedAttempts: Int): Long = when {
        failedAttempts < 5 -> 0L
        failedAttempts == 5 -> 5_000L
        failedAttempts == 6 -> 15_000L
        failedAttempts == 7 -> 30_000L
        else -> MAX_COOLDOWN_MS
    }

    fun createVerifierRecord(
        passwordChars: CharArray,
        iterations: Int = DEFAULT_ITERATIONS,
    ): ByteArray {
        require(passwordChars.size >= MIN_PASSWORD_CHARS) {
            "Password must be at least $MIN_PASSWORD_CHARS characters"
        }
        val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
        val derived = derive(passwordChars, salt, iterations)
        return try {
            ByteBuffer.allocate(RECORD_BYTES)
                .putInt(iterations)
                .put(salt)
                .put(derived)
                .array()
        } finally {
            derived.fill(0)
        }
    }

    fun matches(passwordChars: CharArray, record: ByteArray): Boolean {
        if (passwordChars.isEmpty() || record.size != RECORD_BYTES) return false
        val buf = ByteBuffer.wrap(record)
        val iterations = buf.int
        if (iterations < 1_000) return false
        val salt = ByteArray(SALT_BYTES).also(buf::get)
        val expected = ByteArray(HASH_BITS / 8).also(buf::get)
        val actual = derive(passwordChars, salt, iterations)
        return try {
            MessageDigest.isEqual(actual, expected)
        } finally {
            actual.fill(0)
            expected.fill(0)
        }
    }

    fun evaluateUnlock(
        attemptChars: CharArray,
        primaryRecord: ByteArray?,
        duressRecord: ByteArray?,
    ): UnlockMatch {
        if (primaryRecord == null || attemptChars.isEmpty()) return UnlockMatch.INVALID
        val primaryOk = matches(attemptChars, primaryRecord)
        val duressOk = if (duressRecord != null) matches(attemptChars, duressRecord) else false
        return when {
            duressOk -> UnlockMatch.DURESS
            primaryOk -> UnlockMatch.PRIMARY
            else -> UnlockMatch.INVALID
        }
    }

    private fun derive(passwordChars: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passwordChars, salt, iterations, HASH_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
        } finally {
            spec.clearPassword()
        }
    }
}
