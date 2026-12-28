package com.orbitssh.mobile.cloud

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withTimeoutOrNull

// Browser sees only a public random ID, never the private polling capability or credentials.
class CloudLoginChallenge private constructor(
    val id: String,
    val browserUrl: String,
    val expiresAt: Long,
    private val pollToken: String,
) {
    internal fun proof(): Map<String, String> = mapOf("challengeId" to id, "pollToken" to pollToken)
    override fun toString() = "CloudLoginChallenge(redacted)"

    companion object {
        const val ORIGIN = "https://orbitssh.com"
        private val ID = Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
        private val TOKEN = Regex("[A-Za-z0-9_-]{43}")
        const val TTL_MS = 600_000L

        internal fun parse(map: Map<*, *>, origin: String, now: Long): CloudLoginChallenge {
            fun invalid(): Nothing = throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Invalid login verification response")
            val id = (map["challengeId"] as? String)?.takeIf(ID::matches) ?: invalid()
            val token = (map["pollToken"] as? String)?.takeIf(TOKEN::matches) ?: invalid()
            val expiry = map["expiresAt"] as? Long ?: invalid()
            val expected = "$ORIGIN/login-verification.html#$id"
            // Never open a server-provided URL. Compare the whole value, then construct locally.
            if (origin != ORIGIN || map["challengeUrl"] != expected || expiry <= now ||
                expiry > now + TTL_MS + 60_000L) invalid()
            return CloudLoginChallenge(id, expected, expiry, token)
        }
    }
}

internal class LoginVerificationRequired(val challenge: CloudLoginChallenge) : Exception("Browser verification required")

enum class VerificationStage { OPEN_BROWSER, AWAITING_USER, CHECKING, NOT_READY, CHECK_FAILED }
data class CloudBrowserPrompt(val url: String, val stage: VerificationStage)

// In memory, scoped to the view model. Explicit Continue checks once; no password polling,
// idle network traffic, saved-state token, automatic browser launch, or implicit sign-in.
internal class CloudBrowserInteraction(private val now: () -> Long = System::currentTimeMillis) {
    private val current = MutableStateFlow<CloudBrowserPrompt?>(null)
    val prompt = current.asStateFlow()
    private var signals: Channel<Unit>? = null

    fun browserOpened() {
        val p = current.value ?: return
        if (p.stage != VerificationStage.CHECKING) current.value = p.copy(stage = VerificationStage.AWAITING_USER)
    }

    fun check() {
        val p = current.value ?: return
        if (p.stage in setOf(VerificationStage.AWAITING_USER, VerificationStage.NOT_READY, VerificationStage.CHECK_FAILED)) {
            // Transition synchronously: onStop may follow the Continue tap before its coroutine runs.
            current.value = p.copy(stage = VerificationStage.CHECKING)
            if (signals?.trySend(Unit)?.isSuccess != true && current.value?.stage == VerificationStage.CHECKING) current.value = p
        }
    }

    fun abort() {
        val channel = signals
        signals = null
        current.value = null
        channel?.cancel()
    }

    suspend fun awaitApproval(challenge: CloudLoginChallenge, browserAlreadyOpened: Boolean = false, poll: suspend () -> Boolean) {
        val channel = Channel<Unit>(Channel.RENDEZVOUS)
        check(signals == null) { "Another verification is active" }
        signals = channel
        val url = challenge.browserUrl
        try {
            current.value = CloudBrowserPrompt(url, if (browserAlreadyOpened) VerificationStage.AWAITING_USER else VerificationStage.OPEN_BROWSER)
            val ready = withTimeoutOrNull((challenge.expiresAt - now()).coerceIn(0, CloudLoginChallenge.TTL_MS)) {
                while (true) {
                    channel.receive()
                    current.value = CloudBrowserPrompt(url, VerificationStage.CHECKING)
                    if (now() >= challenge.expiresAt) break
                    try {
                        if (poll()) return@withTimeoutOrNull true
                        current.value = CloudBrowserPrompt(url, VerificationStage.NOT_READY)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: OrbitCloudException) {
                        // Only a transient network error can retry the read-only poll. An invalid,
                        // expired or rate-limited proof ends the entire attempt. No password was sent.
                        if (e.code != OrbitCloudErrorCode.NETWORK_OR_SERVER) throw e
                        current.value = CloudBrowserPrompt(url, VerificationStage.CHECK_FAILED)
                    }
                }
                false
            }
            if (ready != true || now() >= challenge.expiresAt) throw OrbitCloudException(
                OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification expired; sign in again",
            )
        } finally {
            if (signals === channel) {
                signals = null
                current.value = null
            }
            channel.cancel()
        }
    }
}

internal suspend fun <T> withLoginVerification(
    initial: suspend () -> T,
    verify: suspend (CloudLoginChallenge) -> Unit,
    resume: suspend (CloudLoginChallenge) -> T,
): T {
    val challenge = try {
        return initial()
    } catch (required: LoginVerificationRequired) {
        required.challenge
    }
    verify(challenge)
    currentCoroutineContext().ensureActive()
    return try {
        resume(challenge)
    } catch (_: LoginVerificationRequired) {
        // Never automatically retry the same credentials or chain challenges.
        throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Please sign in again")
    }
}

// A temporarily unavailable profile may fall back to the authenticated envelope.
// A canceled login must never take that fallback and persist the session.
internal suspend fun <T> optionalLoginProfile(read: suspend () -> T): T? {
    val value = try {
        read()
    } catch (e: CancellationException) {
        throw e
    } catch (e: OrbitCloudException) {
        if (e.code != OrbitCloudErrorCode.NETWORK_OR_SERVER || !e.transientAvailability) throw e
        null
    }
    currentCoroutineContext().ensureActive()
    return value
}

// Only this bounded, in-memory proof may survive automatic lock during an explicitly opened
// browser round trip. Store neither an account identifier nor a password/derived auth key.
class BrowserResume(private val now: () -> Long = System::currentTimeMillis) {
    private data class Entry(val binding: ByteArray, val challenge: CloudLoginChallenge)
    private var waiting: Entry? = null
    private var detached: Entry? = null
    private var resumed: CloudLoginChallenge? = null
    @Synchronized fun previouslyOpened(challenge: CloudLoginChallenge) = resumed === challenge
    private val bindingSalt = ByteArray(32).also(java.security.SecureRandom()::nextBytes)
    private fun binding(email: String, purpose: String): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").apply { update(bindingSalt) }
            .digest((purpose + "\u0000" + email).toByteArray())
    @Synchronized fun waiting(email: String, purpose: String, challenge: CloudLoginChallenge) {
        waiting = Entry(binding(email, purpose), challenge)
    }
    @Synchronized fun detach() { detached = waiting?.takeIf { it.challenge.expiresAt > now() }; waiting = null }
    @Synchronized fun hasDetached(): Boolean {
        if ((detached?.challenge?.expiresAt ?: 0L) <= now()) detached = null
        return detached != null
    }
    @Synchronized fun remainingMs() = ((detached?.challenge?.expiresAt ?: 0L) - now()).coerceIn(0, CloudLoginChallenge.TTL_MS)
    @Synchronized fun take(email: String, purpose: String): CloudLoginChallenge? {
        if (!hasDetached()) return null
        val entry = detached
        detached = null
        return entry?.takeIf { java.security.MessageDigest.isEqual(it.binding, binding(email, purpose)) }?.challenge.also { resumed = it }
    }
    @Synchronized fun finish(challenge: CloudLoginChallenge) {
        if (waiting?.challenge === challenge) waiting = null
        if (resumed === challenge) resumed = null
    }
    @Synchronized fun clear() { waiting = null; detached = null; resumed = null }
}
