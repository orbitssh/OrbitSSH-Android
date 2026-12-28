package com.orbitssh.mobile.cloud

import com.orbitssh.core.model.CloudBackupVersionItem
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.OrbitTeamSummary
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import javax.net.ssl.HttpsURLConnection

enum class OrbitCloudErrorCode {
    INVALID_CREDENTIALS,
    MFA_INVALID,
    VERIFICATION_UNAVAILABLE,
    SESSION_EXPIRED,
    SYNC_NOT_ENABLED,
    CONFLICT_PRECONDITION,
    RATE_LIMITED,
    DECRYPT_FAILED,
    NETWORK_OR_SERVER,
}

class OrbitCloudException(
    val code: OrbitCloudErrorCode,
    override val message: String,
    val transientAvailability: Boolean = false,
) : Exception(message)

sealed interface OrbitLoginOutcome {
    data class Authenticated(
        val token: String,
        val userId: String,
        val email: String,
    ) : OrbitLoginOutcome

    data class MfaChallenge(
        val challenge: String,
        val methods: List<String>,
    ) : OrbitLoginOutcome
}

data class OrbitMeInfo(
    val userId: String,
    val email: String,
    val syncAllowed: Boolean,
)

data class OrbitSyncedFileMeta(
    val version: Int,
    val updatedAt: Long,
    val deviceId: String,
    val deviceName: String?,
    val appVersion: String,
    val ivB64: String,
    val saltB64: String,
    val algorithm: String,
    val kdf: String,
    val kdfIterations: Int?,
    val syncSchemaVersion: Int?,
)

data class OrbitSyncedFile(
    val meta: OrbitSyncedFileMeta,
    val payloadB64: String,
) {
    fun toJsonString(): String {
        val metaMap = linkedMapOf<String, Any?>(
            "version" to meta.version,
            "updatedAt" to meta.updatedAt,
            "deviceId" to meta.deviceId,
            "appVersion" to meta.appVersion,
            "iv" to meta.ivB64,
            "salt" to meta.saltB64,
            "algorithm" to meta.algorithm,
            "kdf" to meta.kdf,
        )
        if (!meta.deviceName.isNullOrBlank()) {
            metaMap["deviceName"] = meta.deviceName
        }
        if (meta.kdfIterations != null) {
            metaMap["kdfIterations"] = meta.kdfIterations
        }
        if (meta.syncSchemaVersion != null) {
            metaMap["syncSchemaVersion"] = meta.syncSchemaVersion
        }
        return MiniJson.stringify(
            linkedMapOf(
                "meta" to metaMap,
                "payload" to payloadB64,
            ),
        )
    }

    companion object {
        fun fromJsonString(raw: String): OrbitSyncedFile {
            val root = MiniJson.parseObject(raw)
            @Suppress("UNCHECKED_CAST")
            val m = root["meta"] as? Map<String, Any?>
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing SyncedFile.meta")
            val payload = root["payload"] as? String
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing SyncedFile.payload")
            val iv = m["iv"] as? String
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing SyncedFile.meta.iv")
            val salt = m["salt"] as? String
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing SyncedFile.meta.salt")
            return OrbitSyncedFile(
                meta = OrbitSyncedFileMeta(
                    version = (m["version"] as? Number)?.toInt() ?: 1,
                    updatedAt = (m["updatedAt"] as? Number)?.toLong() ?: 0L,
                    deviceId = (m["deviceId"] as? String).orEmpty(),
                    deviceName = m["deviceName"] as? String,
                    appVersion = (m["appVersion"] as? String).orEmpty(),
                    ivB64 = iv,
                    saltB64 = salt,
                    algorithm = (m["algorithm"] as? String) ?: "AES-256-GCM",
                    kdf = (m["kdf"] as? String) ?: "PBKDF2",
                    kdfIterations = (m["kdfIterations"] as? Number)?.toInt(),
                    syncSchemaVersion = (m["syncSchemaVersion"] as? Number)?.toInt(),
                ),
                payloadB64 = payload,
            )
        }
    }
}

sealed interface RemotePersonalVaultResponse {
    data object Empty : RemotePersonalVaultResponse
    data class NotModified(val etag: String) : RemotePersonalVaultResponse
    data class Present(val etag: String, val syncedFile: OrbitSyncedFile) : RemotePersonalVaultResponse
}

data class OrbitRemoteTeamIdentity(
    val publicKeyB64: String?,
    val encPrivateKeyB64: String?,
)

data class OrbitTeamKeysEnvelope(
    val role: String,
    val sealedTeamKeyB64: String,
    val sealedCredKeyB64: String?,
)

data class OrbitTeamVaultSnapshot(
    val version: Long,
    val updatedAt: Long,
    val ciphertextB64: String?,
)

interface OrbitCloudTransport {
    suspend fun login(email: String, authKeyB64: String, deviceName: String): OrbitLoginOutcome
    suspend fun loginWithVerification(email: String, authKeyB64: String, deviceName: String, challenge: CloudLoginChallenge): OrbitLoginOutcome =
        throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification unavailable")
    suspend fun pollLoginVerification(challenge: CloudLoginChallenge): Boolean =
        throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification unavailable")
    suspend fun verifyTotp(challenge: String, code: String): OrbitLoginOutcome.Authenticated
    suspend fun verifyYubiOtp(challenge: String, otp: String): OrbitLoginOutcome.Authenticated
    suspend fun logout(token: String)
    suspend fun fetchMe(token: String): OrbitMeInfo

    suspend fun downloadPersonalVault(
        token: String,
        knownEtag: String?,
    ): RemotePersonalVaultResponse

    suspend fun uploadPersonalVault(
        token: String,
        deviceHeader: String,
        syncedFile: OrbitSyncedFile,
        expectedEtag: String?,
    ): String

    suspend fun listTeams(token: String): List<OrbitTeamSummary>
    suspend fun fetchIdentity(token: String): OrbitRemoteTeamIdentity
    suspend fun putIdentity(token: String, publicKeyB64: String, encPrivateKeyB64: String)
    suspend fun fetchTeamKeys(token: String, teamId: String): OrbitTeamKeysEnvelope
    suspend fun fetchTeamVault(token: String, teamId: String): OrbitTeamVaultSnapshot

    suspend fun listBackupVersions(token: String): List<CloudBackupVersionItem>
    suspend fun downloadBackupVersion(token: String, revision: String): OrbitSyncedFile
    suspend fun prepareDuressProtection(
        token: String,
        protectionDeviceId48Hex: String,
        action: DuressCloudAction,
    ): String?
    suspend fun activateDuressProtection(ticket: String): Boolean
}

/**
 * Production HTTPS client strictly pinned to `https://orbitssh.com` (`instanceFollowRedirects = false`).
 */
class HttpsOrbitCloudTransport(
    private val origin: String = DEFAULT_ORIGIN,
    private val nowProvider: () -> Long = { System.currentTimeMillis() },
) : OrbitCloudTransport {

    private var openHttps: (URL) -> HttpsURLConnection = { it.openConnection() as HttpsURLConnection }
    internal constructor(now: () -> Long, fixtureConnection: (URL) -> HttpsURLConnection) : this(DEFAULT_ORIGIN, now) {
        openHttps = fixtureConnection
    }

    override suspend fun login(email: String, authKeyB64: String, deviceName: String): OrbitLoginOutcome =
        loginRequest(email, authKeyB64, deviceName, null)

    override suspend fun loginWithVerification(email: String, authKeyB64: String, deviceName: String, challenge: CloudLoginChallenge): OrbitLoginOutcome =
        loginRequest(email, authKeyB64, deviceName, challenge)

    override suspend fun pollLoginVerification(challenge: CloudLoginChallenge): Boolean {
        if (nowProvider() >= challenge.expiresAt) throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification expired")
        val resp = executeRawRequest(
            "/api/auth/login/captcha/poll", "POST", JSON_HEADERS,
            MiniJson.stringify(challenge.proof()).toByteArray(StandardCharsets.UTF_8),
        )
        if (resp.status != 200) {
            if (resp.status == 429 || resp.status >= 500) mapStatusErrorIfAny(resp.status)
            throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification unavailable")
        }
        return when (MiniJson.parseObject(resp.bodyText)["status"]) {
            "ready" -> true
            "pending" -> false
            else -> throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Invalid verification status")
        }
    }

    private suspend fun loginRequest(email: String, authKeyB64: String, deviceName: String, challenge: CloudLoginChallenge?): OrbitLoginOutcome {
        val fields = linkedMapOf<String, Any?>("email" to email, "authKey" to authKeyB64, "deviceName" to deviceName)
        if (challenge != null) {
            if (nowProvider() >= challenge.expiresAt) throw OrbitCloudException(OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification expired")
            fields["captchaProof"] = challenge.proof()
        }
        val resp = executeRawRequest(
            "/api/auth/login", "POST", JSON_HEADERS, MiniJson.stringify(fields).toByteArray(StandardCharsets.UTF_8),
        )
        if (resp.status == 403) {
            val body = runCatching { MiniJson.parseObject(resp.bodyText) }.getOrNull()
            if (body?.get("code") == "captcha_required") {
                val details = body["captcha"] as? Map<*, *> ?: throw OrbitCloudException(
                    OrbitCloudErrorCode.VERIFICATION_UNAVAILABLE, "Verification unavailable",
                )
                throw LoginVerificationRequired(CloudLoginChallenge.parse(details, origin, nowProvider()))
            }
        }
        if (resp.status != 200) {
            mapStatusErrorIfAny(resp.status, isLogin = true)
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Unexpected sign-in response")
        }
        val map = MiniJson.parseObject(resp.bodyText)
        if (map["totpRequired"] == true) {
            val challenge = (map["challenge"] as? String)?.takeIf { it.isNotBlank() }
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing MFA challenge")
            @Suppress("UNCHECKED_CAST")
            val methods = (map["mfaMethods"] as? List<Any?>)
                ?.mapNotNull { it as? String }
                ?.takeIf { it.isNotEmpty() }
                ?: listOf("totp")
            return OrbitLoginOutcome.MfaChallenge(challenge = challenge, methods = methods)
        }
        return parseAuthenticated(map)
    }

    override suspend fun verifyTotp(challenge: String, code: String): OrbitLoginOutcome.Authenticated {
        val body = MiniJson.stringify(linkedMapOf("challenge" to challenge, "code" to code.trim()))
        val resp = executeJsonRequest(
            path = "/api/auth/login/totp",
            method = "POST",
            token = null,
            jsonBody = body,
            isMfa = true,
        )
        return parseAuthenticated(MiniJson.parseObject(resp.bodyText))
    }

    override suspend fun verifyYubiOtp(challenge: String, otp: String): OrbitLoginOutcome.Authenticated {
        val body = MiniJson.stringify(linkedMapOf("challenge" to challenge, "otp" to otp.trim()))
        val resp = executeJsonRequest(
            path = "/api/auth/login/yubiotp",
            method = "POST",
            token = null,
            jsonBody = body,
            isMfa = true,
        )
        return parseAuthenticated(MiniJson.parseObject(resp.bodyText))
    }

    override suspend fun logout(token: String) {
        runCatching {
            executeRawRequest(
                path = "/api/auth/logout",
                method = "POST",
                headers = mapOf("Authorization" to "Bearer $token"),
                bodyBytes = null,
            )
        }
    }

    override suspend fun fetchMe(token: String): OrbitMeInfo {
        val resp = executeJsonRequest(
            path = "/api/auth/me",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val map = MiniJson.parseObject(resp.bodyText)
        val id = (map["id"] as? String)?.takeIf { UUID_REGEX.matches(it) }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid account ID")
        val email = (map["email"] as? String)?.takeIf { it.isNotBlank() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid account email")
        val plan = (map["plan"] as? String)?.lowercase().orEmpty()
        val expiresAt = (map["planExpiresAt"] as? Number)?.toLong()
        val syncAllowed = (plan == "pro" || plan == "team") && (expiresAt == null || expiresAt > nowProvider())
        return OrbitMeInfo(
            userId = id,
            email = email,
            syncAllowed = syncAllowed,
        )
    }

    override suspend fun downloadPersonalVault(
        token: String,
        knownEtag: String?,
    ): RemotePersonalVaultResponse {
        // Mirror `orbitBackupTransport.cjs`: probe with fresh authenticated HEAD first when knownEtag is a strong ETag
        if (knownEtag != null && STRONG_ETAG_REGEX.matches(knownEtag)) {
            val head = executeRawRequest(
                path = BACKUP_PATH,
                method = "HEAD",
                headers = mapOf(
                    "Authorization" to "Bearer $token",
                    "Cache-Control" to "no-cache",
                ),
                bodyBytes = null,
            )
            mapStatusErrorIfAny(head.status)
            if (head.status == 404 && !head.header("x-orbit-backup-account").isNullOrBlank()) {
                return RemotePersonalVaultResponse.Empty
            }
            if (head.status == 200 && head.header("etag") == knownEtag) {
                return RemotePersonalVaultResponse.NotModified(knownEtag)
            }
        }

        val getResp = executeRawRequest(
            path = BACKUP_PATH,
            method = "GET",
            headers = mapOf(
                "Authorization" to "Bearer $token",
                "Accept" to "application/json",
            ),
            bodyBytes = null,
        )
        mapStatusErrorIfAny(getResp.status)
        if (getResp.status == 404) return RemotePersonalVaultResponse.Empty
        if (getResp.status != 200) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "HTTP ${getResp.status}")
        }
        val etag = requireStrongEtag(getResp.header("etag"))
        val file = OrbitSyncedFile.fromJsonString(getResp.bodyText)
        return RemotePersonalVaultResponse.Present(etag = etag, syncedFile = file)
    }

    override suspend fun uploadPersonalVault(
        token: String,
        deviceHeader: String,
        syncedFile: OrbitSyncedFile,
        expectedEtag: String?,
    ): String {
        val bytes = syncedFile.toJsonString().toByteArray(StandardCharsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > MAX_BACKUP_BYTES) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Encrypted backup exceeds 12 MiB limit")
        }
        val headers = linkedMapOf(
            "Authorization" to "Bearer $token",
            "Content-Type" to "application/octet-stream",
            "X-Orbit-Device" to deviceHeader,
        )
        if (expectedEtag != null) {
            headers["If-Match"] = expectedEtag
        } else {
            headers["If-None-Match"] = "*"
        }
        val putResp = executeRawRequest(
            path = BACKUP_PATH,
            method = "PUT",
            headers = headers,
            bodyBytes = bytes,
        )
        mapStatusErrorIfAny(putResp.status)
        if (putResp.status != 204) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Unexpected upload status ${putResp.status}")
        }
        return requireStrongEtag(putResp.header("etag"))
    }

    override suspend fun listTeams(token: String): List<OrbitTeamSummary> {
        val resp = executeJsonRequest(
            path = "/api/teams",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val arr = MiniJson.parseArray(resp.bodyText)
        return arr.mapNotNull { item ->
            @Suppress("UNCHECKED_CAST")
            val obj = item as? Map<String, Any?> ?: return@mapNotNull null
            val id = (obj["id"] as? String)?.takeIf { TEAM_ID_REGEX.matches(it) } ?: return@mapNotNull null
            val name = (obj["name"] as? String)?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            val role = (obj["role"] as? String)?.takeIf { it in VALID_ROLES } ?: "viewer"
            OrbitTeamSummary(id = id, name = name, role = role)
        }
    }

    override suspend fun fetchIdentity(token: String): OrbitRemoteTeamIdentity {
        val resp = executeJsonRequest(
            path = "/api/identity",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val obj = MiniJson.parseObject(resp.bodyText)
        return OrbitRemoteTeamIdentity(
            publicKeyB64 = (obj["publicKey"] as? String)?.takeIf { it.isNotBlank() },
            encPrivateKeyB64 = (obj["encPrivateKey"] as? String)?.takeIf { it.isNotBlank() },
        )
    }

    override suspend fun putIdentity(token: String, publicKeyB64: String, encPrivateKeyB64: String) {
        val body = MiniJson.stringify(
            linkedMapOf(
                "publicKey" to publicKeyB64,
                "encPrivateKey" to encPrivateKeyB64,
            ),
        )
        executeJsonRequest(
            path = "/api/identity",
            method = "PUT",
            token = token,
            jsonBody = body,
        )
    }

    override suspend fun fetchTeamKeys(token: String, teamId: String): OrbitTeamKeysEnvelope {
        require(TEAM_ID_REGEX.matches(teamId)) { "Invalid team ID" }
        val resp = executeJsonRequest(
            path = "/api/teams/$teamId/keys",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val obj = MiniJson.parseObject(resp.bodyText)
        val role = (obj["role"] as? String)?.takeIf { it in VALID_ROLES }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid team role")
        val sealedTeamKey = (obj["sealedTeamKey"] as? String)?.takeIf { it.isNotBlank() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing sealedTeamKey")
        val sealedCredKey = (obj["sealedCredKey"] as? String)?.takeIf { it.isNotBlank() }
        return OrbitTeamKeysEnvelope(
            role = role,
            sealedTeamKeyB64 = sealedTeamKey,
            sealedCredKeyB64 = sealedCredKey,
        )
    }

    override suspend fun fetchTeamVault(token: String, teamId: String): OrbitTeamVaultSnapshot {
        require(TEAM_ID_REGEX.matches(teamId)) { "Invalid team ID" }
        val resp = executeJsonRequest(
            path = "/api/teams/$teamId/vault",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val obj = MiniJson.parseObject(resp.bodyText)
        val version = (obj["version"] as? Number)?.toLong() ?: 0L
        val updatedAt = (obj["updatedAt"] as? Number)?.toLong() ?: 0L
        val cipher = (obj["ciphertext"] as? String)?.takeIf { it.isNotBlank() }
        return OrbitTeamVaultSnapshot(
            version = version,
            updatedAt = updatedAt,
            ciphertextB64 = cipher,
        )
    }

    override suspend fun listBackupVersions(token: String): List<CloudBackupVersionItem> {
        val resp = executeJsonRequest(
            path = "/api/sync/versions",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        val arr = MiniJson.parseArray(resp.bodyText)
        if (arr.size > 11) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid backup version list")
        }
        return arr.map { raw ->
            @Suppress("UNCHECKED_CAST")
            val row = raw as? Map<String, Any?>
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid backup version item")
            val revision = (row["revision"] as? String)?.takeIf { UUID_REGEX.matches(it) }
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid backup revision ID")
            val version = (row["version"] as? Number)?.toInt()
                ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid backup version number")
            val size = (row["size"] as? Number)?.toLong() ?: 0L
            val current = row["current"] == true
            val updatedBy = (row["updatedBy"] as? String)?.takeIf { it.isNotBlank() }
            val updatedAt = (row["updatedAt"] as? Number)?.toLong()
            CloudBackupVersionItem(
                revision = revision,
                version = version,
                sizeBytes = size,
                current = current,
                updatedBy = updatedBy,
                updatedAtEpochMs = updatedAt,
            )
        }
    }

    override suspend fun downloadBackupVersion(token: String, revision: String): OrbitSyncedFile {
        if (!UUID_REGEX.matches(revision)) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid backup revision ID")
        }
        val resp = executeJsonRequest(
            path = "/api/sync/versions/$revision",
            method = "GET",
            token = token,
            jsonBody = null,
        )
        return OrbitSyncedFile.fromJsonString(resp.bodyText)
    }

    override suspend fun prepareDuressProtection(
        token: String,
        protectionDeviceId48Hex: String,
        action: DuressCloudAction,
    ): String? {
        if (!PROTECTION_DEVICE_ID_REGEX.matches(protectionDeviceId48Hex)) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid protection device identifier")
        }
        val body = MiniJson.stringify(
            linkedMapOf(
                "deviceId" to protectionDeviceId48Hex,
                "action" to action.wireMode,
                "hideHours" to action.hideHours,
            ),
        )
        val resp = executeJsonRequest(
            path = "/api/sync/desktop/v2/protection",
            method = "POST",
            token = token,
            jsonBody = body,
        )
        val map = MiniJson.parseObject(resp.bodyText)
        val ticket = map["ticket"] as? String
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing protection ticket response")
        if (action == DuressCloudAction.NONE) {
            if (ticket.isNotEmpty()) {
                throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Unexpected non-empty clear ticket")
            }
            return null
        }
        if (!PROTECTION_TICKET_REGEX.matches(ticket)) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid protection ticket format")
        }
        return ticket
    }

    override suspend fun activateDuressProtection(ticket: String): Boolean {
        if (!PROTECTION_TICKET_REGEX.matches(ticket)) return false
        val resp = executeRawRequest(
            path = "/api/sync/desktop/v1/protection/activate",
            method = "POST",
            headers = mapOf("Authorization" to "Bearer $ticket"),
            bodyBytes = null,
        )
        return resp.status == 204
    }

    private fun parseAuthenticated(map: Map<String, Any?>): OrbitLoginOutcome.Authenticated {
        val token = (map["token"] as? String)?.takeIf { it.isNotBlank() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing session token")
        @Suppress("UNCHECKED_CAST")
        val user = map["user"] as? Map<String, Any?>
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Missing user profile")
        val id = (user["id"] as? String)?.takeIf { UUID_REGEX.matches(it) }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid user ID")
        val email = (user["email"] as? String)?.takeIf { it.isNotBlank() }
            ?: throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Invalid email")
        return OrbitLoginOutcome.Authenticated(token = token, userId = id, email = email)
    }

    private fun requireStrongEtag(etag: String?): String {
        if (etag == null || !STRONG_ETAG_REGEX.matches(etag)) {
            throw OrbitCloudException(
                OrbitCloudErrorCode.NETWORK_OR_SERVER,
                "Server did not return a valid strong backup revision ETag",
            )
        }
        return etag
    }

    private fun mapStatusErrorIfAny(
        status: Int,
        isLogin: Boolean = false,
        isMfa: Boolean = false,
    ) {
        when (status) {
            in 200..299, 304, 404 -> return
            401 -> {
                val code = when {
                    isMfa -> OrbitCloudErrorCode.MFA_INVALID
                    isLogin -> OrbitCloudErrorCode.INVALID_CREDENTIALS
                    else -> OrbitCloudErrorCode.SESSION_EXPIRED
                }
                throw OrbitCloudException(code, "Authentication failed ($status)")
            }
            402, 403 -> throw OrbitCloudException(
                OrbitCloudErrorCode.SYNC_NOT_ENABLED,
                "Cloud sync permission is not enabled for this account",
            )
            409, 412 -> throw OrbitCloudException(
                OrbitCloudErrorCode.CONFLICT_PRECONDITION,
                "Cloud vault changed on another device",
            )
            429 -> throw OrbitCloudException(
                OrbitCloudErrorCode.RATE_LIMITED,
                "Too many requests; please wait a moment",
            )
            else -> throw OrbitCloudException(
                OrbitCloudErrorCode.NETWORK_OR_SERVER,
                "Orbit Cloud returned HTTP $status",
                transientAvailability = status in setOf(502, 503, 504),
            )
        }
    }

    private suspend fun executeJsonRequest(
        path: String,
        method: String,
        token: String?,
        jsonBody: String?,
        isLogin: Boolean = false,
        isMfa: Boolean = false,
    ): RawHttpResponse {
        val headers = linkedMapOf("Accept" to "application/json")
        if (!token.isNullOrBlank()) {
            headers["Authorization"] = "Bearer $token"
        }
        val bodyBytes = jsonBody?.let {
            headers["Content-Type"] = "application/json"
            it.toByteArray(StandardCharsets.UTF_8)
        }
        val resp = executeRawRequest(path, method, headers, bodyBytes)
        if (resp.status == 404) {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Endpoint not found")
        }
        mapStatusErrorIfAny(resp.status, isLogin = isLogin, isMfa = isMfa)
        return resp
    }

    private suspend fun executeRawRequest(
        path: String,
        method: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray?,
    ): RawHttpResponse = withContext(Dispatchers.IO) {
        val url = URL(origin.trimEnd('/') + path)
        if (url.protocol != "https") {
            throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "HTTPS is strictly required")
        }
        val conn = openHttps(url).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 15_000
            readTimeout = 25_000
            useCaches = false
            for ((k, v) in headers) {
                setRequestProperty(k, v)
            }
        }
        suspendCancellableCoroutine { cont ->
            cont.invokeOnCancellation {
                Dispatchers.IO.dispatch(EmptyCoroutineContext, Runnable { runCatching { conn.disconnect() } })
            }
            try {
                if (!cont.isActive) return@suspendCancellableCoroutine
                if (bodyBytes != null) {
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(bodyBytes.size)
                    conn.outputStream.use { out ->
                        out.write(bodyBytes)
                        out.flush()
                    }
                }
                val status = conn.responseCode
                val responseHeaders = linkedMapOf<String, String>()
                for ((k, vals) in conn.headerFields) {
                    if (k != null && !vals.isNullOrEmpty()) {
                        responseHeaders[k.lowercase()] = vals.last()
                    }
                }
                val stream: InputStream? = if (status in 200..399) {
                    runCatching { conn.inputStream }.getOrNull()
                } else {
                    conn.errorStream
                }
                val bodyText = if (method == "HEAD" || stream == null) {
                    ""
                } else {
                    stream.use { readBoundedUtf8(it, MAX_RESPONSE_BYTES) }
                }
                cont.resume(RawHttpResponse(status, responseHeaders, bodyText))
            } catch (oce: OrbitCloudException) {
                cont.resumeWithException(oce)
            } catch (cancel: CancellationException) {
                cont.cancel(cancel)
            } catch (t: Exception) {
                cont.resumeWithException(OrbitCloudException(
                    OrbitCloudErrorCode.NETWORK_OR_SERVER,
                    t.message ?: "Network error",
                    transientAvailability = t is java.net.SocketTimeoutException || t is java.net.ConnectException ||
                        t is java.net.UnknownHostException || t is java.net.NoRouteToHostException,
                ))
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun readBoundedUtf8(stream: InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw OrbitCloudException(OrbitCloudErrorCode.NETWORK_OR_SERVER, "Response exceeded size limit")
            }
            out.write(buf, 0, n)
        }
        return out.toString(StandardCharsets.UTF_8.name())
    }

    private data class RawHttpResponse(
        val status: Int,
        val headersLower: Map<String, String>,
        val bodyText: String,
    ) {
        fun header(nameLower: String): String? = headersLower[nameLower.lowercase()]
    }

    companion object {
        const val DEFAULT_ORIGIN = CloudLoginChallenge.ORIGIN
        private val JSON_HEADERS = mapOf("Content-Type" to "application/json", "Accept" to "application/json", "Cache-Control" to "no-store")
        private const val BACKUP_PATH = "/api/sync/desktop/v1/vault"
        private const val MAX_BACKUP_BYTES = 12 * 1024 * 1024
        private const val MAX_RESPONSE_BYTES = 16 * 1024 * 1024
        private val STRONG_ETAG_REGEX = Regex("^\"[\\da-fA-F]{8}-[\\da-fA-F]{4}-[\\da-fA-F]{4}-[\\da-fA-F]{4}-[\\da-fA-F]{12}\"$")
        private val UUID_REGEX = Regex("^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
        private val TEAM_ID_REGEX = Regex("^t-[0-9a-f]{32}$")
        private val PROTECTION_DEVICE_ID_REGEX = Regex("^[a-f0-9]{48}$")
        private val PROTECTION_TICKET_REGEX = Regex("^[A-Za-z0-9_-]{43}$")
        private val VALID_ROLES = setOf("owner", "admin", "member", "viewer")
    }
}
