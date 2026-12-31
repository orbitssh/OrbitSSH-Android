package com.orbitssh.mobile.ui

import com.orbitssh.mobile.cloud.OrbitCloudErrorCode
import com.orbitssh.mobile.cloud.OrbitCloudException

data class CloudErrorMessages(
    val invalidCredentials: String,
    val invalidMfa: String,
    val sessionExpired: String,
    val syncNotEnabled: String,
    val badMasterPassword: String,
    val conflict: String,
    val rateLimited: String,
    val duressProtectionPending: String = "Pending duress cloud protection must complete before syncing",
    val networkOrServer: String = "Could not complete the Orbit Cloud request. Try again later.",
    val backupTooLarge: String = "Encrypted cloud backup exceeds 12 MiB.",
    val endpointNotFound: String = "The Orbit Cloud service or requested item could not be found.",
    val httpFailure: (Int) -> String = { status -> "Orbit Cloud request failed (HTTP $status)." },
)

internal fun mapCloudError(err: Throwable, msgs: CloudErrorMessages): String? {
    val oce = err as? OrbitCloudException ?: return null
    return when (oce.code) {
        OrbitCloudErrorCode.INVALID_CREDENTIALS -> msgs.invalidCredentials
        OrbitCloudErrorCode.MFA_INVALID -> msgs.invalidMfa
        OrbitCloudErrorCode.SESSION_EXPIRED -> msgs.sessionExpired
        OrbitCloudErrorCode.SYNC_NOT_ENABLED -> msgs.syncNotEnabled
        OrbitCloudErrorCode.DECRYPT_FAILED -> msgs.badMasterPassword
        OrbitCloudErrorCode.CONFLICT_PRECONDITION -> msgs.conflict
        OrbitCloudErrorCode.RATE_LIMITED -> msgs.rateLimited
        OrbitCloudErrorCode.DURESS_PROTECTION_PENDING -> msgs.duressProtectionPending
        OrbitCloudErrorCode.BACKUP_TOO_LARGE -> msgs.backupTooLarge
        OrbitCloudErrorCode.NETWORK_OR_SERVER -> when (val status = oce.httpStatus) {
            404 -> msgs.endpointNotFound
            null -> msgs.networkOrServer
            else -> msgs.httpFailure(status)
        }
    }
}
