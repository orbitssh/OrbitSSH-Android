package com.orbitssh.mobile.ui

import com.orbitssh.mobile.cloud.OrbitCloudErrorCode
import com.orbitssh.mobile.cloud.OrbitCloudException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CloudErrorMessagesTest {
    private val errors = CloudErrorMessages(
        invalidCredentials = "凭据错误", invalidMfa = "验证码错误", sessionExpired = "登录过期",
        syncNotEnabled = "未启用同步", badMasterPassword = "主密码错误", conflict = "云端冲突",
        rateLimited = "请求频繁", duressProtectionPending = "保护等待",
        networkOrServer = "网络或服务错误", backupTooLarge = "备份过大", endpointNotFound = "找不到服务",
        httpFailure = { status -> "HTTP $status 请求失败" },
    )

    @Test
    fun httpStatusAndTransportFailuresUseSelectedLanguageInsteadOfRawEnglish() {
        assertEquals("找不到服务", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.NETWORK_OR_SERVER, "Endpoint not found", 404), errors))
        assertEquals("HTTP 503 请求失败", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.NETWORK_OR_SERVER, "Unexpected HTTP status", 503), errors))
        assertEquals("网络或服务错误", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.NETWORK_OR_SERVER, "Sensitive protocol detail"), errors))
        assertEquals("备份过大", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.BACKUP_TOO_LARGE, "Encrypted backup exceeds 12 MiB limit"), errors))
    }

    @Test
    fun retryMeaningRemainsBasedOnErrorCodeNotServerMessageOrHttpStatus() {
        assertEquals("云端冲突", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.CONFLICT_PRECONDITION, "translated arbitrary server text", 409), errors))
        assertEquals("凭据错误", mapCloudError(OrbitCloudException(
            OrbitCloudErrorCode.INVALID_CREDENTIALS, "arbitrary", 401), errors))
        assertNull(mapCloudError(IllegalStateException("non-cloud"), errors))
    }
}
