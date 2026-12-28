package com.orbitssh.core.model

import java.util.Locale

enum class HostGroup(val id: String) {
    ALL("all"),
    PRODUCTION("prod"),
    EDGE("edge"),
    DATABASE("db");

    companion object {
        fun fromId(id: String): HostGroup {
            val clean = id.trim().lowercase(Locale.US)
            return when {
                clean == "all" -> ALL
                clean == "edge" || clean.contains("edge") -> EDGE
                clean == "db" || clean.contains("database") || clean.contains("db") -> DATABASE
                else -> PRODUCTION
            }
        }
    }
}

enum class HostFilter {
    ALL,
    FAVORITES,
    RECENT,
}

enum class TerminalThemeId(val id: String, val displayName: String) {
    MIDNIGHT("midnight", "Midnight"),
    NORD("nord", "Nord"),
    SOLARIZED("solarized", "Solarized");

    companion object {
        fun fromId(id: String): TerminalThemeId = entries.firstOrNull { it.id == id } ?: MIDNIGHT
    }
}

enum class VaultSection {
    KEYCHAIN,
    SNIPPETS,
    FORWARDING,
}

enum class HostKeyTrustOutcome {
    MATCHED_PIN,
    NEW_HOST_NEEDS_CONFIRMATION,
    KEY_CHANGED_BLOCKED,
}

data class HostProfile(
    val id: String,
    val name: String,
    val hostname: String,
    val port: Int = 22,
    val username: String = "root",
    val group: HostGroup = HostGroup.PRODUCTION,
    val tags: List<String> = emptyList(),
    val favorite: Boolean = false,
    val lastConnectedAt: Long? = null,
    val authKeyId: String? = null,
    val authPasswordId: String? = null,
    val jumpHostId: String? = null,
    val customGroupRaw: String? = null,
    val keepaliveIntervalSecs: Int = 15,
    val hasTotp: Boolean = false,
) {
    val trustKey: String
        get() = HostPolicy.canonicalTrustKey(hostname, port)

    val effectiveGroupRaw: String
        get() = customGroupRaw?.takeIf { it.isNotBlank() } ?: group.id
}

/**
 * Public/metadata view of an SSH key in UI state.
 * Raw private key bytes NEVER reside in this model; they are encrypted in `:core:storage`
 * and decrypted into a zeroizable [ByteArray] only during authentication or E2EE cloud sync.
 */
data class KeychainKey(
    val id: String,
    val name: String,
    val algorithm: String,
    val fingerprintSha256: String,
    val publicKeyOpenSsh: String,
)

/**
 * Public/metadata view of a saved SSH password in UI state.
 * Secret password bytes live exclusively encrypted inside `:core:storage`.
 */
data class KeychainPassword(
    val id: String,
    val name: String,
    val username: String,
    val updatedAtEpochMs: Long,
)

data class SnippetItem(
    val id: String,
    val title: String,
    val category: String,
    val command: String,
)

enum class SshKeyAlgorithmOption(val id: String, val displayLabel: String) {
    ED25519("ed25519", "Ed25519"),
    ECDSA_P256("ecdsa-p256", "ECDSA P-256"),
    RSA("rsa", "RSA 3072");
}

enum class PortForwardType(val wire: String) {
    LOCAL("local"),
    REMOTE("remote"),
    DYNAMIC("dynamic");

    companion object {
        fun fromWire(raw: String?): PortForwardType {
            val clean = raw?.trim()?.lowercase(Locale.US) ?: return LOCAL
            return entries.firstOrNull { it.wire == clean } ?: LOCAL
        }
    }
}

data class PortForwardRule(
    val id: String,
    val name: String,
    val hostId: String,
    val bindHost: String = "127.0.0.1",
    val localPort: Int,
    val remoteHost: String = "127.0.0.1",
    val remotePort: Int = 1080,
    val type: PortForwardType = PortForwardType.LOCAL,
) {
    val summary: String
        get() = when (type) {
            PortForwardType.LOCAL -> "-L $bindHost:$localPort → $remoteHost:$remotePort"
            PortForwardType.REMOTE -> "-R $bindHost:$localPort → $remoteHost:$remotePort"
            PortForwardType.DYNAMIC -> "-D $bindHost:$localPort (SOCKS5)"
        }
}

data class KnownHostPin(
    val trustKey: String,
    val algorithm: String,
    val fingerprintSha256: String,
    val pinnedAtEpochMs: Long = 0L,
)

data class AppPreferences(
    val terminalTheme: TerminalThemeId = TerminalThemeId.MIDNIGHT,
    val terminalFontSizeSp: Int = 13,
    val biometricEnabled: Boolean = false,
    val autoLockTimeoutSeconds: Int = 60,
    val sftpShowHiddenFiles: Boolean = false,
)

data class RemoteFileEntry(
    val name: String,
    val path: String,
    val isDir: Boolean,
    val sizeBytes: Long,
    val permissions: Int,
    val modifiedEpochSec: Long? = null,
) {
    val isHidden: Boolean
        get() = name.startsWith(".")

    val formattedSize: String
        get() = formatByteCount(sizeBytes, isDir)

    val octalMode: String
        get() = String.format(Locale.US, "%04o", permissions and 0xFFF)

    val symbolicPermissions: String
        get() {
            val m = permissions and 0x1FF
            if (m == 0) return if (isDir) "drwxr-xr-x" else "-rw-r--r--"
            val chars = CharArray(10)
            chars[0] = if (isDir) 'd' else '-'
            chars[1] = if ((m and 0x100) != 0) 'r' else '-'
            chars[2] = if ((m and 0x080) != 0) 'w' else '-'
            chars[3] = if ((m and 0x040) != 0) 'x' else '-'
            chars[4] = if ((m and 0x020) != 0) 'r' else '-'
            chars[5] = if ((m and 0x010) != 0) 'w' else '-'
            chars[6] = if ((m and 0x008) != 0) 'x' else '-'
            chars[7] = if ((m and 0x004) != 0) 'r' else '-'
            chars[8] = if ((m and 0x002) != 0) 'w' else '-'
            chars[9] = if ((m and 0x001) != 0) 'x' else '-'
            return String(chars)
        }

    companion object {
        fun formatByteCount(bytes: Long, isDir: Boolean = false): String = when {
            isDir -> "-"
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 -> "${bytes / 1024} KB"
            else -> String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
        }
    }
}

enum class SftpTransferDirection {
    UPLOAD,
    DOWNLOAD,
}

data class SftpTransferProgress(
    val direction: SftpTransferDirection,
    val fileName: String,
    val transferredBytes: Long,
    val totalBytes: Long,
) {
    val fraction: Float?
        get() = if (totalBytes > 0L) {
            (transferredBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
        } else {
            null
        }

    val summaryText: String
        get() = if (totalBytes > 0L) {
            "${RemoteFileEntry.formatByteCount(transferredBytes)} / ${RemoteFileEntry.formatByteCount(totalBytes)}"
        } else {
            RemoteFileEntry.formatByteCount(transferredBytes)
        }
}

/**
 * Orbit Cloud E2EE account metadata (strictly non-commercial: zero pricing/upgrade fields).
 */
data class OrbitCloudAccountState(
    val userId: String,
    val email: String,
    val syncAllowed: Boolean,
    val deviceId: String,
    val lastSyncedAtEpochMs: Long? = null,
    val lastSyncedEtag: String? = null,
    val lastSyncedVersion: Int? = null,
)

data class OrbitTeamSummary(
    val id: String,
    val name: String,
    val role: String,
)

data class TeamSharedHost(
    val teamId: String,
    val teamName: String,
    val role: String,
    val hostId: String,
    val name: String,
    val hostname: String,
    val port: Int = 22,
    val username: String,
    val hasCredential: Boolean,
) {
    val canConnectSsh: Boolean
        get() = role != "viewer" && hasCredential

    val trustKey: String
        get() = HostPolicy.canonicalTrustKey(hostname, port)
}

enum class DuressCloudAction(val wireMode: String, val hideHours: Int) {
    NONE("none", 0),
    HIDE_72H("hide", 72),
    PURGE("purge", 0);

    companion object {
        fun fromId(raw: String?): DuressCloudAction =
            entries.firstOrNull { it.name == raw } ?: NONE
    }
}

data class CloudBackupVersionItem(
    val revision: String,
    val version: Int,
    val sizeBytes: Long,
    val current: Boolean,
    val updatedBy: String?,
    val updatedAtEpochMs: Long?,
)

data class ServerStatsSnapshot(
    val kernel: String,
    val uptimeSummary: String,
    val loadAvg: String,
    val memTotalMb: Long,
    val memUsedMb: Long,
    val diskTotalGb: Double,
    val diskUsedGb: Double,
) {
    val memFraction: Float
        get() = if (memTotalMb > 0L) {
            (memUsedMb.toFloat() / memTotalMb.toFloat()).coerceIn(0f, 1f)
        } else {
            0f
        }

    val diskFraction: Float
        get() = if (diskTotalGb > 0.0) {
            (diskUsedGb / diskTotalGb).toFloat().coerceIn(0f, 1f)
        } else {
            0f
        }
}

data class ImportedSshConfigHost(
    val alias: String,
    val hostname: String,
    val port: Int,
    val username: String,
    val proxyJumpAlias: String?,
)
