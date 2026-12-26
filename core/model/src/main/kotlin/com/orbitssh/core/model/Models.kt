package com.orbitssh.core.model

enum class HostGroup(val id: String) {
    ALL("all"),
    PRODUCTION("prod"),
    EDGE("edge"),
    DATABASE("db");

    companion object {
        fun fromId(id: String): HostGroup = entries.firstOrNull { it.id == id } ?: PRODUCTION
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
) {
    val trustKey: String
        get() = HostPolicy.canonicalTrustKey(hostname, port)
}

/**
 * Public/metadata view of an SSH key in UI state.
 * Raw private key bytes NEVER reside in this model; they are encrypted in `:core:storage`
 * and decrypted into a zeroizable [ByteArray] only during authentication.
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

data class PortForwardRule(
    val id: String,
    val name: String,
    val hostId: String,
    val bindHost: String = "127.0.0.1",
    val localPort: Int,
    val remoteHost: String,
    val remotePort: Int,
) {
    val summary: String
        get() = "$bindHost:$localPort → $remoteHost:$remotePort"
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
)

data class RemoteFileEntry(
    val name: String,
    val path: String,
    val isDir: Boolean,
    val sizeBytes: Long,
    val permissions: Int,
) {
    val formattedSize: String
        get() = when {
            isDir -> "-"
            sizeBytes < 1024 -> "$sizeBytes B"
            sizeBytes < 1024 * 1024 -> "${sizeBytes / 1024} KB"
            else -> String.format(java.util.Locale.US, "%.1f MB", sizeBytes / (1024.0 * 1024.0))
        }
}
