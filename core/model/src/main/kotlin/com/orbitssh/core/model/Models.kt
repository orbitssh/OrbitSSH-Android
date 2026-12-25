package com.orbitssh.core.model

enum class WorkspaceSpace {
    PERSONAL,
    TEAM,
}

enum class HostGroup(val id: String) {
    ALL("all"),
    PRODUCTION("prod"),
    EDGE("edge"),
    DATABASE("db"),
}

enum class HostFilter {
    ALL,
    FAVORITES,
    RECENT,
}

enum class TerminalThemeId(val id: String, val displayName: String) {
    MIDNIGHT("midnight", "Midnight"),
    NORD("nord", "Nord"),
    SOLARIZED("solarized", "Solarized"),
}

enum class VaultSection {
    KEYCHAIN,
    SNIPPETS,
    FORWARDING,
}

enum class ForwardType(val code: String) {
    LOCAL("L"),
    REMOTE("R"),
    DYNAMIC("D"),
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
    val jumpHostLabel: String? = null,
    val space: WorkspaceSpace = WorkspaceSpace.PERSONAL,
) {
    val trustKey: String
        get() {
            val normalized = hostname.trim().removePrefix("[").removeSuffix("]").lowercase()
            return "[$normalized]:$port"
        }
}

data class KeychainKey(
    val id: String,
    val name: String,
    val algorithm: String,
    val fingerprintSha256: String,
    val publicKeyOpenSsh: String,
    val privateKeyOpenSsh: String = "",
)

data class KeychainPassword(
    val id: String,
    val name: String,
    val username: String,
    val updatedDate: String,
)

data class SnippetItem(
    val id: String,
    val title: String,
    val category: String,
    val command: String,
)

data class PortForwardRule(
    val id: String,
    val type: ForwardType,
    val summary: String,
    val hostLabel: String,
    val enabled: Boolean = false,
)

data class KnownHostPin(
    val trustKey: String,
    val algorithm: String,
    val fingerprintSha256: String,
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
