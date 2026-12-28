package com.orbitssh.core.model

object HostPolicy {
    fun canonicalTrustKey(hostname: String, port: Int): String {
        val normalized = hostname.trim().removePrefix("[").removeSuffix("]").lowercase()
        return "[$normalized]:$port"
    }

    fun isValidEndpoint(hostname: String, port: Int, username: String): Boolean {
        val cleanHost = hostname.trim()
        val cleanUser = username.trim()
        if (cleanHost.isEmpty() || cleanUser.isEmpty() || port !in 1..65535) return false
        if (cleanHost.any { it.isWhitespace() || it.isISOControl() || it in "/\\@?#" }) return false
        if (cleanUser.any { it.isISOControl() }) return false
        return true
    }

    fun isValidLocalForward(bindHost: String, localPort: Int, remoteHost: String, remotePort: Int): Boolean {
        return isValidForward(PortForwardType.LOCAL, bindHost, localPort, remoteHost, remotePort)
    }

    fun isValidForward(
        type: PortForwardType,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ): Boolean {
        val cleanBind = bindHost.trim()
        if (cleanBind.isEmpty() || cleanBind.any { it.isWhitespace() || it.isISOControl() }) return false
        return when (type) {
            PortForwardType.DYNAMIC -> localPort in 1024..65535
            PortForwardType.LOCAL -> {
                val cleanRemote = remoteHost.trim()
                cleanRemote.isNotEmpty() &&
                    !cleanRemote.any { it.isWhitespace() || it.isISOControl() } &&
                    localPort in 1024..65535 &&
                    remotePort in 1..65535
            }
            PortForwardType.REMOTE -> {
                val cleanTarget = remoteHost.trim()
                cleanTarget.isNotEmpty() &&
                    !cleanTarget.any { it.isWhitespace() || it.isISOControl() } &&
                    localPort in 1..65535 &&
                    remotePort in 1..65535
            }
        }
    }

    fun filterHosts(
        hosts: List<HostProfile>,
        filter: HostFilter,
        group: HostGroup,
        query: String,
    ): List<HostProfile> {
        val q = query.trim().lowercase()
        val filtered = hosts.filter { host ->
            if (filter == HostFilter.FAVORITES && !host.favorite) return@filter false
            if (filter == HostFilter.RECENT && (host.lastConnectedAt ?: 0L) <= 0L) return@filter false
            if (group != HostGroup.ALL && host.group != group) return@filter false
            if (q.isNotEmpty()) {
                val haystack = buildString {
                    append(host.name).append(' ')
                    append(host.hostname).append(' ')
                    append(host.username).append(' ')
                    append(host.tags.joinToString(" "))
                }.lowercase()
                if (q !in haystack) return@filter false
            }
            true
        }
        return if (filter == HostFilter.RECENT) {
            filtered.sortedByDescending { it.lastConnectedAt ?: 0L }
        } else {
            filtered
        }
    }

    fun evaluateHostKey(
        pins: Map<String, KnownHostPin>,
        trustKey: String,
        presentedFingerprint: String,
    ): HostKeyTrustOutcome {
        val pinned = pins[trustKey] ?: return HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION
        return if (pinned.fingerprintSha256 == presentedFingerprint) {
            HostKeyTrustOutcome.MATCHED_PIN
        } else {
            HostKeyTrustOutcome.KEY_CHANGED_BLOCKED
        }
    }
}
