package com.orbitssh.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostPolicyTest {
    private val sampleHosts = listOf(
        HostProfile("1", "prod-api-01", "10.20.1.14", 22, "ops", HostGroup.PRODUCTION, listOf("api"), favorite = true, lastConnectedAt = 100L),
        HostProfile("2", "db-replica-02", "10.20.4.55", 22, "postgres", HostGroup.DATABASE, listOf("pg"), favorite = false, lastConnectedAt = 300L),
        HostProfile("3", "edge-gw-tokyo", "172.104.92.11", 2222, "admin", HostGroup.EDGE, listOf("nginx"), favorite = true, lastConnectedAt = null),
        HostProfile("4", "team-core", "10.88.0.10", 22, "sre", HostGroup.PRODUCTION, listOf("team"), space = WorkspaceSpace.TEAM),
    )

    @Test
    fun validatesEndpointsStrictly() {
        assertTrue(HostPolicy.isValidEndpoint("10.20.1.14", 22, "ops"))
        assertTrue(HostPolicy.isValidEndpoint("[2001:db8::1]", 2222, "root"))
        assertFalse(HostPolicy.isValidEndpoint("", 22, "ops"))
        assertFalse(HostPolicy.isValidEndpoint("host/path", 22, "ops"))
        assertFalse(HostPolicy.isValidEndpoint("user@host", 22, "ops"))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1", 0, "ops"))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1", 70000, "ops"))
    }

    @Test
    fun filtersBySpaceFavoriteGroupAndSearch() {
        assertEquals(3, HostPolicy.filterHosts(sampleHosts, WorkspaceSpace.PERSONAL, HostFilter.ALL, HostGroup.ALL, "").size)
        assertEquals(listOf("1", "3"), HostPolicy.filterHosts(sampleHosts, WorkspaceSpace.PERSONAL, HostFilter.FAVORITES, HostGroup.ALL, "").map { it.id })
        assertEquals(listOf("2", "1"), HostPolicy.filterHosts(sampleHosts, WorkspaceSpace.PERSONAL, HostFilter.RECENT, HostGroup.ALL, "").map { it.id })
        assertEquals(listOf("3"), HostPolicy.filterHosts(sampleHosts, WorkspaceSpace.PERSONAL, HostFilter.ALL, HostGroup.EDGE, "nginx").map { it.id })
        assertEquals(listOf("4"), HostPolicy.filterHosts(sampleHosts, WorkspaceSpace.TEAM, HostFilter.ALL, HostGroup.ALL, "").map { it.id })
    }

    @Test
    fun enforcesTofuAndHardBlocksKeyChange() {
        val pins = mapOf(
            "[10.20.1.14]:22" to KnownHostPin("[10.20.1.14]:22", "ssh-ed25519", "SHA256:expected"),
        )
        assertEquals(HostKeyTrustOutcome.MATCHED_PIN, HostPolicy.evaluateHostKey(pins, "[10.20.1.14]:22", "SHA256:expected"))
        assertEquals(HostKeyTrustOutcome.KEY_CHANGED_BLOCKED, HostPolicy.evaluateHostKey(pins, "[10.20.1.14]:22", "SHA256:tampered"))
        assertEquals(HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION, HostPolicy.evaluateHostKey(pins, "[198.51.100.42]:22", "SHA256:new"))
    }
}
