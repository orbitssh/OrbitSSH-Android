package com.orbitssh.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostPolicyTest {
    @Test
    fun validatesEndpointsAndLocalForwards() {
        assertTrue(HostPolicy.isValidEndpoint("10.20.1.14", 22, "ops"))
        assertTrue(HostPolicy.isValidEndpoint("example.com", 2222, "root"))
        assertFalse(HostPolicy.isValidEndpoint("", 22, "root"))
        assertFalse(HostPolicy.isValidEndpoint("bad host", 22, "root"))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1", 0, "root"))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1", 70000, "root"))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1", 22, ""))
        assertFalse(HostPolicy.isValidEndpoint("10.0.0.1/path", 22, "root"))

        assertTrue(HostPolicy.isValidLocalForward("127.0.0.1", 5432, "db.internal", 5432))
        assertFalse(HostPolicy.isValidLocalForward("127.0.0.1", 80, "db.internal", 5432))
        assertFalse(HostPolicy.isValidLocalForward("", 5432, "db.internal", 5432))

        // Dynamic SOCKS5 (-D) requires unprivileged local bind port >= 1024 and ignores remote host/port
        assertTrue(HostPolicy.isValidForward(PortForwardType.DYNAMIC, "127.0.0.1", 1080, "", 0))
        assertFalse(HostPolicy.isValidForward(PortForwardType.DYNAMIC, "127.0.0.1", 80, "", 0))

        // Remote port forward (-R) listens on the remote SSH server (ports 1..65535 valid)
        assertTrue(HostPolicy.isValidForward(PortForwardType.REMOTE, "0.0.0.0", 80, "127.0.0.1", 8080))

        val socksRule = PortForwardRule("f1", "socks", "h1", "127.0.0.1", 1080, type = PortForwardType.DYNAMIC)
        assertEquals("-D 127.0.0.1:1080 (SOCKS5)", socksRule.summary)
    }

    @Test
    fun filtersFavoritesRecentsGroupsAndQueries() {
        val hosts = listOf(
            HostProfile("1", "prod-api", "10.0.0.1", 22, "ops", HostGroup.PRODUCTION, listOf("eu"), favorite = true, lastConnectedAt = 100L),
            HostProfile("2", "db-main", "10.0.0.2", 22, "postgres", HostGroup.DATABASE, listOf("pg"), favorite = false, lastConnectedAt = 300L),
            HostProfile("3", "edge-hk", "10.0.0.3", 22, "admin", HostGroup.EDGE, listOf("hk"), favorite = true, lastConnectedAt = null),
        )

        assertEquals(listOf("1", "3"), HostPolicy.filterHosts(hosts, HostFilter.FAVORITES, HostGroup.ALL, "").map { it.id })
        assertEquals(listOf("2", "1"), HostPolicy.filterHosts(hosts, HostFilter.RECENT, HostGroup.ALL, "").map { it.id })
        assertEquals(listOf("2"), HostPolicy.filterHosts(hosts, HostFilter.ALL, HostGroup.DATABASE, "pg").map { it.id })
    }

    @Test
    fun evaluatesTofuAndKeyChange() {
        val pins = mapOf(
            "[10.0.0.1]:22" to KnownHostPin("[10.0.0.1]:22", "ssh-ed25519", "SHA256:expected"),
        )
        assertEquals(HostKeyTrustOutcome.MATCHED_PIN, HostPolicy.evaluateHostKey(pins, "[10.0.0.1]:22", "SHA256:expected"))
        assertEquals(HostKeyTrustOutcome.KEY_CHANGED_BLOCKED, HostPolicy.evaluateHostKey(pins, "[10.0.0.1]:22", "SHA256:attacker"))
        assertEquals(HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION, HostPolicy.evaluateHostKey(pins, "[10.0.0.9]:22", "SHA256:new"))
    }
}
