package com.orbitssh.mobile.ui

import com.orbitssh.core.bridge.OrbitCoreBridge
import com.orbitssh.core.model.HostFilter
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostKeyTrustOutcome
import com.orbitssh.core.model.WorkspaceSpace
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OrbitViewModelTest {
    @Test
    fun filtersHostsAcrossSpaceFavoritesAndQuery() {
        val vm = OrbitViewModel(OrbitCoreBridge())
        assertEquals(4, vm.state.value.visibleHosts.size)

        vm.setHostFilter(HostFilter.FAVORITES)
        assertEquals(2, vm.state.value.visibleHosts.size)

        vm.setHostFilter(HostFilter.ALL)
        vm.setHostGroup(HostGroup.DATABASE)
        vm.setHostQuery("replica")
        assertEquals(listOf("db-replica-02"), vm.state.value.visibleHosts.map { it.name })

        vm.toggleHostSpace()
        assertEquals(WorkspaceSpace.TEAM, vm.state.value.hostSpace)
        vm.setHostQuery("")
        assertEquals(listOf("core-ingress-01"), vm.state.value.visibleHosts.map { it.name })
    }

    @Test
    fun enforcesTofuAndKeyChangeBlocking() {
        val vm = OrbitViewModel(OrbitCoreBridge())
        assertEquals(
            HostKeyTrustOutcome.MATCHED_PIN,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:9xK2vQp7mR8nL4tY6wZ1bC3dF5gH0jN2eA7uP9qS000"),
        )
        assertEquals(
            HostKeyTrustOutcome.KEY_CHANGED_BLOCKED,
            vm.checkHostKey("[10.20.1.14]:22", "SHA256:tampered"),
        )
        assertEquals(
            HostKeyTrustOutcome.NEW_HOST_NEEDS_CONFIRMATION,
            vm.checkHostKey("[198.51.100.42]:22", "SHA256:first-seen"),
        )
        vm.pinHostKey("[198.51.100.42]:22", "ssh-ed25519", "SHA256:first-seen")
        assertEquals(
            HostKeyTrustOutcome.MATCHED_PIN,
            vm.checkHostKey("[198.51.100.42]:22", "SHA256:first-seen"),
        )
    }

    @Test
    fun alternateWorkspaceHidesPrimaryHostsAndResetsSessions() {
        val vm = OrbitViewModel(OrbitCoreBridge())
        vm.setActiveSession("s1")
        vm.unlockWithAlternate()
        assertTrue(vm.state.value.alternateWorkspaceActive)
        assertTrue(vm.state.value.visibleHosts.isEmpty())
        assertEquals(null, vm.state.value.activeSessionId)
        assertEquals(MainTab.HOSTS, vm.state.value.currentTab)
    }
}
