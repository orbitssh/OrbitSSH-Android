package com.orbitssh.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SftpAndCloudModelTest {

    @Test
    fun formatsUnixPermissionsAndHiddenDotfilesAccurately() {
        val dir = RemoteFileEntry(
            name = ".ssh",
            path = "/home/ubuntu/.ssh",
            isDir = true,
            sizeBytes = 4096,
            permissions = 0x41C0, // 040700 -> drwx------
        )
        assertTrue(dir.isHidden)
        assertEquals("0700", dir.octalMode)
        assertEquals("drwx------", dir.symbolicPermissions)
        assertEquals("-", dir.formattedSize)

        val script = RemoteFileEntry(
            name = "deploy.sh",
            path = "/opt/deploy.sh",
            isDir = false,
            sizeBytes = 2048,
            permissions = 0x81ED, // 0100755 -> -rwxr-xr-x
        )
        assertFalse(script.isHidden)
        assertEquals("0755", script.octalMode)
        assertEquals("-rwxr-xr-x", script.symbolicPermissions)
        assertEquals("2 KB", script.formattedSize)
    }

    @Test
    fun computesTransferProgressFractionAndSummary() {
        val determinate = SftpTransferProgress(
            direction = SftpTransferDirection.UPLOAD,
            fileName = "backup.tar.gz",
            transferredBytes = 512 * 1024L,
            totalBytes = 1024 * 1024L,
        )
        assertEquals(0.5f, determinate.fraction!!, 0.001f)
        assertEquals("512 KB / 1.0 MB", determinate.summaryText)

        val unknownTotal = SftpTransferProgress(
            direction = SftpTransferDirection.DOWNLOAD,
            fileName = "stream.log",
            transferredBytes = 500L,
            totalBytes = 0L,
        )
        assertNull(unknownTotal.fraction)
        assertEquals("500 B", unknownTotal.summaryText)
    }

    @Test
    fun preservesCustomDesktopGroupsWhileEnforcingTeamRoleConnectGuard() {
        val custom = HostProfile(
            id = "h-1",
            name = "Tokyo Node",
            hostname = "10.0.1.9",
            group = HostGroup.PRODUCTION,
            customGroupRaw = "AWS/ap-northeast-1",
        )
        assertEquals("AWS/ap-northeast-1", custom.effectiveGroupRaw)

        val viewerHost = TeamSharedHost(
            teamId = "t-0123456789abcdef0123456789abcdef",
            teamName = "Core Infra",
            role = "viewer",
            hostId = "th-1",
            name = "Bastion",
            hostname = "10.0.0.1",
            username = "ops",
            hasCredential = true,
        )
        assertFalse("Viewer role must never allow opening SSH credentials", viewerHost.canConnectSsh)

        val memberHost = viewerHost.copy(role = "member")
        assertTrue(memberHost.canConnectSsh)
    }
}
