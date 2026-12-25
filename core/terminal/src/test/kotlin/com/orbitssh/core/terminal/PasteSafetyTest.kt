package com.orbitssh.core.terminal

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasteSafetyTest {
    @Test
    fun flagsMultilinePasteForConfirmation() {
        assertFalse(PasteSafety.requiresConfirmation("docker ps"))
        assertTrue(PasteSafety.requiresConfirmation("systemctl reload nginx\ntail -n 20 /var/log/nginx/error.log"))
        assertTrue(PasteSafety.requiresConfirmation("echo hi\r"))
    }

    @Test
    fun blocksControlCharactersAndOversizedPayloads() {
        assertTrue(PasteSafety.isAllowedPlainText("echo hello\n"))
        assertFalse(PasteSafety.isAllowedPlainText("bad\u001b[2Jpayload"))
        assertFalse(PasteSafety.isAllowedPlainText("bad\u0000byte"))
        assertFalse(PasteSafety.isAllowedPlainText("a".repeat(PasteSafety.MAX_PASTE_CHARS + 1)))
    }
}
