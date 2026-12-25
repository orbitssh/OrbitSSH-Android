package com.orbitssh.core.terminal

object PasteSafety {
    const val MAX_PASTE_CHARS = 8192

    fun isAllowedPlainText(text: String): Boolean {
        if (text.length > MAX_PASTE_CHARS) return false
        return text.none { ch ->
            ch.isISOControl() && ch != '\n' && ch != '\r' && ch != '\t'
        }
    }

    fun requiresConfirmation(text: String): Boolean {
        return text.contains('\n') || text.contains('\r')
    }
}
