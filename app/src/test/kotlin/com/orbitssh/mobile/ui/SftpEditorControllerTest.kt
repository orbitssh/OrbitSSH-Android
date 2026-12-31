package com.orbitssh.mobile.ui

import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.service.session.SftpLegacyNonAtomicOverwriteRequiredException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SftpEditorControllerTest {
    private val entry = RemoteFileEntry("config", "/etc/config", false, 5, 384)

    @Test
    fun draftAndPendingLegacyConsentSurviveNewScreenObserverAndStaySessionScoped() = runTest {
        val saves = mutableListOf<Triple<String, String, Boolean>>()
        val controller = SftpEditorController(
            this,
            read = { id, _ -> Result.success("initial:$id") },
            write = { id, _, content, legacy ->
                saves.add(Triple(id, content, legacy))
                if (legacy) Result.success(Unit) else Result.failure(SftpLegacyNonAtomicOverwriteRequiredException())
            },
        )
        controller.open("a", entry)
        controller.open("b", entry)
        advanceUntilIdle()
        controller.edit("a", "secret unsaved draft")
        val firstScreen = controller.state.value
        // Closing/recreating the composition does not replace the retained controller.
        controller.open("a", entry)
        assertEquals(firstScreen, controller.state.value)
        assertEquals("secret unsaved draft", controller.state.value["a"]?.content)
        assertEquals("initial:b", controller.state.value["b"]?.content)
        assertFalse(controller.state.value.toString().contains("secret"))
        var saved = 0
        controller.save("a", false) { saved++ }
        advanceUntilIdle()
        assertTrue(controller.state.value["a"]!!.legacyConfirmation)
        assertEquals(0, saved)
        controller.save("a", true) { saved++ }
        advanceUntilIdle()
        assertEquals(listOf(
            Triple("a", "secret unsaved draft", false),
            Triple("a", "secret unsaved draft", true),
        ), saves)
        assertEquals(1, saved)
        assertNull(controller.state.value["a"])
        assertNotNull(controller.state.value["b"])
    }

    @Test
    fun actualClosedSessionPurgesOnlyItsDraft() = runTest {
        val controller = SftpEditorController(this, { _, _ -> Result.success("old") },
            { _, _, _, _ -> Result.success(Unit) })
        controller.open("a", entry)
        controller.open("b", entry)
        advanceUntilIdle()
        controller.retainOnly(setOf("b"))
        assertNull(controller.state.value["a"])
        assertNotNull(controller.state.value["b"])
    }

    @Test
    fun failedInitialReadCannotSubmitAnEmptyOverwrite() = runTest {
        var writes = 0
        val controller = SftpEditorController(this, { _, _ -> Result.failure(Exception()) },
            { _, _, _, _ -> writes++; Result.success(Unit) })
        controller.open("a", entry)
        advanceUntilIdle()
        val failure = controller.state.value["a"]!!
        assertFalse(failure.loaded)
        assertEquals(SftpEditorFailure.READ, failure.failure)
        controller.edit("a", "not allowed")
        controller.save("a", false) { fail("must not indicate success") }
        advanceUntilIdle()
        assertEquals(0, writes)
        assertEquals("", controller.state.value["a"]!!.content)
    }

    @Test
    fun failedSaveWithoutMessageKeepsDraftAndCanRetry() = runTest {
        var attempts = 0
        val controller = SftpEditorController(this, { _, _ -> Result.success("old") },
            { _, _, _, _ -> if (++attempts == 1) Result.failure(Exception()) else Result.success(Unit) })
        controller.open("a", entry)
        advanceUntilIdle()
        controller.edit("a", "new")
        var saved = 0
        controller.save("a", false) { saved++ }
        advanceUntilIdle()
        val draft = controller.state.value["a"]!!
        assertEquals("new", draft.content)
        assertEquals(SftpEditorFailure.SAVE, draft.failure)
        assertNull(draft.errorDetail)
        assertEquals(0, saved)
        controller.save("a", false) { saved++ }
        advanceUntilIdle()
        assertEquals(1, saved)
        assertNull(controller.state.value["a"])
    }

    @Test
    fun lockInvalidatesEvenLateReadAndDoesNotRepopulateNewWorkspace() = runTest {
        val unblock = CompletableDeferred<Unit>()
        val controller = SftpEditorController(this,
            { _, _ -> withContext(NonCancellable) { unblock.await(); Result.success("private old data") } },
            { _, _, _, _ -> Result.success(Unit) })
        controller.open("old", entry)
        runCurrent()
        controller.clear()
        assertTrue(controller.state.value.isEmpty())
        unblock.complete(Unit)
        advanceUntilIdle()
        assertTrue(controller.state.value.isEmpty())
    }

    @Test
    fun lockDropsPendingLegacyConsentAndCancelsStaleSaveCompletion() = runTest {
        val unblock = CompletableDeferred<Unit>()
        val controller = SftpEditorController(this, { _, _ -> Result.success("old data") },
            { _, _, _, legacy ->
                if (!legacy) Result.failure(SftpLegacyNonAtomicOverwriteRequiredException())
                else withContext(NonCancellable) { unblock.await(); Result.success(Unit) }
            })
        controller.open("a", entry)
        advanceUntilIdle()
        controller.save("a", false) { fail("not saved") }
        advanceUntilIdle()
        assertTrue(controller.state.value["a"]!!.legacyConfirmation)
        var saved = 0
        controller.save("a", true) { saved++ }
        runCurrent()
        controller.clear()
        unblock.complete(Unit)
        advanceUntilIdle()
        assertTrue(controller.state.value.isEmpty())
        assertEquals(0, saved)
    }

    @Test
    fun failureBannersDoNotClaimUploadOrDownloadSucceededForNullOrBlankMessage() {
        assertEquals("Upload failed", transferFailureMessage(Exception(), "Upload failed"))
        assertEquals("Download failed", transferFailureMessage(Exception(" "), "Download failed"))
        assertEquals("connection lost", transferFailureMessage(Exception("connection lost"), "Upload failed"))
    }
}
