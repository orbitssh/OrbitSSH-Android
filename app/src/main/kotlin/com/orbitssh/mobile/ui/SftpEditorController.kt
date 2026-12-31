package com.orbitssh.mobile.ui

import com.orbitssh.core.model.RemoteFileEntry
import com.orbitssh.service.session.SftpLegacyNonAtomicOverwriteRequiredException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class SftpEditorFailure { READ, SAVE }

// Deliberately in-memory only: do not add this state to a SavedStateHandle,
// rememberSaveable, a Bundle, disk, logs, or the alternate workspace.
data class SftpEditorDraft(
    val entry: RemoteFileEntry,
    val content: String = "",
    val loaded: Boolean = false,
    val busy: Boolean = true,
    val failure: SftpEditorFailure? = null,
    val errorDetail: String? = null,
    val legacyConfirmation: Boolean = false,
) {
    override fun toString(): String = "SftpEditorDraft(<redacted>)"
}

/** Retained by the Activity's ViewModel, not its composition or saved state. */
internal class SftpEditorController(
    private val scope: CoroutineScope,
    private val read: suspend (String, String) -> Result<String>,
    private val write: suspend (String, String, String, Boolean) -> Result<Unit>,
) {
    private val drafts = MutableStateFlow<Map<String, SftpEditorDraft>>(emptyMap())
    val state: StateFlow<Map<String, SftpEditorDraft>> = drafts.asStateFlow()
    private val jobs = mutableMapOf<String, Job>()
    private val requests = mutableMapOf<String, Long>()
    private var nextRequest = 0L

    fun open(sessionId: String, entry: RemoteFileEntry) {
        // Never silently replace an unsaved draft within the same session.
        if (drafts.value.containsKey(sessionId)) return
        val request = ++nextRequest
        requests[sessionId] = request
        drafts.update { it + (sessionId to SftpEditorDraft(entry)) }
        jobs[sessionId] = scope.launch {
            val result = try { read(sessionId, entry.path) }
            catch (e: CancellationException) { throw e }
            catch (e: Throwable) { Result.failure(e) }
            currentCoroutineContext().ensureActive()
            if (requests[sessionId] != request) return@launch
            change(sessionId) { draft ->
                result.fold(
                    onSuccess = { draft.copy(content = it, loaded = true, busy = false) },
                    onFailure = { failure ->
                        draft.copy(busy = false, failure = SftpEditorFailure.READ, errorDetail = failure.message)
                    },
                )
            }
        }
    }

    fun edit(sessionId: String, content: String) = change(sessionId) { draft ->
        if (draft.busy || !draft.loaded || draft.legacyConfirmation) draft
        else draft.copy(content = content, failure = null, errorDetail = null)
    }

    fun save(sessionId: String, allowLegacy: Boolean, onSaved: () -> Unit) {
        val draft = drafts.value[sessionId] ?: return
        if (draft.busy || !draft.loaded || draft.legacyConfirmation != allowLegacy) return
        val request = ++nextRequest
        requests[sessionId] = request
        change(sessionId) {
            it.copy(busy = true, failure = null, errorDetail = null, legacyConfirmation = false)
        }
        jobs[sessionId] = scope.launch {
            val result = try { write(sessionId, draft.entry.path, draft.content, allowLegacy) }
            catch (e: CancellationException) { throw e }
            catch (e: Throwable) { Result.failure(e) }
            currentCoroutineContext().ensureActive()
            if (requests[sessionId] != request) return@launch
            result.fold(
                onSuccess = {
                    erase(sessionId, cancelJob = false)
                    onSaved()
                },
                onFailure = { error ->
                    if (!allowLegacy && error is SftpLegacyNonAtomicOverwriteRequiredException) {
                        change(sessionId) { it.copy(busy = false, legacyConfirmation = true) }
                    } else {
                        change(sessionId) {
                            it.copy(busy = false, failure = SftpEditorFailure.SAVE, errorDetail = error.message)
                        }
                    }
                },
            )
        }
    }

    fun cancelLegacy(sessionId: String) = change(sessionId) {
        it.copy(legacyConfirmation = false)
    }

    fun close(sessionId: String) = erase(sessionId, cancelJob = true)

    fun retainOnly(activeSessionIds: Set<String>) {
        drafts.value.keys.filterNot(activeSessionIds::contains).forEach(::close)
    }

    fun clear() {
        requests.clear()
        jobs.values.forEach { it.cancel() }
        jobs.clear()
        drafts.value = emptyMap()
    }

    private fun erase(sessionId: String, cancelJob: Boolean) {
        requests.remove(sessionId)
        val job = jobs.remove(sessionId)
        if (cancelJob) job?.cancel()
        drafts.update { it - sessionId }
    }

    private fun change(sessionId: String, transform: (SftpEditorDraft) -> SftpEditorDraft) {
        drafts.update { current ->
            val draft = current[sessionId] ?: return@update current
            current + (sessionId to transform(draft))
        }
    }
}

internal fun transferFailureMessage(error: Throwable, fallback: String): String =
    error.message?.takeIf { it.isNotBlank() } ?: fallback
