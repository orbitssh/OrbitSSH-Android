package com.orbitssh.service.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

sealed interface SessionInputEvent {
    class Data(val bytes: ByteArray) : SessionInputEvent
    class Resize(val cols: Int, val rows: Int) : SessionInputEvent
}

/**
 * Serializes all terminal keystrokes, pastes, snippets, and PTY resize events for a single
 * SSH session through an unbounded FIFO [Channel] consumed by a single coroutine so rapid
 * typing on multi-threaded dispatchers can never reorder bytes on the wire.
 */
class SequentialSessionWriter(
    scope: CoroutineScope,
    private val onWriteBytes: suspend (ByteArray) -> Unit,
    private val onResizePty: suspend (cols: Int, rows: Int) -> Unit,
) {
    private val queue = Channel<SessionInputEvent>(Channel.UNLIMITED)

    private val consumerJob: Job = scope.launch {
        for (event in queue) {
            when (event) {
                is SessionInputEvent.Data -> runCatching { onWriteBytes(event.bytes) }
                is SessionInputEvent.Resize -> runCatching { onResizePty(event.cols, event.rows) }
            }
        }
    }

    fun enqueueBytes(bytes: ByteArray) {
        if (bytes.isEmpty()) return
        queue.trySend(SessionInputEvent.Data(bytes))
    }

    fun enqueueResize(cols: Int, rows: Int) {
        queue.trySend(SessionInputEvent.Resize(cols, rows))
    }

    suspend fun drainAndClose() {
        queue.close()
        consumerJob.join()
    }

    fun close() {
        queue.close()
    }
}
