package com.orbitssh.service.session

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Collections

class SequentialSessionWriterTest {
    @Test
    fun preservesStrictFifoOrderAcrossRapidWritesAndResizes() = runBlocking(Dispatchers.Default) {
        val events = Collections.synchronizedList(mutableListOf<String>())
        val writer = SequentialSessionWriter(
            scope = this,
            onWriteBytes = { bytes ->
                if (bytes[0].toInt() % 7 == 0) delay(2)
                events += "W:${bytes.decodeToString()}"
            },
            onResizePty = { cols, rows ->
                events += "R:${cols}x$rows"
            },
        )

        val expected = mutableListOf<String>()
        for (i in 0 until 120) {
            val payload = "k$i"
            expected += "W:$payload"
            writer.enqueueBytes(payload.encodeToByteArray())
            if (i == 50) {
                expected += "R:120x40"
                writer.enqueueResize(120, 40)
            }
        }
        writer.drainAndClose()

        assertEquals(expected, events)
    }
}
