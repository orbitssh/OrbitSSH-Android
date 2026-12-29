package com.orbitssh.service.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uniffi.orbitssh_core.OrbitSftpDownloadInterface
import java.io.ByteArrayOutputStream
import java.io.IOException

@OptIn(ExperimentalCoroutinesApi::class)
class SftpStagingIntegrityTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeDownloadHandle(
        private val payload: ByteArray,
        private val declaredTotal: Long = payload.size.toLong(),
        private val failAfterBytes: Int? = null,
        private val finishError: Throwable? = null,
        private val chunkDelayMs: Long = 0L,
    ) : OrbitSftpDownloadInterface, AutoCloseable {
        private var offset = 0
        var streamClosed = false
        var handleClosed = false

        override fun totalBytes(): ULong = declaredTotal.toULong()

        override suspend fun readChunk(maxBytes: UInt): ByteArray {
            if (chunkDelayMs > 0L) delay(chunkDelayMs)
            val failAt = failAfterBytes
            if (failAt != null && offset >= failAt) {
                throw IOException("connection lost")
            }
            if (offset >= payload.size) return ByteArray(0)
            val remaining = payload.size - offset
            val limit = if (failAt != null) minOf(remaining, maxBytes.toInt(), maxOf(0, failAt - offset)) else minOf(remaining, maxBytes.toInt())
            val slice = payload.copyOfRange(offset, offset + limit)
            offset += limit
            return slice
        }

        override suspend fun finishVerified(): ULong {
            finishError?.let { throw it }
            if (offset.toLong() != declaredTotal) {
                throw IOException("Truncated SFTP download: expected $declaredTotal, got $offset")
            }
            return offset.toULong()
        }

        override suspend fun closeStream() {
            streamClosed = true
        }

        override fun close() {
            handleClosed = true
        }
    }

    @Test
    fun verifiedFullLengthDownloadCommitsExactBytesAndCleansStagingFile() = runTest {
        val stagingDir = tempFolder.newFolder("staging-ok")
        val payload = ByteArray(200 * 1024) { idx -> (idx * 31 + 7).toByte() }
        val handle = FakeDownloadHandle(payload)
        val out = ByteArrayOutputStream()
        val progress = mutableListOf<Pair<Long, Long>>()
        var cleanupCount = 0

        executeStagedVerifiedDownload(
            stagingDir = stagingDir,
            downloadHandle = handle,
            chunkBytes = 64 * 1024,
            onProgress = { transferred, total -> progress += transferred to total },
            openOutput = { out },
            onCleanupFailedOutput = { cleanupCount++ },
        )

        assertArrayEquals(payload, out.toByteArray())
        assertEquals(0, stagingDir.listFiles()?.size ?: 0)
        assertEquals(0, cleanupCount)
        assertTrue(handle.streamClosed)
        assertTrue(handle.handleClosed)
        assertEquals(0L to payload.size.toLong(), progress.first())
        assertEquals(payload.size.toLong() to payload.size.toLong(), progress.last())
    }

    @Test
    fun truncatedOrDisconnectedDownloadNeverWritesHalfFileAndCleansPlaceholder() = runTest {
        val payload = ByteArray(200 * 1024) { idx -> (idx % 251).toByte() }

        // Case 1: Mid-stream IOException after 96 KiB
        val stagingDisconnect = tempFolder.newFolder("staging-disconnect")
        val disconnectHandle = FakeDownloadHandle(
            payload = payload,
            failAfterBytes = 96 * 1024,
        )
        var disconnectOpenCalled = false
        var disconnectCleanup = 0
        val disconnectResult = runCatching {
            executeStagedVerifiedDownload(
                stagingDir = stagingDisconnect,
                downloadHandle = disconnectHandle,
                chunkBytes = 64 * 1024,
                openOutput = {
                    disconnectOpenCalled = true
                    ByteArrayOutputStream()
                },
                onCleanupFailedOutput = { disconnectCleanup++ },
            )
        }
        assertTrue(disconnectResult.isFailure)
        assertFalse(disconnectOpenCalled)
        assertEquals(0, stagingDisconnect.listFiles()?.size ?: 0)
        assertEquals(1, disconnectCleanup)
        assertTrue(disconnectHandle.streamClosed)
        assertTrue(disconnectHandle.handleClosed)

        // Case 2: finishVerified() rejects truncated EOF
        val stagingTruncated = tempFolder.newFolder("staging-truncated")
        val truncatedHandle = FakeDownloadHandle(
            payload = payload.copyOf(96 * 1024),
            declaredTotal = payload.size.toLong(),
            finishError = IOException("Truncated SFTP download"),
        )
        var truncatedOpenCalled = false
        var truncatedCleanup = 0
        val truncatedResult = runCatching {
            executeStagedVerifiedDownload(
                stagingDir = stagingTruncated,
                downloadHandle = truncatedHandle,
                chunkBytes = 64 * 1024,
                openOutput = {
                    truncatedOpenCalled = true
                    ByteArrayOutputStream()
                },
                onCleanupFailedOutput = { truncatedCleanup++ },
            )
        }
        assertTrue(truncatedResult.isFailure)
        assertFalse(truncatedOpenCalled)
        assertEquals(0, stagingTruncated.listFiles()?.size ?: 0)
        assertEquals(1, truncatedCleanup)
        assertTrue(truncatedHandle.streamClosed)
        assertTrue(truncatedHandle.handleClosed)
    }

    @Test
    fun serviceScopedTransferSurvivesUiScopeCancellation() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        val uiScope = CoroutineScope(SupervisorJob() + dispatcher)
        val stagingDir = tempFolder.newFolder("staging-service-scope")
        val payload = ByteArray(160 * 1024) { idx -> (idx xor 0x5A).toByte() }
        val handle = FakeDownloadHandle(payload, chunkDelayMs = 25L)
        val out = ByteArrayOutputStream()
        var completed = false
        var cleanupCount = 0

        try {
            serviceScope.launch {
                executeStagedVerifiedDownload(
                    stagingDir = stagingDir,
                    downloadHandle = handle,
                    chunkBytes = 64 * 1024,
                    openOutput = { out },
                    onCleanupFailedOutput = { cleanupCount++ },
                )
                completed = true
            }
            uiScope.launch {
                delay(10_000L)
            }
            // Cancel simulated UI Composable scope while transfer is still running
            uiScope.cancel()
            advanceUntilIdle()

            assertTrue(completed)
            assertArrayEquals(payload, out.toByteArray())
            assertEquals(0, stagingDir.listFiles()?.size ?: 0)
            assertEquals(0, cleanupCount)
        } finally {
            uiScope.cancel()
            serviceScope.cancel()
        }
    }
}
