package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import java.net.Socket
import java.net.SocketException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout

/** Closing a connection whose peer reads slowly or not at all, on ktor's sockets. */
class StalledPeerCloseTest {
    private fun withPeer(block: suspend (peer: Socket, connection: ByteStreamConnection) -> Unit) = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        try {
            Socket("127.0.0.1", listener.localEndpoint.port).use { peer ->
                peer.soTimeout = 10_000
                block(peer, assertIs<ByteStreamConnection>(listener.accept()))
            }
        } finally {
            listener.close()
        }
    }

    /**
     * An attacker who makes the server write, stops reading and breaks the protocol, must not keep the socket and the
     * megabytes queued for it: after the limit the connection is reset, and nothing of it is left.
     */
    @Test
    fun aPeerThatNeverReadsIsResetAfterTheLimit() = withPeer { peer, connection ->
        coroutineScope {
            val writing = launch { runCatching { repeat(20) { connection.write(ByteArray(1_000_000)) } } }
            delay(0.3.seconds)
            assertTrue(writing.isActive, "the peer does not read")
            val start = TimeSource.Monotonic.markNow()
            withTimeout(8.seconds) {
                connection.close()
                writing.join()
            }
            assertTrue(start.elapsedNow() >= 4.seconds, "it had its time: ${start.elapsedNow()}")
        }
        // A reset, not the end of the stream: the socket is gone, and what the system had queued for it too.
        assertFailsWith<SocketException> { peer.getInputStream().readAllBytes() }
    }

    @Test
    fun aSlowReaderStillGetsEverything() = withPeer { peer, connection ->
        val data = ByteArray(3_000_000) { (it * 31).toByte() }
        coroutineScope {
            launch {
                connection.write(data)
                connection.close()
            }
            val input = peer.getInputStream()
            val received = ByteArray(data.size)
            for (start in received.indices step 300_000) {
                delay(20.milliseconds)
                assertEquals(300_000, input.readNBytes(received, start, 300_000))
            }
            assertContentEquals(data, received)
            assertEquals(-1, input.read())
        }
    }

    /** One coroutine writes while another closes: a message that waits for the peer is finished, and no other goes out. */
    @Test
    fun aMessageBeingWrittenIsFinishedBeforeTheClose() = withPeer { peer, connection ->
        coroutineScope {
            var written = 0
            val writing = launch { runCatching { repeat(20) { connection.write(ByteArray(1_000_000)).also { written++ } } } }
            delay(0.3.seconds)
            assertTrue(writing.isActive, "the peer does not read")
            val closing = launch { connection.close() }
            delay(0.1.seconds)
            val received = peer.getInputStream().readAllBytes().size
            writing.join()
            closing.join()
            assertEquals(written * 1_000_000, received, "what arrived is what was written")
        }
    }

    /** As in `finally`, where a caller that is cancelled must neither wait nor fail; the close goes on without it. */
    @Test
    fun aCancelledCallerLeavesAtOnceAndTheConnectionStillCloses() = withPeer { peer, connection ->
        coroutineScope {
            val writing = launch { runCatching { repeat(20) { connection.write(ByteArray(1_000_000)) } } }
            delay(0.3.seconds)
            var isDone = false
            val start = TimeSource.Monotonic.markNow()
            launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    awaitCancellation()
                } finally {
                    connection.close()
                    isDone = true
                }
            }.cancelAndJoin()
            assertTrue(isDone, "the rest of the clean-up ran")
            assertTrue(start.elapsedNow() < 2.seconds, "${start.elapsedNow()}")
            // Waits for the close that began before.
            withTimeout(8.seconds) { connection.close() }
            writing.join()
        }
        assertFailsWith<SocketException> { peer.getInputStream().readAllBytes() }
    }

    @Test
    fun closingTwiceWaitsForTheSameClose() = withPeer { peer, connection ->
        coroutineScope {
            repeat(5) { launch { connection.close() } }
        }
        assertEquals(-1, peer.getInputStream().read())
        assertEquals(-1, connection.read(ByteArray(1), 0, 1))
        failureOf { connection.write(byteArrayOf(1)) }
    }
}
