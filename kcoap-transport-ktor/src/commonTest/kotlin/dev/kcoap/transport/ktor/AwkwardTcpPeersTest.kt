package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/** What a TCP peer, or the application at an awkward moment, can do to the listener and its connections. */
class AwkwardTcpPeersTest {
    /** Runs [block] with a listener and closes it. */
    private fun listening(block: suspend CoroutineScope.(KtorTcpListener) -> Unit) = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        try {
            coroutineScope { block(listener) }
        } finally {
            listener.close()
        }
    }

    private suspend fun KtorTcpListener.acceptStream(): ByteStreamConnection = assertIs<ByteStreamConnection>(accept())

    /** How a read ends: "end" of the stream, "bytes", or the failure. A connection must not fail as a cancellation. */
    private suspend fun ByteStreamConnection.readOutcome(): String = try {
        if (read(ByteArray(100), 0, 100) < 0) "end" else "bytes"
    } catch (e: CancellationException) {
        throw AssertionError("A closed socket is no cancellation", e)
    } catch (e: Exception) {
        "failure"
    }

    /** Port scanners and load balancers do this all the time. */
    @Test
    fun aPeerThatResetsBeforeItIsAcceptedDoesNotEndTheListener() = listening { listener ->
        repeat(5) { connectRaw(listener.localEndpoint).reset() }
        delay(0.1.seconds)
        val peer = connectRaw(listener.localEndpoint)
        peer.send(byteArrayOf(7))
        val outcomes = mutableListOf<String>()
        // The systems differ in whether they hand a connection out that was reset in the queue.
        while (outcomes.lastOrNull() != "bytes") {
            val connection = listener.acceptStream()
            outcomes += connection.readOutcome()
            connection.close()
        }
        assertEquals(emptyList(), outcomes.dropLast(1) - setOf("failure", "end"), "$outcomes")
        peer.close()
    }

    @Test
    fun aPeerThatClosesHalfWayThroughAMessageIsReportedAsTheEnd() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        peer.send(ByteArray(10) { it.toByte() })
        peer.shutdownOutput()
        assertContentEquals(ByteArray(10) { it.toByte() }, connection.readExactly(10))
        assertEquals("end", connection.readOutcome())
        assertEquals("end", connection.readOutcome(), "and stays the end")
        // Half closed: this side still sends (RFC 9293 §3.6).
        connection.write(byteArrayOf(1, 2, 3))
        connection.close()
        assertContentEquals(byteArrayOf(1, 2, 3), peer.receive(4))
        peer.close()
    }

    /** Writing to it raises SIGPIPE on the native targets, which would end the process. */
    @Test
    fun aPeerThatResetsHalfWayThroughAMessageFailsReadAndWrite() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        peer.send(ByteArray(10))
        connection.readExactly(10)
        peer.reset()
        assertEquals("failure", connection.readOutcome())
        // The first writes may still go into a buffer.
        failureOf { withTimeout(5.seconds) { while (true) connection.write(ByteArray(1000)) } }
        connection.close()
        connection.close()
    }

    @Test
    fun aResetThatCameBeforeTheReadIsNoEndOfTheStream() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        peer.send(ByteArray(10))
        connection.readExactly(10)
        peer.reset()
        delay(0.2.seconds)
        assertEquals("failure", connection.readOutcome())
        connection.close()
    }

    @Test
    fun singleBytesArriveInOrder() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        coroutineScope {
            val received = async { connection.readExactly(300) }
            repeat(300) { peer.send(byteArrayOf(it.toByte())) }
            assertContentEquals(ByteArray(300) { it.toByte() }, received.await())
        }
        peer.close()
        connection.close()
    }

    /** More than any socket buffer holds, so reads and writes have to wait for one another. */
    @Test
    fun megabytesTravelBothWaysAtOnce() = listening { listener ->
        val connector = KtorTcpConnector()
        try {
            val client = assertIs<ByteStreamConnection>(connector.connect(listener.localEndpoint))
            val server = listener.acceptStream()
            val data = ByteArray(20_000_000) { (it * 31 + it / 256).toByte() }
            withTimeout(15.seconds) {
                coroutineScope {
                    launch { client.write(data) }
                    launch { server.write(data) }
                    val atServer = async { server.readExactly(data.size) }
                    assertContentEquals(data, client.readExactly(data.size))
                    assertContentEquals(data, atServer.await())
                }
            }
            client.close()
            server.close()
        } finally {
            connector.close()
        }
    }

    /**
     * close() may come while a message is still in the system's buffer, and with bytes from the peer unread: a system
     * resets a connection that is closed with some, and drops the rest of the message. Whether ktor has read them by
     * then is a matter of luck, about one time in ten it has not, hence the many rounds.
     */
    @Test
    fun whatWasWrittenBeforeCloseArrives() = listening { listener ->
        val message = ByteArray(200_000) { it.toByte() }
        repeat(100) {
            val peer = connectRaw(listener.localEndpoint)
            val connection = listener.acceptStream()
            peer.send(ByteArray(100))
            connection.write(message)
            peer.send(ByteArray(100))
            val closing = launch(Dispatchers.IO) { connection.close() }
            assertContentEquals(message, peer.receive(200_001))
            peer.close()
            closing.join()
        }
    }

    /** A peer that is in the middle of something hears of the close a round trip later, and must still read why. */
    @Test
    fun whatWasWrittenBeforeCloseArrivesAtAPeerThatStillSends() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        connection.write(byteArrayOf(1, 2, 3))
        val closing = launch(Dispatchers.IO) { connection.close() }
        repeat(5) {
            delay(20.milliseconds)
            peer.send(ByteArray(10_000))
        }
        // receive() throws for a connection that was reset, which some systems do not even wait with until the bytes are read.
        assertContentEquals(byteArrayOf(1, 2, 3), peer.receive(4))
        peer.close()
        closing.join()
    }

    @Test
    fun aPeerThatDoesNotCloseHoldsUpCloseForAMomentOnly() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        connection.write(byteArrayOf(1))
        val duration = measureTime { connection.close() }
        assertTrue(duration < 5.seconds, "$duration")
        peer.close()
    }

    @Test
    fun closingAConnectionEndsItsWaitingRead() = listening { listener ->
        val peer = connectRaw(listener.localEndpoint)
        val connection = listener.acceptStream()
        coroutineScope {
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { connection.readOutcome() }
            delay(0.1.seconds)
            connection.close()
            withTimeout(5.seconds) { waiting.await() }
        }
        assertEquals("end", connection.readOutcome(), "closed by this side")
        failureOf { connection.write(byteArrayOf(1)) }
        peer.close()
    }

    /** The application owns the selector it passes, and may close it first. */
    @Test
    fun closingTheSelectorFailsWhatWaitsOnIt() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = KtorTcpListener.bind("127.0.0.1", selector = selector)
        val connector = KtorTcpConnector(selector)
        val connection = assertIs<ByteStreamConnection>(connector.connect(listener.localEndpoint))
        val accepted = listener.acceptStream()
        coroutineScope {
            val reading = async(start = CoroutineStart.UNDISPATCHED) { failureOf { connection.readExactly(1) } }
            val accepting = async(start = CoroutineStart.UNDISPATCHED) { failureOf { listener.accept() } }
            delay(0.1.seconds)
            selector.close()
            withTimeout(5.seconds) { awaitAll(reading, accepting) }
        }
        failureOf { withTimeout(5.seconds) { connector.connect(listener.localEndpoint) } }
        connection.close()
        accepted.close()
        listener.close()
        connector.close()
    }

    @Test
    fun closingTheListenerEndsAWaitingAccept() = listening { listener ->
        coroutineScope {
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { listener.accept() }
            delay(0.1.seconds)
            listener.close()
            assertNull(withTimeout(5.seconds) { waiting.await() })
        }
        assertFailsWith<Exception> { connectRaw(listener.localEndpoint).close() }
    }

    /** The address is one for documentation (RFC 3849), which nothing answers for. ktor's native sockets connect to ::. */
    @Test
    fun aConnectionToAnotherIpv6HostDoesNotOpenToThisOne() = real {
        val listener = KtorTcpListener.bind("::")
        val connector = KtorTcpConnector()
        try {
            val connection = withTimeoutOrNull(1.seconds) {
                runCatching { connector.connect(Endpoint.Tcp("2001:db8::1", listener.localEndpoint.port)) }.getOrNull()
            }
            assertNull(connection)
        } finally {
            listener.close()
            connector.close()
        }
    }

    /**
     * The side that closes first keeps the connection in TIME_WAIT (RFC 9293 §3.3.2), which here is the server, as
     * when it restarts. Its port must be free all the same.
     */
    @Test
    fun aRestartedListenerBindsItsPortAtOnce() = real {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            var port = 0
            repeat(50) { round ->
                val listener = KtorTcpListener.bind("127.0.0.1", port, selector.takeIf { round % 2 == 0 })
                port = listener.localEndpoint.port
                val peer = connectRaw(listener.localEndpoint)
                val connection = assertNotNull(listener.accept())
                connection.close()
                assertEquals(0, peer.receive(1).size)
                peer.close()
                listener.close()
            }
        } finally {
            selector.close()
        }
    }
}
