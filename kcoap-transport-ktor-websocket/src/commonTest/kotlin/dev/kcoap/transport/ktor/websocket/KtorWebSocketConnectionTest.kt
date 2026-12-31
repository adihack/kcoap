package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.client.plugins.websocket.WebSocketException
import io.ktor.utils.io.InternalAPI
import io.ktor.websocket.CloseReason
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.FrameTooBigException
import io.ktor.websocket.WebSocketExtension
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.readReason
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest

class KtorWebSocketConnectionTest {
    /** A WebSocket session whose frames the test writes and reads. */
    private open class FakeSession(final override val outgoing: Channel<Frame> = Channel(Channel.UNLIMITED)) : WebSocketSession {
        final override val coroutineContext: CoroutineContext = Job()
        override var masking: Boolean = false
        override var maxFrameSize: Long = Long.MAX_VALUE
        final override val incoming = Channel<Frame>(Channel.UNLIMITED)
        override val extensions: List<WebSocketExtension<*>> = emptyList()

        override suspend fun flush() {}

        @Deprecated("Use cancel() instead.", replaceWith = ReplaceWith("cancel()"))
        override fun terminate() {}
    }

    /** One that knows how it was closed, as those of ktor's plugins do. */
    private class FakeDefaultSession(outgoing: Channel<Frame> = Channel(Channel.UNLIMITED)) : FakeSession(outgoing), DefaultWebSocketSession {
        override var pingIntervalMillis = 0L
        override var timeoutMillis = 0L
        override val closeReason = CompletableDeferred<CloseReason?>()

        @InternalAPI
        override fun start(negotiatedExtensions: List<WebSocketExtension<*>>) {}

        fun closedWith(reason: CloseReason?) {
            closeReason.complete(reason)
            incoming.close()
        }
    }

    private suspend fun failureOf(connection: KtorWebSocketConnection): String =
        assertFailsWith<WebSocketException> { connection.receive() }.message.orEmpty()

    private val peer = Endpoint.WebSocket.of("192.0.2.1", 80)

    /** RFC 8323 §4.2: every message is one binary frame. */
    @Test
    fun rfc8323Section4_2MessagesAreBinaryFrames() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        assertEquals(peer, connection.remote)
        assertEquals(PeerIdentity.None, connection.peerIdentity)

        connection.send(byteArrayOf(1, 2, 3))
        val sent = assertIs<Frame.Binary>(session.outgoing.receive())
        assertTrue(sent.fin)
        assertContentEquals(byteArrayOf(1, 2, 3), sent.data)

        session.incoming.send(Frame.Binary(true, byteArrayOf(4, 5)))
        assertContentEquals(byteArrayOf(4, 5), connection.receive())
        assertEquals("KtorWebSocketConnection($peer)", connection.toString())
    }

    /** RFC 8323 §4.2 by RFC 6455 §5.4: a fragmented message is reassembled; control frames in between are skipped. */
    @Test
    fun rfc8323Section4_2FragmentedMessagesAreReassembled() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        session.incoming.send(Frame.Binary(false, byteArrayOf(1, 2)))
        session.incoming.send(Frame.Ping(byteArrayOf()))
        session.incoming.send(Frame.Binary(false, byteArrayOf(3)))
        session.incoming.send(Frame.Binary(true, byteArrayOf(4)))
        assertContentEquals(byteArrayOf(1, 2, 3, 4), connection.receive())
    }

    /** RFC 8323 §4.2: a text frame is not CoAP; the WebSocket closes with 1003 and the connection ends. */
    @Test
    fun textFramesCloseTheConnection() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        session.incoming.send(Frame.Text("hello"))
        assertEquals("The peer sent a text frame, and CoAP uses binary ones (RFC 8323 §4.2)", failureOf(connection))
        val close = assertIs<Frame.Close>(session.outgoing.receive())
        assertEquals(CloseReason.Codes.CANNOT_ACCEPT.code, close.readReason()?.code)
    }

    @Test
    fun theEndOfTheSessionIsTheEndOfTheConnection() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        connection.close()
        assertEquals(CloseReason.Codes.NORMAL.code, (session.outgoing.receive() as Frame.Close).readReason()?.code)
        session.outgoing.close()
        connection.close()
        session.incoming.close()
        assertNull(connection.receive())
    }

    /** RFC 6455 §7.4.1: 1000 is the normal end, and the reason of every other one is worth knowing. */
    @Test
    fun rfc6455Section7_4_1ACloseCodeIsTheReasonOfTheEnd() = runTest {
        for ((reason, expected) in listOf(
            CloseReason(CloseReason.Codes.PROTOCOL_ERROR, "bad mask") to "The peer closed the WebSocket with 1002 PROTOCOL_ERROR: bad mask",
            CloseReason(CloseReason.Codes.TOO_BIG, "") to "The peer closed the WebSocket with 1009 TOO_BIG",
            CloseReason(CloseReason.Codes.GOING_AWAY, "restart") to "The peer closed the WebSocket with 1001 GOING_AWAY: restart",
            CloseReason(4000, "not today") to "The peer closed the WebSocket with 4000: not today",
            CloseReason(1006, "Connection was closed without close frame") to "The WebSocket was lost without a Close frame",
            null to "The WebSocket was lost without a Close frame",
        )) {
            val session = FakeDefaultSession()
            session.closedWith(reason)
            assertEquals(expected, failureOf(KtorWebSocketConnection(session, peer)))
        }
        val session = FakeDefaultSession()
        session.closedWith(CloseReason(CloseReason.Codes.NORMAL, "done"))
        assertNull(KtorWebSocketConnection(session, peer).receive())
    }

    /** A session outside ktor's plugins does not know how it closed, so the end of its frames is no failure. */
    @Test
    fun theEndOfARawSessionIsNoFailure() = runTest {
        val session = FakeSession()
        session.incoming.close()
        assertNull(KtorWebSocketConnection(session, peer).receive())
    }

    /** ktor ends the frames of a broken connection with a CancellationException, and nobody cancelled the caller. */
    @Test
    fun aLostConnectionIsAFailureAndNoCancellation() = runTest {
        for ((cause, expected) in listOf(
            CancellationException("closed", IllegalStateException("Connection reset")) to "The WebSocket was lost: Connection reset",
            CancellationException("closed", null) to "The WebSocket was lost: closed",
            IllegalStateException("no such opcode") to "The WebSocket failed: no such opcode",
        )) {
            val session = FakeDefaultSession()
            session.incoming.close(cause)
            assertEquals(expected, failureOf(KtorWebSocketConnection(session, peer)))
        }
    }

    /** How a WebSocket ends that this side closes is no failure, whatever ktor makes of it. */
    @Test
    fun afterACloseOnThisSideTheEndIsNoFailure() = runTest {
        val session = FakeDefaultSession()
        val connection = KtorWebSocketConnection(session, peer)
        connection.close()
        session.closeReason.complete(null)
        session.incoming.close(CancellationException("closed", IllegalStateException("Broken pipe")))
        assertNull(connection.receive())
    }

    /** A frame limit follows the endpoint's Max-Message-Size, with room for an Abort that says what was wrong. */
    @Test
    fun theFrameLimitFollowsTheLargestMessage() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        connection.limitMessageSize(1152)
        assertEquals(64L * 1024, session.maxFrameSize)
        connection.limitMessageSize(8L shl 20)
        assertEquals(8L shl 20, session.maxFrameSize)
        session.incoming.close(FrameTooBigException(9L shl 20))
        assertEquals("The peer sent a frame above ${8L shl 20} bytes", failureOf(connection))
    }

    /** ktor's Js and OkHttp engines throw when the limit is set; the endpoint checks each message by itself too. */
    @Test
    fun anEngineWithoutAFrameLimitKeepsItsOwn() = runTest {
        val session = object : FakeSession() {
            override var maxFrameSize: Long
                get() = Long.MAX_VALUE
                set(_) = throw WebSocketException("Max frame size switch is not supported in Js engine.")
        }
        val connection = KtorWebSocketConnection(session, peer)
        connection.limitMessageSize(1152)
        session.incoming.send(Frame.Binary(true, ByteArray(100_000)))
        assertEquals(100_000, connection.receive()?.size)
    }

    /** RFC 8323 §3.4: a message in many fragments may be no larger than one in a single frame. */
    @Test
    fun aMessageInFragmentsIsLimitedToo() = runTest {
        val session = FakeSession()
        val connection = KtorWebSocketConnection(session, peer)
        connection.limitMessageSize(1152)
        repeat(4) { session.incoming.send(Frame.Binary(false, ByteArray(16 * 1024))) }
        session.incoming.send(Frame.Binary(false, ByteArray(1)))
        assertEquals("The peer sent a message above 65536 bytes", failureOf(connection))
        val close = assertIs<Frame.Close>(session.outgoing.receive())
        assertEquals(CloseReason.Codes.TOO_BIG.code, close.readReason()?.code)
    }

    /** RFC 6455 §7.1.1: a peer that takes nothing gets no Close frame, and does not hold up the one that closes. */
    @Test
    fun closingDoesNotWaitForAPeerThatTakesNothing() = runTest {
        val stalled = FakeDefaultSession(Channel(Channel.RENDEZVOUS))
        KtorWebSocketConnection(stalled, peer).close()
        assertEquals(1000, currentTime)
        assertTrue(stalled.coroutineContext.job.isCancelled, "what is under the session is freed")

        val silent = FakeDefaultSession()
        KtorWebSocketConnection(silent, peer).close()
        assertEquals(2000, currentTime, "it took the Close frame and never answered")
        assertTrue(silent.coroutineContext.job.isCancelled)

        val answering = FakeDefaultSession()
        launch { answering.outgoing.receive(); (answering.coroutineContext.job as CompletableJob).complete() }
        KtorWebSocketConnection(answering, peer).close()
        assertEquals(2000, currentTime)
        assertFalse(answering.coroutineContext.job.isCancelled)
    }

    /** Whoever closes may stop waiting too; the session is ended all the same, since nobody else will. */
    @Test
    fun aCancelledCloseFreesTheSession() = runTest {
        val silent = FakeDefaultSession()
        val closing = launch { KtorWebSocketConnection(silent, peer).close() }
        delay(500)
        closing.cancelAndJoin()
        assertEquals(500, currentTime)
        assertTrue(silent.coroutineContext.job.isCancelled)
    }
}
