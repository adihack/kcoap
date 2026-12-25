package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.RequestHandler
import dev.kcoap.coap.stack.Signal
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryConnectionListener
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.SessionEndedException
import dev.kcoap.transport.SessionId
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * One read from a transport, or one tick of the timers, may concern several messages, exchanges and peers. A failure
 * while one of them is handled stays with that one: the others are handled, the connection stays open, and a
 * connection the peer closed is cleaned up, or its peer could never be reached again.
 */
class EffectIsolationTest {
    private val errors = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.ERROR; sink = LogSink { errors += it } })

    /** A server written by hand: it answers with the bytes the test gives it, each in one piece. */
    private class RawServer(private val listener: InMemoryConnectionListener) {
        lateinit var connection: InMemoryByteStream

        suspend fun accept() {
            connection = listener.accept() as InMemoryByteStream
            write(Signal.Csm(null, false).toMessage())
        }

        /** Writes [messages] in one piece, which the other side gets with one read. */
        suspend fun write(vararg messages: CoapMessage) {
            connection.write(messages.map { ReliableMessageCodec.Tcp.encode(it) }.reduce(ByteArray::plus))
        }
    }

    private fun response(token: ByteArray, text: String) = CoapMessage.build {
        code = CoapCode.CONTENT
        this.token = token
        payload(text)
    }

    /** Verifies every response but one that says "odd", on which the layer itself fails. */
    private object FailsOnOdd : ClientMessageSecurity {
        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ) = object : SimpleProtected {
            override val message: CoapMessage = request

            override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
                check(response.payloadAsText() != "odd") { "no parser for this one" }
                return ResponseVerification.Verified(response)
            }
        }
    }

    private class Setup(val fixture: ReliableFixture, val server: RawServer, val client: CoapClient)

    private suspend fun TestScope.setup(): Setup {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val server = RawServer(fixture.listen())
        val config = CoapClientConfig { security = FailsOnOdd; requestTimeout = 30.seconds }
        val endpointConfig = fixture.endpointConfig().toBuilder().apply { loggerFactory = loggers }.build()
        backgroundScope.launch { server.accept() }
        return Setup(fixture, server, fixture.client(config, endpointConfig))
    }

    private fun Setup.tokenOf(path: String): ByteArray =
        fixture.sent(CoapCode.GET).last { it.options.uriPath == listOf(path) }.token

    @Test
    fun aResponseTheSecurityLayerFailsOnFailsOnlyItsOwnRequest() = runTest {
        val s = setup()
        val odd = async { runCatching { s.client.get(s.fixture.uri("/odd")) } }
        val even = async { s.client.get(s.fixture.uri("/even")) }
        runCurrent()
        s.server.write(response(s.tokenOf("odd"), "odd"), response(s.tokenOf("even"), "even"))

        assertEquals("even", withTimeout(1.seconds) { even.await() }.payloadAsText(), "of the same read, after the odd one")
        val error = assertIs<CoapException>(odd.await().exceptionOrNull())
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
        assertEquals("no parser for this one", error.cause?.message)
        assertEquals(listOf<String?>("no parser for this one"), errors.map { it.error?.message }, "a fault on this side: ERROR")
        assertEquals(1, s.fixture.events.count { it is EndpointEvent.ResponseRejected })
        assertTrue(!s.server.connection.isClosed, "the connection stays")
    }

    @Test
    fun rfc8323Section5_6AnAbortBehindAResponseThatFailsStillEndsTheConnection() = runTest {
        val s = setup()
        val odd = async { runCatching { s.client.get(s.fixture.uri("/odd")) } }
        runCurrent()
        s.server.write(response(s.tokenOf("odd"), "odd"), Signal.Abort(null, "bye").toMessage())
        val error = assertIs<CoapException>(withTimeout(1.seconds) { odd.await() }.exceptionOrNull())
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)

        assertNextRequestOpensAConnection(s)
    }

    private suspend fun TestScope.assertNextRequestOpensAConnection(s: Setup) {
        backgroundScope.launch { s.server.accept() }
        val next = async { s.client.get(s.fixture.uri("/even")) }
        runCurrent()
        s.server.write(response(s.tokenOf("even"), "even"))
        assertEquals("even", withTimeout(1.seconds) { next.await() }.payloadAsText())
        assertEquals(2, s.fixture.events.count { it is EndpointEvent.ConnectionOpened })
        assertEquals(1, s.fixture.events.count { it is EndpointEvent.ConnectionClosed })
    }

    /** A server side with a bug: it fails before it even has a coroutine for the request. */
    private class Broken(private val fail: () -> Nothing) : RequestHandler {
        override val context: CoroutineContext get() = fail()

        override suspend fun handle(request: InboundRequest) = Unit

        override suspend fun onEndpointClosed() = Unit
    }

    /** RFC 8323 §3.3: requests go both ways, so the same holds for one that arrives. */
    @Test
    fun aRequestThatCannotBeDeliveredNeitherClosesTheConnectionNorHidesItsEnd() = runTest {
        assertDeliveryFailsAlone { error("a bug on delivery") }
        assertEquals(List(2) { "a bug on delivery" }, errors.map { it.error?.message })
    }

    /** The same for an error of JavaScript itself, which is no Exception to Kotlin. */
    @Test
    fun aRequestWhoseDeliveryThrowsANativeErrorNeitherClosesTheConnectionNorHidesItsEnd() = runTest {
        assertDeliveryFailsAlone { throwNativeError() }
        assertEquals(2, errors.count { record -> record.error?.cause.let { it != null && it !is Exception } })
    }

    private suspend fun TestScope.assertDeliveryFailsAlone(fail: () -> Nothing) {
        val s = setup()
        s.client.endpoint.requestHandler = Broken(fail)
        val even = async { s.client.get(s.fixture.uri("/even")) }
        runCurrent()
        val request = CoapMessage.request(CoapCode.GET) { token = byteArrayOf(9) }
        s.server.write(request, response(s.tokenOf("even"), "even"))
        assertEquals("even", withTimeout(1.seconds) { even.await() }.payloadAsText())
        assertTrue(!s.server.connection.isClosed)

        s.server.write(request, Signal.Abort(null, "bye").toMessage())
        runCurrent()
        assertNextRequestOpensAConnection(s)
    }

    /**
     * RFC 7252 §4.2: the retransmissions of one tick go to different peers. What the server does as a peer's session
     * ends may fail as if cancelled, which must not end the timers either: nothing would be sent again after it.
     */
    @Test
    fun aFailureWhileOnePeersSessionEndsLosesNoRetransmissionToAnother() = runTest {
        for (failure in listOf(IllegalStateException("a bug"), CancellationException("a job of its own"))) {
            errors.clear()
            val fixture = StackFixture(this)
            val endpoint = sessionsEndWith(fixture, failure)
            val other: InMemoryTransport = fixture.transport()
            val request = CoapMessage.request(CoapCode.GET) {}
            endpoint.openExchange(secure, request, true, null)
            endpoint.openExchange(other.localEndpoint, request, true, null)

            fun sentToOther() = fixture.traffic.count { it.to == other.localEndpoint }
            delay(3.seconds)
            assertEquals(1, fixture.events.count { it is EndpointEvent.SessionEnded }, "$failure")
            assertEquals(failure.message, errors.single().error?.message)
            assertEquals(2, sentToOther(), "$failure: sent, and sent again after ACK_TIMEOUT")
            delay(1.minutes)
            assertEquals(5, sentToOther(), "$failure: MAX_RETRANSMIT times in all")
            endpoint.close()
        }
    }

    private val secure = Endpoint.Secure(SessionId(1), 0, Endpoint.Udp("192.0.2.7", 5684), PeerIdentity.None)

    /** An endpoint whose session with [secure] is over at the first retransmission, and its server fails on that. */
    private suspend fun TestScope.sessionsEndWith(fixture: StackFixture, failure: Exception): CoapEndpoint {
        val datagrams = fixture.transport()
        val sessions = object : DatagramTransport by datagrams {
            private var sent = 0

            override suspend fun send(to: Endpoint, datagram: ByteArray) {
                if (to != secure) return datagrams.send(to, datagram)
                if (sent++ > 0) throw SessionEndedException(secure, SessionEndReason.CLOSED_BY_PEER)
            }
        }
        // Both first timeouts are exactly ACK_TIMEOUT, so the timers run once for both.
        val parameters = TransmissionParameters(ackRandomFactor = 1.0)
        val config = fixture.endpointConfig(parameters = parameters).toBuilder().apply { loggerFactory = loggers }.build()
        return CoapEndpoint(sessions, backgroundScope, config).apply {
            requestHandler = object : RequestHandler {
                override val context: CoroutineContext = EmptyCoroutineContext

                override suspend fun handle(request: InboundRequest) = Unit

                override suspend fun onSessionEnded(peer: Endpoint) = throw failure

                override suspend fun onEndpointClosed() = Unit
            }
        }
    }
}
