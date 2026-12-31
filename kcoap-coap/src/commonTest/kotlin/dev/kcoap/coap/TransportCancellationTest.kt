package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.RequestHandler
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryConnectionReset
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * Transports whose failures are CancellationExceptions, as ktor's are when a selector closes or a WebSocket session's
 * scope is cancelled ("Closed selector"). Nobody cancelled the endpoint, so each is a failure of the transport: the
 * connection is over, or the endpoint closes. Taken for the endpoint's own cancellation, it would end one loop
 * silently and leave a dead connection registered, or an open endpoint that receives nothing.
 */
class TransportCancellationTest {
    private val records = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.DEBUG; sink = LogSink { records += it } })
    private val errors: List<String> get() = records.filter { it.level == LogLevel.ERROR }.map { it.message }

    private fun CoapEndpointConfig.logged(configure: CoapEndpointConfig.Builder.() -> Unit = {}) =
        toBuilder().apply { loggerFactory = loggers; configure() }.build()

    private fun closedSelector() = CancellationException("Closed selector")

    /** [inner] as ktor would run it: a reset ends reading, and with [failsToWrite] writing, with a cancellation. */
    private inner class Cancelling(private val inner: InMemoryByteStream) : ByteStreamConnection by inner {
        var failsToWrite = false
        var failsToClose = false

        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int = try {
            inner.read(into, offset, length)
        } catch (_: InMemoryConnectionReset) {
            throw closedSelector()
        }

        override suspend fun write(bytes: ByteArray) {
            if (failsToWrite) throw closedSelector()
            inner.write(bytes)
        }

        override suspend fun close() {
            inner.close()
            if (failsToClose) throw closedSelector()
        }

        fun reset() = inner.reset()
    }

    /** The client's connections of [fixture], each [Cancelling], in the order they were opened. */
    private inner class Cancellings(private val fixture: ReliableFixture) : Connector by fixture.connections.connector {
        val opened = mutableListOf<Cancelling>()

        override suspend fun connect(peer: Endpoint): Connection =
            Cancelling(fixture.connections.connector.connect(peer) as InMemoryByteStream).also { opened += it }
    }

    private fun assertClosed(result: Result<CoapResponse>, why: String) {
        val error = assertIs<CoapException>(result.exceptionOrNull())
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue(error.message.orEmpty().endsWith("closed: $why: Closed selector"), error.message)
    }

    @Test
    fun aReadTheTransportCancelsEndsTheConnection() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server {
            resource("r") { get { CoapResponse.content("ok") } }
            resource("slow") { get { awaitCancellation() } }
        }
        val connector = Cancellings(fixture)
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig().logged(), connectors = listOf(connector)))
        val pending = async { runCatching { client.get(fixture.uri("/slow")) } }
        delay(1.seconds)

        connector.opened.single().reset()
        assertClosed(withTimeout(1.seconds) { pending.await() }, "reading failed")
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText(), "on a new connection")
        assertEquals(2, connector.opened.size)
        assertEquals(emptyList(), errors, "a peer or a network that goes away is no fault on this side")
    }

    @Test
    fun aWriteTheTransportCancelsEndsTheConnection() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        val connector = Cancellings(fixture)
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig().logged(), connectors = listOf(connector)))
        client.get(fixture.uri("/r"))

        connector.opened.single().failsToWrite = true
        assertClosed(withTimeout(1.seconds) { runCatching { client.get(fixture.uri("/r")) } }, "writing failed")
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText(), "on a new connection")
        assertEquals(2, connector.opened.size)
    }

    /** A datagram transport whose [close] by someone else ends a waiting receive with a cancellation. */
    private inner class CancellingDatagrams(private val inner: InMemoryTransport) : DatagramTransport by inner {
        var failedSends = 0

        override suspend fun send(to: Endpoint, datagram: ByteArray) {
            if (failedSends > 0) {
                failedSends--
                throw closedSelector()
            }
            inner.send(to, datagram)
        }

        override suspend fun receive(): DatagramEvent = try {
            inner.receive()
        } catch (_: ClosedReceiveChannelException) {
            throw closedSelector()
        }
    }

    @Test
    fun aReceiveTheTransportCancelsClosesTheEndpoint() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("slow") { get { awaitCancellation() } } }
        val transport = CancellingDatagrams(fixture.transport())
        val endpoint = CoapEndpoint(transport, backgroundScope, fixture.endpointConfig().logged())
        val client = CoapClient(endpoint)
        val pending = async { runCatching { client.get(fixture.uri(server, "/slow")) } }
        delay(5.seconds)

        transport.close()
        val error = assertIs<CoapException>(withTimeout(1.seconds) { pending.await() }.exceptionOrNull())
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, error.reason)
        assertEquals("Closed selector", error.cause?.message)
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, withTimeout(1.seconds) { endpoint.awaitClosed() }.reason)
        assertEquals(listOf("The datagram transport failed; the endpoint closes"), errors)
    }

    /** RFC 7252 §4.2: a datagram that did not go out is covered by the retransmission, like one the network lost. */
    @Test
    fun aSendTheTransportCancelsIsRetransmitted() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        val transport = CancellingDatagrams(fixture.transport()).apply { failedSends = 2 }
        val client = CoapClient(CoapEndpoint(transport, backgroundScope, fixture.endpointConfig().logged()))
        assertEquals("ok", client.get(fixture.uri(server, "/r")).payloadAsText())
        assertEquals(2, fixture.events.count { it is EndpointEvent.Retransmitted })
        assertEquals(2, records.count { it.level == LogLevel.WARN && it.message.endsWith("failed: Closed selector") })
    }

    @Test
    fun anAcceptTheTransportCancelsIsTriedAgainAndLeavesTheConnections() = runTest {
        val fixture = ReliableFixture(this)
        val listener = fixture.listen()
        val cancelling = object : ConnectionListener by listener {
            private var accepted = 0

            override suspend fun accept(): Connection? = if (accepted++ != 1) listener.accept() else throw closedSelector()
        }
        val server = CoapEndpoint(backgroundScope, fixture.endpointConfig().logged(), listeners = listOf(cancelling))
        CoapServer(server) { resource("r") { get { CoapResponse.content("ok") } } }
        val client = fixture.client()
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText())
        delay(1.seconds)
        assertEquals(
            listOf("Accepting coap+tcp connections failed (1 in a row); trying again"),
            records.filter { it.level >= LogLevel.WARN }.map { it.message },
        )
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText(), "the connection it has is still served")
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText(), "and the next one is accepted")
    }

    @Test
    fun aRefusedConnectionWhoseCloseIsCancelledDoesNotStopTheListener() = runTest {
        val fixture = ReliableFixture(this)
        val listener = fixture.listen()
        val cancelling = object : ConnectionListener by listener {
            override suspend fun accept(): Connection? =
                listener.accept()?.let { Cancelling(it as InMemoryByteStream).apply { failsToClose = true } }
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(maxConnections = 1)).logged()
        CoapServer(CoapEndpoint(backgroundScope, config, listeners = listOf(cancelling))) {
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val first = fixture.client()
        assertEquals("ok", first.get(fixture.uri("/r")).payloadAsText())
        assertFailsWith<CoapException>("the bound is reached") { fixture.client().get(fixture.uri("/r")) }
        first.endpoint.close()
        delay(5.seconds)
        assertEquals("ok", withTimeout(1.minutes) { fixture.client().get(fixture.uri("/r")) }.payloadAsText())
        assertEquals(emptyList(), errors)
    }

    /** The endpoint closes whatever its server does while it stops, or close() would never return. */
    @Test
    fun aStepOfTheShutdownThatIsCancelledDoesNotKeepTheEndpointFromClosing() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val endpoint = CoapEndpoint(transport, backgroundScope, fixture.endpointConfig().logged())
        endpoint.requestHandler = object : RequestHandler {
            override val context: CoroutineContext = EmptyCoroutineContext

            override suspend fun handle(request: InboundRequest) = Unit

            override suspend fun onEndpointClosed() = throw closedSelector()
        }
        withTimeout(1.seconds) { endpoint.close() }
        assertTrue(transport.isClosed)
        assertEquals(CoapException.Reason.CLOSED, withTimeout(1.seconds) { endpoint.awaitClosed() }.reason)
        assertEquals(listOf("Failed to stop the server while closing"), errors)
    }

    /** The endpoint's own cancellation is none of these: it closes quietly, on every transport. */
    @Test
    fun theCancellationOfTheScopeStaysQuiet() = runTest {
        val datagrams = StackFixture(this)
        val connections = ReliableFixture(this)
        val server = datagrams.server { resource("r") { get { CoapResponse.content("ok") } } }
        connections.server { resource("r") { get { CoapResponse.content("ok") } } }
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + Job())
        val endpoint = CoapEndpoint(
            scope, datagrams.endpointConfig().logged(), CancellingDatagrams(datagrams.transport()),
            connectors = listOf(Cancellings(connections)), listeners = listOf(connections.listen(port = 5690)),
        )
        val client = CoapClient(endpoint)
        assertEquals("ok", client.get(datagrams.uri(server, "/r")).payloadAsText())
        assertEquals("ok", client.get(connections.uri("/r")).payloadAsText())

        scope.cancel()
        assertEquals(CoapException.Reason.CLOSED, withTimeout(5.seconds) { endpoint.awaitClosed() }.reason)
        assertEquals(emptyList(), records.filter { it.level >= LogLevel.WARN }.map { it.message })
    }
}
