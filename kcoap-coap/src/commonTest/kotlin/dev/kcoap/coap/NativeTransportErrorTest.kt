package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryMessageStream
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * Transports that fail with an error of JavaScript itself ([throwNativeError]), as one over a browser's API does. To
 * Kotlin it is no Exception, and past a boundary it would end one loop and leave a connection registered that nobody
 * reads, or a listener that accepts nothing. It is a failure of the transport like any other.
 */
class NativeTransportErrorTest {
    private val records = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.DEBUG; sink = LogSink { records += it } })
    private val errors: List<String> get() = records.filter { it.level == LogLevel.ERROR }.map { it.message }

    private fun CoapEndpointConfig.logged() = toBuilder().apply { loggerFactory = loggers }.build()

    private class Faults {
        var onRead = false
        var onWrite = false
        var onClose = false
        var onLimit = false
    }

    private class Breaking(private val inner: InMemoryByteStream, private val faults: Faults) : ByteStreamConnection by inner {
        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int =
            inner.read(into, offset, length).also { if (faults.onRead) throwNativeError() }

        override suspend fun write(bytes: ByteArray) {
            if (faults.onWrite) throwNativeError()
            inner.write(bytes)
        }

        override suspend fun close() {
            inner.close()
            if (faults.onClose) throwNativeError()
        }
    }

    private class BreakingMessages(private val inner: InMemoryMessageStream, private val faults: Faults) : MessageConnection by inner {
        override fun limitMessageSize(maxMessageSize: Long) {
            if (faults.onLimit) throwNativeError()
        }

        override suspend fun receive(): ByteArray? = inner.receive().also { if (faults.onRead) throwNativeError() }
    }

    /** The client's connections of [fixture]: each breaks as [faults] says, read anew for every connection. */
    private class BreakingConnector(private val fixture: ReliableFixture) : Connector by fixture.connections.connector {
        var faults = Faults()
        var opened = 0

        override suspend fun connect(peer: Endpoint): Connection {
            opened++
            return when (val inner = fixture.connections.connector.connect(peer)) {
                is InMemoryMessageStream -> BreakingMessages(inner, faults)
                else -> Breaking(inner as InMemoryByteStream, faults)
            }
        }
    }

    /** A client whose first connection to a server on [scheme] works, until [fail] makes it fail on the next request. */
    private suspend fun TestScope.assertEndsTheConnection(scheme: CoapScheme, why: String, fail: Faults.() -> Unit) {
        val fixture = ReliableFixture(this)
        fixture.server(scheme = scheme) { resource("r") { get { CoapResponse.content("ok") } } }
        val connector = BreakingConnector(fixture)
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig().logged(), connectors = listOf(connector)))
        val uri = fixture.uri("/r", scheme = scheme)
        assertEquals("ok", client.get(uri).payloadAsText())

        connector.faults.fail()
        connector.faults = Faults()
        val error = assertFailsWith<CoapException>("$why over $scheme") { withTimeout(1.seconds) { client.get(uri) } }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue("closed: $why failed" in error.message.orEmpty(), error.message)
        assertEquals("ok", client.get(uri).payloadAsText(), "on a new connection")
        assertEquals(2, connector.opened)
        assertEquals(emptyList(), errors, "the transport's failure, not a fault on this side")
        client.endpoint.close()
    }

    @Test
    fun aReadThatThrowsEndsTheConnection() = runTest {
        for (scheme in listOf(CoapScheme.COAP_TCP, CoapScheme.COAP_WS)) assertEndsTheConnection(scheme, "reading") { onRead = true }
    }

    @Test
    fun aWriteThatThrowsEndsTheConnection() = runTest {
        assertEndsTheConnection(CoapScheme.COAP_TCP, "writing") { onWrite = true; onClose = true }
    }

    @Test
    fun aTransportThatCannotLimitItsMessagesIsUsedWithoutOne() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(scheme = CoapScheme.COAP_WS) { resource("r") { get { CoapResponse.content("ok") } } }
        val connector = BreakingConnector(fixture).apply { faults.onLimit = true }
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig().logged(), connectors = listOf(connector)))
        assertEquals("ok", client.get(fixture.uri("/r", scheme = CoapScheme.COAP_WS)).payloadAsText())
    }

    @Test
    fun aListenerThatThrowsGoesOnAccepting() = runTest {
        val fixture = ReliableFixture(this)
        val listener = fixture.listen()
        val breaking = object : ConnectionListener by listener {
            private var calls = 0

            override suspend fun accept(): Connection? {
                if (calls++ == 0) throwNativeError()
                return listener.accept()?.let { Breaking(it as InMemoryByteStream, Faults().apply { onClose = true }) }
            }
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(maxConnections = 1)).logged()
        CoapServer(CoapEndpoint(backgroundScope, config, listeners = listOf(breaking))) {
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val first = fixture.client()
        assertEquals("ok", first.get(fixture.uri("/r")).payloadAsText())
        assertEquals(
            listOf("Accepting coap+tcp connections failed (1 in a row); trying again"),
            records.filter { it.level == LogLevel.WARN }.map { it.message },
        )
        assertFailsWith<CoapException>("refused, and closing it throws") { fixture.client().get(fixture.uri("/r")) }
        first.endpoint.close()
        assertEquals("ok", withTimeout(1.minutes) { fixture.client().get(fixture.uri("/r")) }.payloadAsText())
        assertEquals(emptyList(), errors)
    }

    @Test
    fun aDatagramThatCannotBeSentIsRetransmittedAndAReceiveThatThrowsClosesTheEndpoint() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        val inner: InMemoryTransport = fixture.transport()
        val breaking = object : DatagramTransport by inner {
            var failsToSend = true
            var failsToReceive = false

            override suspend fun send(to: Endpoint, datagram: ByteArray) {
                if (failsToSend) {
                    failsToSend = false
                    throwNativeError()
                }
                inner.send(to, datagram)
            }

            override suspend fun receive(): DatagramEvent = inner.receive().also { if (failsToReceive) throwNativeError() }

            override suspend fun close() {
                inner.close()
                throwNativeError()
            }
        }
        val endpoint = CoapEndpoint(breaking, backgroundScope, fixture.endpointConfig().logged())
        val client = CoapClient(endpoint)
        assertEquals("ok", client.get(fixture.uri(server, "/r")).payloadAsText())
        assertEquals(1, fixture.events.count { it is EndpointEvent.Retransmitted })

        breaking.failsToReceive = true
        val error = assertFailsWith<CoapException> { withTimeout(5.seconds) { client.get(fixture.uri(server, "/r")) } }
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, error.reason)
        assertIs<Exception>(error.cause)
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, withTimeout(1.seconds) { endpoint.awaitClosed() }.reason)
    }
}
