package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.RequestHandler
import dev.kcoap.coap.stack.Signal
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/** What goes wrong on connections (RFC 8323) and around them: a listener that fails, late messages, ends in between. */
class ConnectionFailureTest {
    private val records = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.INFO; sink = LogSink { records += it } })
    private val server = Endpoint.Tcp("127.0.0.1", 5683)

    private class TooManyOpenFiles : Exception("Too many open files")

    /** Fails to accept [failures] times before each connection, as a socket does while the process has no descriptors. */
    private class Failing(private val inner: ConnectionListener, var failures: Int) : ConnectionListener by inner {
        var calls = 0

        override suspend fun accept(): Connection? {
            calls++
            if (failures > 0) {
                failures--
                throw TooManyOpenFiles()
            }
            return inner.accept()
        }
    }

    private fun TestScope.serveOn(fixture: ReliableFixture, listener: ConnectionListener): CoapEndpoint {
        val config = fixture.endpointConfig().toBuilder().apply { loggerFactory = loggers }.build()
        val endpoint = CoapEndpoint(backgroundScope, config, listeners = listOf(listener))
        CoapServer(endpoint) { resource("r") { get { CoapResponse.content("ok") } } }
        return endpoint
    }

    private fun warnings() = records.filter { it.level == LogLevel.WARN }.map { it.message }

    // ---------------------------------------------------------------- accepting

    @Test
    fun aFailedAcceptIsTriedAgain() = runTest {
        val fixture = ReliableFixture(this)
        serveOn(fixture, Failing(fixture.listen(), failures = 1))
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText())
        assertEquals(listOf("Accepting coap+tcp connections failed (1 in a row); trying again"), warnings())
        assertIs<TooManyOpenFiles>(records.single { it.level == LogLevel.WARN }.error)
        assertTrue(records.any { it.message == "Accepting coap+tcp connections again, after 1 failures" })
    }

    /** The pause grows to five seconds, so a listener that cannot work costs next to nothing, and it says so rarely. */
    @Test
    fun aListenerThatKeepsFailingIsTriedAtAPauseThatGrows() = runTest {
        val fixture = ReliableFixture(this)
        val listener = Failing(fixture.listen(), failures = Int.MAX_VALUE)
        val endpoint = serveOn(fixture, listener)
        delay(1.seconds)
        assertTrue(listener.calls in 4..6, "${listener.calls} attempts in the first second")
        delay(60.minutes)
        assertTrue(listener.calls in 700..740, "${listener.calls} attempts in an hour")
        assertEquals(7, warnings().size, "${warnings()}")
        assertEquals("Accepting coap+tcp connections failed (121 in a row); trying again", warnings()[1])

        listener.failures = 0
        delay(6.seconds)
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText())
        listener.failures = 1
        val before = listener.calls
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText(), "accepted already")
        delay(1.seconds)
        assertEquals(before + 2, listener.calls, "after a success the pause is short again")

        listener.failures = Int.MAX_VALUE
        withTimeout(5.seconds) { endpoint.close() }
        withTimeout(5.seconds) { endpoint.awaitClosed() }
        val atTheEnd = listener.calls
        delay(1.minutes)
        assertEquals(atTheEnd, listener.calls, "closing the endpoint ends it, also during a pause")
    }

    @Test
    fun aClosedListenerEndsTheLoopQuietly() = runTest {
        val fixture = ReliableFixture(this)
        val listener = Failing(fixture.listen(), failures = 0)
        serveOn(fixture, listener)
        runCurrent()
        listener.close()
        delay(1.minutes)
        assertEquals(1, listener.calls)
        assertEquals(emptyList(), warnings())
    }

    /**
     * RFC 6455 §7.1.2: closing a WebSocket waits for the peer's Close frame, which a peer may never send. A refused one
     * must not hold up those that wait behind it to be accepted.
     */
    @Test
    fun refusedConnectionsThatCloseSlowlyDoNotHoldUpTheOthers() = runTest {
        val fixture = ReliableFixture(this)
        val inner = fixture.listen()
        var closing = 0
        var mostClosing = 0
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { accepted ->
                val stream = accepted as InMemoryByteStream
                object : ByteStreamConnection by stream {
                    override suspend fun close() {
                        mostClosing = maxOf(mostClosing, ++closing)
                        try {
                            delay(1.minutes)
                        } finally {
                            closing--
                            stream.close()
                        }
                    }
                }
            }
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(maxPendingConnections = 1))
        CoapServer(CoapEndpoint(backgroundScope, config, listeners = listOf(listener))) { resource("r") { get { CoapResponse.content("ok") } } }
        // The first holds the only place for a connection without a CSM, for ten seconds; the others are refused.
        val flood = List(100) { fixture.connections.connector.connect(server) as InMemoryByteStream }
        runCurrent()
        assertEquals(64, mostClosing, "as many as may close at once")
        // Each close is given ten seconds. One of the second half finds the place free after ten, and loses it at twenty.
        delay(31.seconds)
        assertTrue(flood.all { it.isClosed }, "${flood.count { !it.isClosed }} still open")
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText())
    }

    /** A limit that the transport cannot set is no reason to lose the connection, let alone the listener. */
    @Test
    fun aTransportThatCannotLimitItsMessagesIsServedAllTheSame() = runTest {
        val fixture = ReliableFixture(this)
        val inner = fixture.listen(8080, CoapScheme.COAP_WS)
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { accepted ->
                object : MessageConnection by accepted as MessageConnection {
                    override fun limitMessageSize(maxMessageSize: Long) = throw UnsupportedOperationException("no such limit")
                }
            }
        }
        serveOn(fixture, listener)
        assertEquals("ok", fixture.client().get(fixture.uri("/r", 8080, CoapScheme.COAP_WS)).payloadAsText())
    }

    // ---------------------------------------------------------------- opening

    @Test
    fun aConnectionToAnotherPeerThanAskedForIsClosed() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        val opened = mutableListOf<InMemoryByteStream>()
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection {
                val stream = fixture.connections.connector.connect(peer) as InMemoryByteStream
                opened += stream
                return object : ByteStreamConnection by stream {
                    override val remote: Endpoint = Endpoint.Tcp("192.0.2.1", 5683)
                }
            }
        }
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig(), connectors = listOf(connector)))
        val error = assertFailsWith<CoapException> { client.get(fixture.uri("/r")) }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue("192.0.2.1" in error.message.orEmpty(), error.message)
        assertTrue(opened.single().isClosed)
    }

    /** RFC 8323 §3.3: the connect timeout covers the wait for the peer's CSM; what was opened is aborted. */
    @Test
    fun rfc8323Section3_3AConnectTimeoutBeforeTheCsmAborts() = runTest {
        val fixture = ReliableFixture(this)
        fixture.listen()
        val config = fixture.endpointConfig(ReliableTransportConfig(connectTimeout = 1.seconds))
        val error = assertFailsWith<CoapException> { fixture.client(endpointConfig = config).get(fixture.uri("/r")) }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertEquals(1.seconds, fixture.now)
        assertTrue(fixture.sent(CoapCode.ABORT).single().payloadAsText().startsWith("Connection setup failed"))
        runCurrent()
        assertTrue(fixture.connections.connections().first().isClosed)
    }

    /**
     * The connect timeout may fire while the connection is being registered, which nothing interrupts, and the CSM may
     * be in by the time that is done. The callers get the timeout, so the connection must not stay: nobody would give
     * back the exchange counted for its opener (RFC 8323 §5.5), and it would never be released as idle.
     */
    @Test
    fun rfc8323Section3_3AConnectionEstablishedAsTheConnectTimeoutFiresIsAborted() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        var pauses = 1
        val slow = LogSink { record ->
            // The record after the connection is registered and reads: a sink that blocks for longer than the timeout.
            if (record.message.startsWith("Connected to") && pauses-- > 0) testScheduler.advanceTimeBy(2.seconds)
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(connectTimeout = 1.seconds)).toBuilder().apply {
            loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.DEBUG; sink = slow })
        }.build()
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection {
                // As every real one does: withTimeout ignores a timeout while its block never suspended.
                delay(100.milliseconds)
                return fixture.connections.connector.connect(peer)
            }
        }
        val client = CoapClient(CoapEndpoint(backgroundScope, config, connectors = listOf(connector)))
        val error = assertFailsWith<CoapException> { client.get(fixture.uri("/r")) }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue(fixture.sent(CoapCode.CSM, byServer = true).isNotEmpty(), "established when the timeout is seen")

        delay(1.seconds)
        assertTrue(fixture.connections.connections().first().isClosed)
        assertEquals(0, client.endpoint.stats().connections)
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText(), "on a new connection")
        assertEquals(1, client.endpoint.stats().connections)
        delay(1.minutes)
        assertEquals(0, client.endpoint.stats().connections, "released as idle")
    }

    /**
     * RFC 8323 §5.3, §5.5: a server that does not take the client's CSM says so in an Abort, which may come with its own
     * CSM, and one that shuts down sends a Release. The request fails and says why. It must not connect again and again.
     */
    @Test
    fun rfc8323Section5_6APeerThatEndsANewConnectionAtOnceFailsTheRequest() = runTest {
        val endings = listOf(
            Signal.Abort(badCsmOption = 2, diagnostic = "too small") to "aborted by the peer: too small",
            Signal.Release() to "released by the peer",
            null to "closed",
        )
        for ((signal, reason) in endings) {
            val fixture = ReliableFixture(this)
            val listener = fixture.listen()
            var accepted = 0
            val serving = backgroundScope.launch {
                while (accepted < 20) {
                    val connection = listener.accept() as ByteStreamConnection
                    accepted++
                    connection.read(ByteArray(100), 0, 100)
                    val signals = listOfNotNull(Signal.Csm(null, blockWiseTransfer = true), signal)
                    // In one piece, so that the client has read the end of the connection when it may use it.
                    connection.write(signals.map(::encoded).reduce(ByteArray::plus))
                    connection.close()
                }
            }
            val error = assertFailsWith<CoapException> { fixture.client().get(fixture.uri("/r")) }
            assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
            assertTrue(reason in error.message.orEmpty(), "$signal: ${error.message}")
            // A request asks for the peer's limits first, which may take a connection of its own.
            assertTrue(accepted <= 2, "$signal: $accepted connections")
            serving.cancel()
        }
    }

    private fun encoded(signal: Signal): ByteArray = ReliableMessageCodec.Tcp.encode(signal.toMessage(ByteArray(0)))

    /** RFC 8323 §3.3: a request to a peer that connected and has not sent its CSM waits for it. */
    @Test
    fun rfc8323Section3_3ARequestWaitsForTheCsmOfAnAcceptedConnection() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val endpoint = serveOn(fixture, fixture.listen())
        val first = fixture.connections.connector.connect(server) as InMemoryByteStream
        runCurrent()
        val reverse = CoapClient(endpoint, CoapClientConfig { requestTimeout = 5.seconds })
        val pending = async { runCatching { reverse.get("coap+tcp://127.0.0.1:40000/r") } }
        delay(1.seconds)
        assertEquals(0, fixture.sent(CoapCode.GET).size)
        first.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, false).toMessage()))
        delay(1.seconds)
        assertEquals(1, fixture.sent(CoapCode.GET).size)
        pending.await()

        fixture.connections.connector.connect(server) as InMemoryByteStream
        runCurrent()
        val patient = CoapClient(endpoint, CoapClientConfig { requestTimeout = 30.seconds })
        val answers = listOf(reverse, patient).map { async { runCatching { it.get("coap+tcp://127.0.0.1:40001/r") } } }
        delay(1.minutes)
        val (impatient, other) = answers.awaitAll().map { assertIs<CoapException>(it.exceptionOrNull()) }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, impatient.reason, "its requestTimeout ends before csmTimeout")
        assertEquals(CoapException.Reason.TRANSPORT_UNAVAILABLE, other.reason, "gone without a CSM, and nothing opens another")
    }

    // ---------------------------------------------------------------- messages that come late

    /** RFC 8323 §3.1: nothing rejects a response, so a late one is dropped and the connection goes on. */
    @Test
    fun rfc8323Section3_1ALateResponseIsDroppedAndReported() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server {
            resource("slow") { get { delay(10.seconds); CoapResponse.content("late") } }
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })
        val timeout = assertFailsWith<CoapException> { client.get(fixture.uri("/slow")) }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, timeout.reason)
        val cancelled = launch { client.get(fixture.uri("/slow")) }
        delay(1.seconds)
        cancelled.cancel()
        delay(20.seconds)

        val rejected = fixture.events.filterIsInstance<EndpointEvent.MessageRejected>()
        assertEquals(List(2) { EndpointEvent.MessageRejected.Reason.UNKNOWN_TOKEN }, rejected.map { it.reason })
        assertEquals(List(2) { server }, rejected.map { it.peer })
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText())
        assertEquals(1, fixture.events.count { it is EndpointEvent.ConnectionOpened && it.isInitiator }, "on the same connection")
    }

    /** RFC 8323 §5.5: a request that was dropped counts as answered, so a Release does not wait for it. */
    @Test
    fun rfc8323Section5_5ARejectedRequestDoesNotHoldUpARelease() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val endpoint = CoapEndpoint(backgroundScope, fixture.endpointConfig(), listeners = listOf(fixture.listen()))
        endpoint.requestHandler = object : RequestHandler {
            override val context: CoroutineContext = EmptyCoroutineContext

            override suspend fun handle(request: InboundRequest) =
                request.reject(EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, "options 9")

            override suspend fun onEndpointClosed() = Unit
        }
        endpoint.attach()
        val raw = fixture.connections.connector.connect(server) as InMemoryByteStream
        raw.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, false).toMessage()))
        raw.write(ReliableMessageCodec.Tcp.encode(CoapMessage.request(CoapCode.GET) { token = byteArrayOf(1) }))
        runCurrent()
        raw.write(ReliableMessageCodec.Tcp.encode(Signal.Release(emptyList(), null, "bye").toMessage()))
        runCurrent()
        assertEquals(listOf("released by the peer"), fixture.events.filterIsInstance<EndpointEvent.ConnectionClosed>().map { it.detail })
        assertTrue(raw.isClosed)
        assertEquals(emptyList(), fixture.sent(byServer = true).filter { !it.isSignaling }, "RFC 8323 has no Reset")
    }

    /**
     * A peer that ends the connection says why, and a write may fail before that is read. The request then fails with
     * the peer's reason, and not with that of the write, which says nothing; one that comes later says the same.
     */
    @Test
    fun aWriteThatFailsLeavesTheReasonToThePeersLastWords() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { resource("r") { get { CoapResponse.content("ok") } } }
        var opened: InMemoryByteStream? = null
        var ended = false
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection {
                val stream = fixture.connections.connector.connect(peer) as InMemoryByteStream
                opened = stream
                return object : ByteStreamConnection by stream {
                    override suspend fun write(bytes: ByteArray) {
                        check(!ended) { "Broken pipe" }
                        stream.write(bytes)
                    }

                    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                        val count = stream.read(buffer, offset, length)
                        if (count >= 0) return count
                        delay(100.milliseconds)
                        error("The peer said: go away")
                    }
                }
            }
        }
        val client = CoapClient(CoapEndpoint(backgroundScope, fixture.endpointConfig(), connectors = listOf(connector)))
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText())
        ended = true
        opened?.close()
        val error = assertFailsWith<CoapException> { client.get(fixture.uri("/r")) }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue("The peer said: go away" in error.message.orEmpty(), error.message)
        val reasons = fixture.events.filterIsInstance<EndpointEvent.ConnectionClosed>().map { it.detail }
        assertTrue(reasons.none { "writing failed" in it }, "$reasons")
    }

    /** RFC 8323 §7.4: a notification that cannot be written any more ends its observation. */
    @Test
    fun rfc8323Section7_4ANotificationOnAConnectionThatFailsRemovesTheObserver() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val resource = object : ObservableResource("counter") {
            var reads = 0

            override suspend fun handleGet(context: RequestContext): CoapResponse {
                reads++
                return CoapResponse.content("$reads")
            }
        }
        var fails = false
        val listener = fixture.listen()
        val failing = object : ConnectionListener by listener {
            override suspend fun accept(): Connection? = listener.accept()?.let { accepted ->
                val stream = accepted as InMemoryByteStream
                object : ByteStreamConnection by stream {
                    override suspend fun write(bytes: ByteArray) {
                        check(!fails) { "Broken pipe" }
                        stream.write(bytes)
                    }

                    override suspend fun close() {
                        stream.close()
                        check(!fails) { "Already closed" }
                    }
                }
            }
        }
        val coap = CoapServer(CoapEndpoint(backgroundScope, fixture.endpointConfig(), listeners = listOf(failing))) { add(resource) }
        val observing = async { runCatching { fixture.client().observe(fixture.uri("/counter")).collect { } } }
        delay(1.seconds)
        assertEquals(1, coap.observations.count(Endpoint.Tcp("127.0.0.1", 40000)))
        fails = true
        resource.notifyObservers()
        resource.notifyObservers()
        delay(1.seconds)
        assertEquals(0, coap.observations.count(Endpoint.Tcp("127.0.0.1", 40000)))
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, assertIs<CoapException>(observing.await().exceptionOrNull()).reason)
        assertEquals(0, coap.endpoint.stats().connections, "also when the transport fails to close")
        val reads = resource.reads
        resource.notifyObservers()
        delay(1.seconds)
        assertEquals(reads, resource.reads)
    }
}
