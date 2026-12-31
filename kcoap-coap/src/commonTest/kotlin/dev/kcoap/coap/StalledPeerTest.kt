package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.Signal
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryMessageStream
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * Peers of a connection that send and do not read. RFC 8323 leaves flow control to the transport, so what the
 * endpoint keeps for such a peer, for how long, and what the others lose by it is this side's to bound.
 */
class StalledPeerTest {
    /** The server's side of a connection, whose peer takes nothing while [reads] is false. */
    private class Slow(private val inner: InMemoryByteStream, reads: Boolean, private val perPiece: Duration) :
        ByteStreamConnection by inner {
        val reads = MutableStateFlow(reads)
        var writing = 0
            private set
        var cancelledWrites = 0
            private set
        var largestWrite = 0
            private set
        var failsToWrite = false

        /** How long [close] takes; one that waits for the peer never ends by itself. */
        var closeWaitsForPeer = false
        val isClosed: Boolean get() = inner.isClosed

        override suspend fun write(bytes: ByteArray) {
            check(!failsToWrite) { "Broken pipe" }
            largestWrite = maxOf(largestWrite, bytes.size)
            writing++
            var written = false
            try {
                reads.first { it }
                delay(perPiece)
                inner.write(bytes)
                written = true
            } finally {
                writing--
                if (!written) cancelledWrites++
            }
        }

        override suspend fun close() {
            try {
                if (closeWaitsForPeer) reads.first { it }
            } finally {
                inner.close()
            }
        }
    }

    /** Accepts what [inner] does, each connection a [Slow] one. */
    private class SlowListener(
        private val inner: ConnectionListener,
        private val reads: Boolean = true,
        private val perPiece: Duration = Duration.ZERO,
    ) : ConnectionListener by inner {
        val accepted = mutableListOf<Slow>()
        var closedAt: (() -> Unit)? = null

        override suspend fun accept(): Connection? =
            inner.accept()?.let { connection -> Slow(connection as InMemoryByteStream, reads, perPiece).also { accepted += it } }

        override suspend fun close() {
            closedAt?.invoke()
            inner.close()
        }
    }

    /** A client written by hand, which reads only when the test does. */
    private class RawClient(val stream: InMemoryByteStream) {
        suspend fun send(vararg messages: CoapMessage) {
            stream.write(messages.map { ReliableMessageCodec.Tcp.encode(it) }.reduce(ByteArray::plus))
        }
    }

    private suspend fun ReliableFixture.rawClient(): RawClient =
        RawClient(connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)) as InMemoryByteStream)
            .also { it.send(Signal.Csm(null, true).toMessage()) }

    private fun ReliableFixture.limits(limit: Limit): Int = events.count { it is EndpointEvent.LimitReached && it.limit == limit }

    private fun ReliableFixture.closeReasons(): List<String> = events.filterIsInstance<EndpointEvent.ConnectionClosed>().map { it.detail }

    private fun TestScope.serve(
        fixture: ReliableFixture,
        listener: ConnectionListener,
        config: CoapEndpointConfig = fixture.endpointConfig(),
        transport: DatagramTransport? = null,
        routes: ResourceBuilder.() -> Unit = { resource("r") { get { CoapResponse.content("ok") } } },
    ): CoapEndpoint {
        val endpoint = CoapEndpoint(backgroundScope, config, transport, listeners = listOf(listener))
        CoapServer(endpoint, routes = routes)
        return endpoint
    }

    private val ping = Signal.Ping(custody = false).toMessage()
    private val custodyPing = Signal.Ping(custody = true).toMessage()

    private fun get(path: String, number: Int = 0) = CoapMessage.request(CoapCode.GET) {
        token = byteArrayOf((number shr 8).toByte(), number.toByte())
        options { uriPath(path) }
    }

    // ---------------------------------------------------------------- what a peer makes this side keep

    /** RFC 8323 §5.4: a Pong is a MUST, so a peer that never takes them is aborted (§5.6), not ignored. */
    @Test
    fun rfc8323Section5_4APeerThatPingsAndNeverReadsIsAborted() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        val endpoint = serve(fixture, listener)
        val client = fixture.rawClient()
        var sent = 0
        while (fixture.limits(Limit.PENDING_PONGS) == 0 && sent < 100_000) {
            client.send(ping, ping, ping, ping)
            sent += 4
            runCurrent()
        }
        assertEquals(1028, sent, "1024 Pongs may wait")
        assertEquals("aborted: More than 1024 Pings unanswered", fixture.closeReasons().single())
        assertEquals(1, endpoint.stats().connections, "the writer still holds the transport")

        delay(11.seconds)
        assertEquals(1, listener.accepted.single().cancelledWrites)
        assertTrue(listener.accepted.single().isClosed, "without waiting for the peer to read")
        assertEquals(0, endpoint.stats().connections)
    }

    /** RFC 8323 §5.4.1: Pongs with Custody wait for a request, and a peer that reads can pile them up too. */
    @Test
    fun rfc8323Section5_4_1PongsWithCustodyAreBoundedToo() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        serve(fixture, fixture.listen()) { resource("slow") { get { awaitCancellation() } } }
        val client = fixture.rawClient()
        client.send(get("slow"))
        repeat(1024) { client.send(custodyPing) }
        runCurrent()
        assertEquals(emptyList(), fixture.closeReasons())
        client.send(custodyPing)
        runCurrent()
        assertEquals(1, fixture.limits(Limit.PENDING_PONGS))
        assertEquals("aborted: More than 1024 Pings unanswered", fixture.closeReasons().single())
    }

    /** Pongs that were read count no more, however many there are. */
    @Test
    fun aPeerThatReadsMayPingAsOftenAsItLikes() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        serve(fixture, SlowListener(fixture.listen()))
        val client = fixture.rawClient()
        repeat(5_000) {
            client.send(ping)
            runCurrent()
        }
        assertEquals(5_000, fixture.sent(CoapCode.PONG).size)
        assertEquals(emptyList(), fixture.closeReasons())
    }

    /** RFC 8323 §3.3: every request is answered, and the reader does not wait for that, so the refusals are counted. */
    @Test
    fun rfc8323Section3_3APeerWhoseRequestsAreRefusedAndThatNeverReadsIsAborted() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        val config = fixture.endpointConfig().toBuilder().apply { maxConcurrentRequestsPerConnection = 1 }.build()
        serve(fixture, listener, config) { resource("slow") { get { awaitCancellation() } } }
        val client = fixture.rawClient()
        // One is being handled, and the writer has taken the CSM and holds it, so every refusal is queued.
        repeat(2049) {
            client.send(get("slow", it))
            runCurrent()
        }
        assertEquals(emptyList(), fixture.closeReasons(), "2048 refusals may wait")
        client.send(get("slow", 2049))
        runCurrent()
        assertEquals(1, fixture.limits(Limit.PENDING_REFUSALS))
        assertEquals("aborted: More than 2048 refused requests with their answer unread", fixture.closeReasons().single())
    }

    /** An endpoint without a server answers 5.01, from its reader too. */
    @Test
    fun rfc8323Section3_3TheRefusalsOfAnEndpointWithoutAServerAreBoundedToo() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        CoapEndpoint(backgroundScope, fixture.endpointConfig(), listeners = listOf(listener)).attach()
        val client = fixture.rawClient()
        repeat(2048) { client.send(get("r", it)) }
        runCurrent()
        assertEquals(emptyList(), fixture.closeReasons())
        listener.accepted.single().reads.value = true
        runCurrent()
        assertEquals(2048, fixture.sent(CoapCode.NOT_IMPLEMENTED).size, "every one was answered")

        listener.accepted.single().reads.value = false
        repeat(2050) { client.send(get("r", it)) }
        runCurrent()
        assertEquals(1, fixture.limits(Limit.PENDING_REFUSALS))
    }

    /** Refusals that were read count no more, and those of one read all fit, however short its requests are. */
    @Test
    fun aPeerThatReadsMayBeRefusedAsOftenAsItLikes() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        CoapEndpoint(backgroundScope, fixture.endpointConfig(), listeners = listOf(fixture.listen())).attach()
        val client = fixture.rawClient()
        val shortest = Array(6_000) {
            CoapMessage.request(CoapCode.GET) { token = byteArrayOf((it shr 8).toByte(), it.toByte()) }
        }
        client.send(*shortest)
        runCurrent()
        assertEquals(6_000, fixture.sent(CoapCode.NOT_IMPLEMENTED).size)
        assertEquals(emptyList(), fixture.closeReasons())
    }

    @Test
    fun responsesWaitWhileTooMuchIsQueuedAndGoOnWhenThePeerReads() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        var handled = 0
        val body = ByteArray(1000)
        val endpoint = serve(fixture, listener, fixture.endpointConfig().toBuilder().apply { maxConcurrentRequestsPerConnection = 256 }.build()) {
            resource("r") { get { handled++; CoapResponse.content(body) } }
        }
        val client = fixture.rawClient()
        // Fewer than 256 of them wait below, so the bound on handlers is not what stops them.
        repeat(400) {
            client.send(get("r", it))
            runCurrent()
        }
        val waiting = endpoint.stats().runningHandlers
        // 256 KiB of about 1070 bytes each.
        assertTrue(handled - waiting in 230..260, "$handled handled, $waiting waiting")
        assertTrue(waiting > 100, "the others wait with their response: $waiting")

        listener.accepted.single().reads.value = true
        delay(1.seconds)
        assertEquals(400, fixture.sent(CoapCode.CONTENT).size + fixture.sent(CoapCode.SERVICE_UNAVAILABLE).size, "every one was answered")
        assertEquals(0, endpoint.stats().runningHandlers)
        assertEquals(emptyList(), fixture.closeReasons())
    }

    // ---------------------------------------------------------------- the write-stall timeout

    @Test
    fun aPeerThatTakesNothingIsDroppedAndItsHandlersEnd() = runTest {
        val datagrams = StackFixture(this)
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        val transport = datagrams.transport()
        val config = fixture.endpointConfig().toBuilder().apply { maxConcurrentRequests = 8 }.build()
        val body = ByteArray(100_000)
        val endpoint = serve(fixture, listener, config, transport) {
            resource("large") { get { CoapResponse.content(body) } }
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val stalled = RawClient(fixture.connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)) as InMemoryByteStream)
        stalled.send(Signal.Csm(1_000_000, true).toMessage())
        repeat(300) {
            stalled.send(get("large", it))
            runCurrent()
        }
        assertEquals(4, endpoint.stats().runningHandlers, "half of them, waiting for the peer to read")
        assertTrue(fixture.limits(Limit.CONCURRENT_REQUESTS_PER_CONNECTION) > 0)
        assertEquals(0, fixture.limits(Limit.CONCURRENT_REQUESTS))
        val udp = CoapClient(datagrams.endpoint())
        val address = transport.localEndpoint
        assertEquals("ok", udp.get("coap://${address.host}:${address.port}/r").payloadAsText(), "other peers are served")

        delay(61.seconds)
        assertEquals("the peer took no data for 1m", fixture.closeReasons().single())
        assertEquals(0, endpoint.stats().runningHandlers)
        assertEquals(0, endpoint.stats().connections)
        assertEquals(0, listener.accepted.single().writing)
        assertTrue(listener.accepted.single().isClosed)
    }

    /** 100 000 bytes at 16 KiB in 59 seconds take seven minutes, with progress all the time. */
    @Test
    fun aLargeMessageOnASlowLinkIsNoStall() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), perPiece = 59.seconds)
        serve(fixture, listener) { resource("large") { get { CoapResponse.content(ByteArray(100_000)) } } }
        val client = fixture.rawClient()
        client.send(Signal.Csm(1_000_000, true).toMessage(), get("large"))
        delay(9.minutes)
        assertEquals(emptyList(), fixture.closeReasons())
        assertEquals(16 * 1024, listener.accepted.single().largestWrite)
        var received = 0
        val buffer = ByteArray(8192)
        while (received < 100_000) received += client.stream.read(buffer, 0, buffer.size)
    }

    /** A WebSocket takes a message whole, so the time it may take grows with the largest one. */
    @Test
    fun aLargeMessageOnASlowWebSocketIsNoStallEither() = runTest {
        val fixture = ReliableFixture(this)
        val inner = fixture.listen(8080, CoapScheme.COAP_WS)
        var perMessage = Duration.ZERO
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { accepted ->
                val stream = accepted as InMemoryMessageStream
                object : MessageConnection by stream {
                    override suspend fun send(message: ByteArray) {
                        delay(perMessage)
                        stream.send(message)
                    }
                }
            }
        }
        serve(fixture, listener) {
            resource("large") { get { CoapResponse.content(ByteArray(100_000)) } }
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val client = fixture.connections.connector.connect(Endpoint.WebSocket.of("127.0.0.1", 8080)) as InMemoryMessageStream
        suspend fun send(message: CoapMessage) = client.send(ReliableMessageCodec.WebSocket.encode(message))
        send(Signal.Csm(1_000_000, true).toMessage())
        delay(1.seconds)
        perMessage = 5.minutes
        send(get("large", 1))
        send(get("r", 2))
        // After ten minutes without a word from the client the server's Ping waits behind these two for five more, and
        // only then has the client half a minute to answer it.
        delay(15.minutes + 10.seconds)
        assertEquals(listOf(CoapCode.CSM, CoapCode.CONTENT, CoapCode.CONTENT, CoapCode.PING), fixture.sent(byServer = true).map { it.code })
        send(Signal.Pong(custody = false).toMessage())
        delay(1.minutes)
        assertEquals(emptyList(), fixture.closeReasons())

        perMessage = 8.minutes
        send(get("r", 3))
        delay(8.minutes)
        assertEquals(listOf("the peer took no data for 1m"), fixture.closeReasons())
    }

    /** Only what may still be on its way counts, or one large message would excuse every later stall. */
    @Test
    fun aLargeMessageLongAgoGivesAWebSocketNoMoreTime() = runTest {
        val fixture = ReliableFixture(this)
        val inner = fixture.listen(8080, CoapScheme.COAP_WS)
        var reads = true
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { accepted ->
                val stream = accepted as InMemoryMessageStream
                object : MessageConnection by stream {
                    override suspend fun send(message: ByteArray) {
                        if (!reads) awaitCancellation()
                        stream.send(message)
                    }
                }
            }
        }
        serve(fixture, listener) {
            resource("large") { get { CoapResponse.content(ByteArray(1_000_000)) } }
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val client = fixture.connections.connector.connect(Endpoint.WebSocket.of("127.0.0.1", 8080)) as InMemoryMessageStream
        suspend fun send(message: CoapMessage) = client.send(ReliableMessageCodec.WebSocket.encode(message))
        send(Signal.Csm(2_000_000, true).toMessage())
        send(get("large", 1))
        repeat(40) { send(get("r", it + 2)) }
        delay(1.seconds)
        assertEquals(41, fixture.sent(CoapCode.CONTENT).size)
        reads = false
        send(get("r", 100))
        delay(61.seconds)
        assertEquals(listOf("the peer took no data for 1m"), fixture.closeReasons())
    }

    @Test
    fun withoutAWriteStallTimeoutThePeerMayTakeAsLongAsItLikes() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        serve(fixture, listener, fixture.endpointConfig(ReliableTransportConfig(writeStallTimeout = null, acceptedIdleTimeout = null)))
        fixture.rawClient().send(get("r"))
        delay(100.minutes)
        assertEquals(emptyList(), fixture.closeReasons())
        listener.accepted.single().reads.value = true
        delay(1.seconds)
        assertEquals(1, fixture.sent(CoapCode.CONTENT).size)
    }

    // ---------------------------------------------------------------- the end of a stalled connection

    /** RFC 7252 §11.3: closing it does not make room for the next one while its transport is still held. */
    @Test
    fun aClosedConnectionCountsUntilItsTransportIsGone() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        val endpoint = serve(fixture, listener, fixture.endpointConfig(ReliableTransportConfig(maxConnections = 1)))
        val client = fixture.rawClient()
        // Lone bytes of a message whose token length is reserved (RFC 8323 §3.2).
        client.stream.write(byteArrayOf(0x0f, 0x01))
        runCurrent()
        assertTrue(fixture.closeReasons().single().startsWith("aborted: Message format error"))
        assertFalse(listener.accepted.single().isClosed)
        assertEquals(1, endpoint.stats().connections)

        val refused = fixture.rawClient()
        runCurrent()
        assertTrue(refused.stream.isClosed)
        assertEquals(1, fixture.limits(Limit.CONNECTIONS))

        delay(11.seconds)
        assertTrue(listener.accepted.first().isClosed)
        assertEquals(0, endpoint.stats().connections)
        val next = fixture.rawClient()
        runCurrent()
        assertFalse(next.stream.isClosed, "the place came back")
    }

    /** What is queued when the connection ends still goes out while the peer takes it, however slowly. */
    @Test
    fun whatIsQueuedAtTheEndGoesOutWhileThePeerReads() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), perPiece = 9.seconds)
        serve(fixture, listener)
        val client = fixture.rawClient()
        client.send(*Array(5) { get("r", it) })
        runCurrent()
        client.send(Signal.Release(emptyList(), null, "bye").toMessage())
        runCurrent()
        assertEquals("released by the peer", fixture.closeReasons().single())
        delay(59.seconds)
        assertEquals(5, fixture.sent(CoapCode.CONTENT).size)
        assertTrue(listener.accepted.single().isClosed)
        assertEquals(0, listener.accepted.single().cancelledWrites)
    }

    /** A transport whose close waits for the peer keeps the place for a limited time only. */
    @Test
    fun aCloseThatWaitsForThePeerIsCutShort() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), reads = false)
        val endpoint = serve(fixture, listener)
        val client = fixture.rawClient()
        runCurrent()
        listener.accepted.single().closeWaitsForPeer = true
        client.stream.write(byteArrayOf(0x0f, 0x01))
        delay(21.seconds)
        assertTrue(listener.accepted.single().isClosed)
        assertEquals(0, endpoint.stats().connections)
    }

    /** One common limit for all, however many do not read; the others get what is queued, the Release last (§5.5). */
    @Test
    fun rfc8323Section5_5ClosingReleasesEveryConnectionWithinOneLimit() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen(), perPiece = 100.milliseconds)
        val endpoint = serve(fixture, listener)
        val clients = List(100) { fixture.rawClient() }
        delay(1.seconds)
        listener.accepted.take(50).forEach { it.reads.value = false; it.closeWaitsForPeer = true }
        clients.forEach { it.send(get("r")) }
        runCurrent()
        var releasedBeforeTheListenerClosed = 0
        listener.closedAt = { releasedBeforeTheListenerClosed = fixture.sent(CoapCode.RELEASE, byServer = true).size }

        val before = fixture.now
        withTimeout(1.minutes) { endpoint.close() }
        assertTrue(fixture.now - before <= 2.seconds, "took ${fixture.now - before}")
        assertEquals(50, fixture.sent(CoapCode.CONTENT).size, "queued responses go out first")
        assertEquals(50, releasedBeforeTheListenerClosed, "some transports end the connections with the listener")
        withTimeout(1.minutes) { endpoint.awaitClosed() }
        assertTrue(listener.accepted.all { it.isClosed && it.writing == 0 })
        assertEquals(0, endpoint.stats().connections)
    }

    // ---------------------------------------------------------------- peers that vanished

    /** A phone that lost its network closes nothing; a Ping finds out (RFC 8323 §3.4, §5.4). */
    @Test
    fun anAcceptedConnectionWhosePeerVanishedIsAborted() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val endpoint = serve(fixture, fixture.listen())
        val vanished = fixture.rawClient()
        val quiet = fixture.client(endpointConfig = fixture.endpointConfig(ReliableTransportConfig(idleTimeout = null)))
        assertEquals("ok", quiet.get(fixture.uri("/r")).payloadAsText())
        assertEquals(2, endpoint.stats().connections)
        delay(10.minutes + 1.seconds)
        assertFalse(vanished.stream.isClosed)
        assertEquals(2, fixture.sent(CoapCode.PING, byServer = true).size)

        delay(30.seconds)
        assertTrue(vanished.stream.isClosed)
        assertEquals(1, endpoint.stats().connections, "the one that answers stays")
        delay(60.minutes)
        assertEquals(1, endpoint.stats().connections)
        assertEquals("ok", quiet.get(fixture.uri("/r")).payloadAsText())
    }

    // ---------------------------------------------------------------- the path of requests

    @Test
    fun oneConnectionGetsHalfOfTheHandlersOnly() = runTest {
        val fixture = ReliableFixture(this)
        val gate = CompletableDeferred<Unit>()
        val config = fixture.endpointConfig().toBuilder().apply { maxConcurrentRequests = 4 }.build()
        val endpoint = serve(fixture, fixture.listen(), config) {
            resource("slow") { get { gate.await(); CoapResponse.content("done") } }
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val busy = fixture.rawClient()
        busy.send(get("slow", 1), get("slow", 2), get("slow", 3))
        delay(1.seconds)
        assertEquals(2, endpoint.stats().runningHandlers)
        assertEquals(1, fixture.limits(Limit.CONCURRENT_REQUESTS_PER_CONNECTION))
        val refusal = fixture.sent(CoapCode.SERVICE_UNAVAILABLE).single()
        assertEquals("0003", refusal.tokenHex)
        assertEquals(2, refusal.options.maxAge)
        assertEquals("ok", fixture.client().get(fixture.uri("/r")).payloadAsText(), "another connection is served")

        gate.complete(Unit)
        delay(1.seconds)
        busy.send(get("r", 4))
        delay(1.seconds)
        assertEquals(listOf("0001", "0002", "0004"), fixture.sent(CoapCode.CONTENT).map { it.tokenHex }.filter { it.length == 4 && it < "0100" })
    }

    @Test
    fun aWriteThatFailsEndsTheConnectionAndItsRequests() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val listener = SlowListener(fixture.listen())
        serve(fixture, listener)
        val client = fixture.client()
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText())
        listener.accepted.single().failsToWrite = true
        val error = assertIs<CoapException>(runCatching { client.get(fixture.uri("/r")) }.exceptionOrNull())
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        assertTrue("writing failed: Broken pipe" in fixture.closeReasons())
        assertEquals("ok", client.get(fixture.uri("/r")).payloadAsText(), "on a new connection")
    }
}
