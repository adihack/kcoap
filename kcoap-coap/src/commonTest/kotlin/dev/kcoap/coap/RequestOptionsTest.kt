package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.Signal
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Requests whose options no client should send. RFC 7252 §5.4.3 treats a value outside the length range of its option
 * like an unrecognized option: an elective one MUST be ignored (§5.4.1), so the request gets its ordinary answer, and
 * a critical one gets 4.02. Whatever comes, a Confirmable request gets an answer or a Reset, and nothing in the server
 * fails: a failure is an ERROR record with a stack trace, which a peer could then produce with every datagram.
 *
 * TRACE is on, since the messaging layers then print every message before anything has checked its options.
 */
class RequestOptionsTest {
    private val records = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.TRACE; sink = LogSink { records += it } })
    private val errors: List<String> get() = records.filter { it.level == LogLevel.ERROR }.map { "${it.message}: ${it.error}" }

    private fun CoapEndpointConfig.logged() = toBuilder().apply { loggerFactory = loggers }.build()

    private class Gauge : ObservableResource("gauge") {
        override suspend fun handleGet(context: RequestContext) = CoapResponse.content("1")
    }

    private val routes: ResourceBuilder.() -> Unit = {
        resource("r") {
            get { CoapResponse.content("ok") }
            put { CoapResponse.changed() }
            post { CoapResponse.changed() }
        }
        resource("streamed") { putStreamed(maxSize = 1000) { body -> CoapResponse.changed().also { body.collect {} } } }
        resource("big") { get { CoapResponse.content(ByteArray(300)) } }
        add(Gauge())
    }

    private suspend fun assertOptionsOfABadLengthAreIgnored(client: CoapClient, uri: String, events: List<EndpointEvent>) {
        val elective = CoapOptions.all.filter { !it.isCritical }
        for (definition in elective) for (length in 0..9) {
            val option = CoapOption(definition.number, ByteArray(length) { 0 })
            if (option.isWellFormed) continue
            val before = events.count { it is EndpointEvent.RequestCompleted }
            val response = client.get(uri) { options { add(option) } }
            assertEquals(CoapCode.CONTENT, response.code, "$option")
            assertEquals("ok", response.payloadAsText(), "$option")
            assertEquals(1, events.count { it is EndpointEvent.RequestCompleted } - before, "$option: reported")
        }
        for (length in 4..9) {
            val option = CoapOption(CoapOptions.BLOCK2.number, ByteArray(length) { 1 })
            assertEquals(CoapCode.BAD_OPTION, client.get(uri) { options { add(option) } }.code, "critical: $option")
        }
        assertEquals(emptyList(), errors)
        assertTrue(records.any { it.level == LogLevel.TRACE && "No-Response: 0000000000000000" in it.message }, "it was printed")
    }

    @Test
    fun rfc7252Section5_4_3ElectiveOptionsOfABadLengthAreIgnoredOverUdp() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(endpointConfig = fixture.endpointConfig().logged(), routes = routes)
        val client = fixture.client(endpointConfig = fixture.endpointConfig().logged())
        assertOptionsOfABadLengthAreIgnored(client, fixture.uri(server, "/r"), fixture.events)
    }

    @Test
    fun rfc7252Section5_4_3ElectiveOptionsOfABadLengthAreIgnoredOverAConnection() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(endpointConfig = fixture.endpointConfig().logged(), routes = routes)
        val client = fixture.client(endpointConfig = fixture.endpointConfig().logged())
        assertOptionsOfABadLengthAreIgnored(client, fixture.uri("/r"), fixture.events)
        assertEquals(1, fixture.events.count { it is EndpointEvent.ConnectionOpened && it.isInitiator }, "one connection for all")
    }

    /** Every critical option that kcoap knows, with each length that its value must not have. */
    private val criticalOptionsOfABadLength: List<CoapOption> =
        CoapOptions.all.filter { it.isCritical }.flatMap { definition ->
            (0..9).map { CoapOption(definition.number, ByteArray(it) { 1 }) }.filter { !it.isWellFormed }
        }

    /** One that a server reads before it has checked them all would fail there, with a 5.00 and an ERROR record. */
    private suspend fun assertCriticalOptionsOfABadLengthAreRefused(ask: suspend (CoapOption) -> CoapMessage) {
        val numbers = criticalOptionsOfABadLength.map { it.number }.toSet()
        val blocks = setOf(CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.Q_BLOCK1, CoapOptions.Q_BLOCK2)
        assertTrue(numbers.containsAll(blocks.map { it.number }), "$numbers")
        for (option in criticalOptionsOfABadLength) assertEquals(CoapCode.BAD_OPTION, ask(option).code, "$option")
        assertEquals(emptyList(), errors)
    }

    private fun qBlock(isEnabled: Boolean) =
        CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = isEnabled, onReliableTransports = isEnabled))

    @Test
    fun rfc7252Section5_4_3CriticalOptionsOfABadLengthAreRefusedOverUdp() = runTest {
        for (hasQBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val server = fixture.server(qBlock(hasQBlock), fixture.endpointConfig().logged(), routes = routes)
            val client = RawClient.of(fixture, server)
            for (path in listOf("r", "streamed")) {
                assertCriticalOptionsOfABadLengthAreRefused { option ->
                    client.ask(CoapCode.PUT, path, byteArrayOf(1)) { add(option) }
                }
            }
        }
    }

    @Test
    fun rfc7252Section5_4_3CriticalOptionsOfABadLengthAreRefusedOverAConnection() = runTest {
        for (hasQBlock in listOf(false, true)) {
            val fixture = ReliableFixture(this)
            val logged = fixture.endpointConfig().logged()
            fixture.server(config = qBlock(hasQBlock), endpointConfig = logged, routes = routes)
            val address = Endpoint.Tcp("127.0.0.1", 5683)
            val connection = fixture.connections.connector.connect(address) as InMemoryByteStream
            connection.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, true).toMessage()))
            delay(10.milliseconds)
            for (path in listOf("r", "streamed")) {
                assertCriticalOptionsOfABadLengthAreRefused { option ->
                    connection.write(ReliableMessageCodec.Tcp.encode(request(CoapCode.PUT, path) { add(option) }))
                    runCurrent()
                    fixture.sent(byServer = true).last()
                }
            }
            assertTrue(!connection.isClosed, "the connection stays")
        }
    }

    /** RFC 7967 §2: the 4.02 for a critical option the server cannot read is no failure of the server, and may be suppressed. */
    @Test
    fun aBlock1OfABadLengthBesideNoResponseIsABadOption() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(endpointConfig = fixture.endpointConfig().logged(), routes = routes)
        val client = RawClient.of(fixture, server)
        suspend fun put(noResponse: Int) = client.ask(CoapCode.PUT, "/r", byteArrayOf(1)) {
            add(CoapOption(CoapOptions.BLOCK1.number, ByteArray(4) { 1 }))
            noResponse(noResponse)
        }

        assertEquals(CoapCode.BAD_OPTION, put(noResponse = 2).code, "2.xx responses are not wanted, this is none")
        assertEquals(CoapCode.EMPTY, put(noResponse = 8).code, "4.xx responses are not wanted")
        assertEquals(emptyList(), errors)
    }

    /**
     * RFC 7252 §3.2: a string option is UTF-8, and §5.4.1 answers a critical option that a server cannot process with
     * 4.02, or rejects it in a Non-confirmable message. Read with U+FFFD in place of what is no UTF-8, every such path
     * would be one and the same resource.
     */
    @Test
    fun rfc7252Section3_2APathOrQueryThatIsNotUtf8IsRefused() = runTest {
        val fixture = StackFixture(this)
        val served = mutableListOf<List<String>>()
        val server = fixture.server(endpointConfig = fixture.endpointConfig().logged()) {
            resource("\uFFFD") { get { CoapResponse.content("replaced") } }
            resource("r") {
                get {
                    served += options.uriQuery
                    CoapResponse.content("ok")
                }
            }
        }
        val client = RawClient.of(fixture, server)
        val bad = byteArrayOf(0xFF.toByte())
        val path = CoapOption(CoapOptions.URI_PATH.number, bad)
        val query = CoapOption(CoapOptions.URI_QUERY.number, bad)
        val host = CoapOption(CoapOptions.URI_HOST.number, bad)

        val refused = client.ask(CoapCode.GET, "") { add(path) }
        assertEquals(CoapCode.BAD_OPTION, refused.code)
        assertEquals("Unrecognized critical option 11", refused.payloadAsText())
        assertEquals(CoapCode.BAD_OPTION, client.ask(CoapCode.GET, "r") { add(query) }.code)
        assertEquals(CoapCode.BAD_OPTION, client.ask(CoapCode.GET, "r") { add(host) }.code)
        // U+FFFD itself is a character like any other.
        assertEquals("replaced", client.ask(CoapCode.GET, "\uFFFD").payloadAsText())
        assertEquals("ok", client.ask(CoapCode.GET, "r") { uriQuery("q=\u00FC\u20AC") }.payloadAsText())
        assertEquals(listOf(listOf("q=\u00FC\u20AC")), served)
        assertEquals(emptyList(), errors)
    }

    /** Requests with an option of every kind a server reads, for the mutations to start from. */
    private val seeds: List<CoapMessage> = listOf(
        request(CoapCode.GET, "r") { accept(0); noResponse(8); etag(byteArrayOf(1)); hopLimit(4) },
        request(CoapCode.PUT, "r") { block1(BlockOption(0, true, 2)); size1(200); contentFormat(0); ifNoneMatch() },
        request(CoapCode.POST, "r") { requestTag(byteArrayOf(1)); echo(byteArrayOf(1, 2)); block1(BlockOption(0, false, 2)) },
        request(CoapCode.GET, "big") { block2(BlockOption(0, false, 2)); size2(0) },
        request(CoapCode.GET, "gauge") { observe(0); uriQuery("a=b") },
        request(CoapCode.GET, ".well-known") { uriPath("core"); uriQuery("rt=x") },
    )

    private fun request(method: CoapCode, path: String, options: OptionSet.Builder.() -> Unit) = CoapMessage.request(method) {
        type = CoapMessageType.CON
        token = byteArrayOf(1, 2)
        options {
            uriPath(path)
            options()
        }
        if (method != CoapCode.GET) payload(ByteArray(64) { 'a'.code.toByte() }.decodeToString())
    }

    @Test
    fun aMutatedConfirmableRequestGetsAnAnswerOrAReset() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(endpointConfig = fixture.endpointConfig().logged(), routes = routes)
        val peer = fixture.transport()
        val random = Random(12)
        repeat(3_000) { round ->
            val messageId = round and 0xFFFF
            val encoded = UdpMessageCodec.encode(seeds.random(random).toBuilder().apply { this.messageId = messageId }.build())
            // The header stays, so the server knows that it got a Confirmable request, and which one it answers.
            val datagram = encoded.copyOfRange(0, 4) + ByteMutator.mutate(encoded.copyOfRange(4, encoded.size), random)
            peer.send(fixture.address(server.endpoint), datagram)
            val answer = withTimeoutOrNull(3.seconds) { peer.replyTo(messageId) }
            assertNotNull(answer, "round $round: ${runCatching { UdpMessageCodec.decode(datagram) }}")
            assertEquals(emptyList(), errors, "round $round: ${runCatching { UdpMessageCodec.decode(datagram) }}")
            records.clear()
        }
    }

    /** The next ACK or Reset with [messageId]; a separate response or a notification of an earlier round is skipped. */
    private suspend fun InMemoryTransport.replyTo(messageId: Int): CoapMessage {
        while (true) {
            val reply = UdpMessageCodec.decode((receive() as DatagramEvent.Received).datagram)
            val isReply = reply.type == CoapMessageType.ACK || reply.type == CoapMessageType.RST
            if (isReply && reply.messageId == messageId) return reply
        }
    }

    /** RFC 8323 §3.3: on a connection every request is answered, unless it asks not to be (RFC 7967). */
    @Test
    fun aRequestWithMutatedOptionsIsAnsweredOnAConnection() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(endpointConfig = fixture.endpointConfig().logged(), routes = routes)
        val connection = fixture.connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)) as InMemoryByteStream
        connection.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, true).toMessage()))
        delay(10.milliseconds)
        val random = Random(34)
        var answered = 0
        repeat(3_000) { round ->
            val encoded = UdpMessageCodec.encode(seeds.random(random))
            val datagram = encoded.copyOfRange(0, 4) + ByteMutator.mutate(encoded.copyOfRange(4, encoded.size), random)
            val request = runCatching { UdpMessageCodec.decode(datagram) }.getOrNull() ?: return@repeat
            val before = fixture.sent(byServer = true).size
            connection.write(ReliableMessageCodec.Tcp.encode(request))
            runCurrent()
            val answers = fixture.sent(byServer = true).drop(before)
            if (request.options.noResponse == null) {
                assertEquals(1, answers.count { it.isResponse && it.tokenHex == request.tokenHex }, "round $round: $request")
                answered++
            }
            assertTrue(!connection.isClosed, "round $round: the connection stays")
            assertEquals(emptyList(), errors, "round $round: $request")
            records.clear()
        }
        assertTrue(answered > 1_000, "$answered requests that wanted an answer")
    }
}
