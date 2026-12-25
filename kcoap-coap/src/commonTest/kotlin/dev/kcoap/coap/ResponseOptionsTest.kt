package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.RetryAfter
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.RawPeer
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Responses whose options no server should send: values outside the length range of their option, repeated options, and
 * mutated messages. Whatever arrives, a call of the client returns a response or throws [CoapException], as documented:
 * on Apple platforms any other exception ends the process, since `@Throws` lists only that one. A malformed critical
 * option makes the response unacceptable like an unknown one (RFC 7252 §5.4.1); an elective one is ignored (§5.4.3).
 */
class ResponseOptionsTest {
    private class Setup(val fixture: StackFixture, val peer: RawPeer, val client: CoapClient) {
        /** Runs the server: answers the n-th request (from 0) with the messages of [answer]. */
        fun serve(answer: (Int, CoapMessage) -> List<CoapMessage>): Job = fixture.test.backgroundScope.launch {
            var count = 0
            while (true) {
                val message = peer.receive()
                if (message.isRequest) answer(count++, message).forEach { peer.send(it) }
            }
        }

        fun sent(type: CoapMessageType): List<CoapMessage> = fixture.sentBy(client.endpoint).filter { it.type == type }
    }

    private suspend fun setup(fixture: StackFixture, config: CoapClientConfig = CoapClientConfig.Default) =
        Setup(fixture, RawPeer(fixture.transport()), fixture.client(config))

    private fun piggybacked(request: CoapMessage, code: CoapCode, block: CoapMessage.Builder.() -> Unit) =
        CoapMessage.response(request, code) {
            type = CoapMessageType.ACK
            messageId = request.messageId
            block()
        }

    private fun answer(request: CoapMessage, code: CoapCode = CoapCode.CONTENT, vararg added: CoapOption) =
        piggybacked(request, code) {
            payload("x")
            options { added.forEach { add(it) } }
        }

    /** RFC 7252 §5.4.6: odd numbers are critical. */
    private val CoapOption.isCritical: Boolean get() = number % 2 == 1

    /** Every registered option with every length up to 9 bytes, and one past its maximum, that is outside its range. */
    private val badOptions: List<CoapOption> = CoapOptions.all.flatMap { definition ->
        ((0..9) + (definition.maxLength + 1))
            .filter { it !in definition.minLength..definition.maxLength }
            .map { length -> CoapOption(definition.number, ByteArray(length) { 1 }) }
    }

    @Test
    fun rfc7252Section5_4_3AResponseWithABadLengthIsRejectedOrReadWithoutTheOption() = runTest {
        for (option in badOptions) {
            val setup = setup(StackFixture(this))
            val server = setup.serve { _, request -> listOf(answer(request, added = arrayOf(option))) }
            val result = runCatching { setup.client.get(setup.peer.uri("/x")) }
            if (option.isCritical) {
                assertEquals(CoapException.Reason.BAD_RESPONSE, assertIs<CoapException>(result.exceptionOrNull(), "$option").reason)
                assertTrue(option.number.toString() in result.exceptionOrNull()?.message.orEmpty(), "names the option")
            } else {
                assertEquals("x", result.getOrThrow().payloadAsText(), "$option")
            }
            server.cancel()
        }
    }

    @Test
    fun aBlock2OfABadLengthInASeparateResponseIsResetLikeAnUnknownOption() = runTest {
        for (type in listOf(CoapMessageType.CON, CoapMessageType.NON)) {
            val setup = setup(StackFixture(this))
            val block2 = CoapOption(CoapOptions.BLOCK2.number, byteArrayOf(1, 0, 0, 0))
            var response: CoapMessage? = null
            setup.serve { _, request ->
                val separate = setup.peer.response(request, type, "x") { options { add(block2) } }
                response = separate
                listOf(CoapMessage.empty(CoapMessageType.ACK, request.messageId), separate)
            }
            val error = assertFailsWith<CoapException> { setup.client.get(setup.peer.uri("/x")) }
            assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
            assertEquals(listOf(response?.messageId), setup.sent(CoapMessageType.RST).map { it.messageId }, "$type")
            assertEquals(emptyList(), setup.sent(CoapMessageType.ACK))
        }
    }

    /** §5.4.5: a second occurrence of an option that is not repeatable is treated like an unrecognized one. */
    @Test
    fun rfc7252Section5_4_5ARepeatedBlock2IsRejected() = runTest {
        val setup = setup(StackFixture(this))
        val last = CoapOption.uint(CoapOptions.BLOCK2.number, 0)
        setup.serve { _, request -> listOf(answer(request, added = arrayOf(last, last))) }
        val error = assertFailsWith<CoapException> { setup.client.get(setup.peer.uri("/x")) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
    }

    @Test
    fun aNotificationWithABadLengthIsRejectedOrReadWithoutTheOption() = runTest {
        for (option in badOptions) {
            val setup = setup(StackFixture(this))
            setup.serve { count, request ->
                if (count > 0) return@serve listOf(answer(request)) // The deregistration.
                val registered = piggybacked(request, CoapCode.CONTENT) { payload("0"); options { observe(1) } }
                val notification = setup.peer.response(request, CoapMessageType.CON, "1") {
                    // The bad one comes in place of the Observe option of the notification, not beside it.
                    options { if (option.number != CoapOptions.OBSERVE.number) observe(2); add(option) }
                }
                val following = setup.peer.response(request, CoapMessageType.CON, "2") { options { observe(3) } }
                listOf(registered, notification, following)
            }
            val received = mutableListOf<String>()
            val error = runCatching { setup.client.observe(setup.peer.uri("/x")).take(3).collect { received += it.payloadAsText() } }
                .exceptionOrNull()
            when {
                option.isCritical -> {
                    assertEquals(CoapException.Reason.BAD_RESPONSE, assertIs<CoapException>(error, "$option").reason)
                    assertEquals(listOf("0"), received, "$option")
                    // RFC 7641 §3.6: the Reset ends the observation. The one after it answers a token unknown by then.
                    assertEquals(2, setup.sent(CoapMessageType.RST).size, "$option")
                }
                // Without an Observe option that counts, the server has ended the observation (RFC 7641 §3.2).
                option.number == CoapOptions.OBSERVE.number -> {
                    assertEquals(null, error, "$option")
                    assertEquals(listOf("0", "1"), received, "$option")
                }
                else -> {
                    assertEquals(null, error, "$option")
                    assertEquals(listOf("0", "1", "2"), received, "$option")
                }
            }
        }
    }

    @Test
    fun aLaterBlockWithABadLengthFailsTheTransferOrIsReadWithoutTheOption() = runTest {
        for (option in badOptions) {
            val setup = setup(StackFixture(this))
            setup.serve { count, request ->
                val response = piggybacked(request, CoapCode.CONTENT) {
                    payload = ByteArray(if (count == 0) 64 else 5) { 'a'.code.toByte() }
                    options {
                        if (count == 0 || option.number != CoapOptions.BLOCK2.number) block2(BlockOption(count.toLong(), count == 0, 2))
                        if (count == 1) add(option)
                    }
                }
                listOf(response)
            }
            val result = runCatching { setup.client.get(setup.peer.uri("/x")) }
            if (option.isCritical) {
                assertEquals(CoapException.Reason.BAD_RESPONSE, assertIs<CoapException>(result.exceptionOrNull(), "$option").reason)
            } else {
                assertEquals(69, result.getOrThrow().payloadAsText().length, "$option")
            }
        }
    }

    @Test
    fun anUploadAnsweredWithABadBlock1FailsWithCoapException() = runTest {
        for (length in 4..9) {
            val setup = setup(StackFixture(this))
            setup.serve { _, request ->
                listOf(answer(request, CoapCode.CONTINUE, CoapOption(CoapOptions.BLOCK1.number, ByteArray(length) { 1 })))
            }
            val error = assertFailsWith<CoapException> { setup.client.put(setup.peer.uri("/x"), ByteArray(3000)) }
            assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        }
    }

    /** RFC 8516 §4: a 4.29 whose Max-Age cannot be read has the default of 60 s (RFC 7252 §5.10.5). */
    @Test
    fun aRefusalWithABadMaxAgeIsWaitedOutForTheDefault() = runTest {
        val fixture = StackFixture(this)
        val setup = setup(fixture)
        setup.serve { count, request ->
            if (count > 0) return@serve listOf(answer(request))
            listOf(answer(request, CoapCode.TOO_MANY_REQUESTS, CoapOption(CoapOptions.MAX_AGE.number, ByteArray(8) { 1 })))
        }
        val request = CoapRequest(CoapCode.GET, CoapUri.parse(setup.peer.uri("/x")))
        assertEquals("x", RetryAfter().request(setup.client, request).payloadAsText())
        assertEquals(60, fixture.now.inWholeSeconds)
    }

    /** RFC 8613 §4.1.1: the options inside the ciphertext are checked too, after verification. */
    @Test
    fun anInnerOptionOfABadLengthIsRejectedAfterVerification() = runTest {
        val security = object : ClientMessageSecurity {
            override suspend fun protectRequest(
                request: CoapMessage,
                peer: Endpoint,
                maxMessageSize: Int,
            ) = object : SimpleProtected {
                override val message: CoapMessage = request

                override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
                    val inner = response.toBuilder().apply {
                        options { add(CoapOption(CoapOptions.BLOCK2.number, ByteArray(8) { 1 })) }
                    }
                    return ResponseVerification.Verified(inner.build())
                }
            }
        }
        val setup = setup(StackFixture(this), CoapClientConfig { this.security = security })
        setup.serve { _, request -> listOf(answer(request)) }
        val error = assertFailsWith<CoapException> { setup.client.get(setup.peer.uri("/x")) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
    }

    /**
     * Mutated responses to every kind of call: whatever the peer sends, a call ends with a response or a
     * [CoapException]. The header's Message ID and token are left as they are, so that responses reach the call.
     */
    @Test
    fun aMutatedResponseGivesAResponseOrCoapException() = runTest {
        val random = Random(8)
        var failures = 0
        var responses = 0
        repeat(1_500) { round ->
            val setup = setup(StackFixture(this, seed = round), CoapClientConfig { preferredBlockSize = 64 })
            val server = setup.serve { count, request ->
                // A server that answers every block with an empty one could keep a transfer going for ever.
                if (count >= MAX_ANSWERS) return@serve emptyList()
                val notifications = if (request.options.observe == 0L) 2 else 0
                val separate = List(notifications) { setup.peer.response(request, CoapMessageType.CON, "n") { plausible(request, it + 1) } }
                (listOf(piggybacked(request, codeFor(request, count)) { plausible(request, count) }) + separate)
                    .mapNotNull { if (random.nextBoolean()) mutate(it, random) else it }
            }
            val calls = listOf<suspend () -> Any?>(
                { setup.client.get(setup.peer.uri("/x")) },
                { setup.client.put(setup.peer.uri("/x"), ByteArray(200)) },
                // An observation whose notifications were lost to the mutations waits for the next one.
                { withTimeoutOrNull(5.minutes) { setup.client.observe(setup.peer.uri("/x")).take(3).toList() } },
                { RetryAfter().request(setup.client, CoapRequest(CoapCode.GET, CoapUri.parse(setup.peer.uri("/x")))) },
                { setup.client.discover(setup.peer.uri("")) },
            )
            val error = runCatching { calls[round % calls.size]() }.exceptionOrNull()
            if (error == null) responses++ else failures++
            assertTrue(error == null || error is CoapException, "round $round: $error\n${setup.fixture.traffic.joinToString("\n")}")
            server.cancel()
            setup.client.close()
        }
        assertTrue(responses > 300 && failures > 300, "mutations of both kinds: $responses responses, $failures failures")
    }

    /** Mutates some responses of a kcoap server on their way out, and loses every one after [MAX_SENT]. */
    private inner class Mutator(private val random: Random) : MessageInterceptor {
        private var sent = 0

        override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? = when {
            !message.isResponse -> message
            sent++ >= MAX_SENT -> null
            random.nextInt(4) == 0 -> mutate(message, random)
            else -> message
        }
    }

    private class Peers(val server: CoapServer, val client: CoapClient, val uri: String)

    private class Gauge(private val body: ByteArray) : ObservableResource("gauge") {
        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(body)
    }

    /**
     * What the scripted server of the test above does not do: bodies and notifications in Q-Block blocks (RFC 9177),
     * and responses on a connection (RFC 8323). Besides the outcome of the call the client's log counts: an ERROR
     * record is a failure that one of its boundaries caught, which a peer must not be able to cause.
     */
    private suspend fun TestScope.assertOnlyCoapException(
        rounds: Int,
        network: suspend (seed: Int, server: MessageInterceptor, routes: ResourceBuilder.() -> Unit, client: LoggerFactory) -> Peers,
    ) {
        val errors = mutableListOf<LogRecord>()
        val loggers = LoggerFactory(LogConfig.build { level = LogLevel.TRACE; sink = LogSink { if (it.level == LogLevel.ERROR) errors += it } })
        val random = Random(21)
        val body = ByteArray(700) { 'a'.code.toByte() }
        var failures = 0
        var responses = 0
        repeat(rounds) { round ->
            val gauge = Gauge(body)
            val peers = network(round, Mutator(random), {
                resource("x") {
                    get { CoapResponse.content(body, ContentFormat.TEXT_PLAIN) }
                    put { CoapResponse.changed() }
                    fetch { CoapResponse.content(body) }
                }
                add(gauge)
            }, loggers)
            val client = peers.client
            val uri = peers.uri
            val type: CoapRequest.Builder.() -> Unit = { if (round % 2 == 0) nonConfirmable() }
            val calls = listOf<suspend () -> Any?>(
                { client.get("$uri/x", type) },
                { client.put("$uri/x", body, configure = type) },
                { client.fetch("$uri/x", body, configure = type) },
                {
                    val changes = backgroundScope.launch { while (true) { delay(20.seconds); gauge.notifyObservers() } }
                    // An observation whose notifications were lost to the mutations waits for the next one.
                    withTimeoutOrNull(5.minutes) { client.observe("$uri/gauge", type).take(3).toList() }.also { changes.cancel() }
                },
            )
            val error = runCatching { calls[round / 2 % calls.size]() }.exceptionOrNull()
            if (error == null) responses++ else failures++
            assertTrue(error == null || error is CoapException, "round $round: $error")
            client.endpoint.close()
            peers.server.endpoint.close()
            assertEquals(emptyList(), errors.map { "${it.message}: ${it.error}" }, "round $round")
        }
        assertTrue(responses > rounds / 10 && failures > rounds / 10, "mutations of both kinds: $responses responses, $failures failures")
    }

    private val qBlockServer = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))

    private fun clientConfig(isQBlock: Boolean) = CoapClientConfig {
        preferredBlockSize = 64
        if (isQBlock) qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, onReliableTransports = true)
    }

    @Test
    fun aMutatedQBlockResponseGivesAResponseOrCoapException() = runTest {
        assertOnlyCoapException(300) { seed, mutator, routes, loggers ->
            val fixture = StackFixture(this, seed)
            val server = fixture.server(qBlockServer, fixture.endpointConfig(interceptors = listOf(mutator)), routes = routes)
            val client = fixture.client(clientConfig(isQBlock = true), fixture.endpointConfig().toBuilder().apply { loggerFactory = loggers }.build())
            Peers(server, client, fixture.uri(server))
        }
    }

    @Test
    fun aMutatedResponseOnAConnectionGivesAResponseOrCoapException() = runTest {
        assertOnlyCoapException(300) { seed, mutator, routes, loggers ->
            val fixture = ReliableFixture(this, chunkSize = 64)
            val server = fixture.server(config = qBlockServer, endpointConfig = fixture.endpointConfig(interceptors = listOf(mutator)), routes = routes)
            val client = fixture.client(
                clientConfig(isQBlock = seed % 3 == 0),
                fixture.endpointConfig().toBuilder().apply { loggerFactory = loggers }.build(),
            )
            Peers(server, client, fixture.uri())
        }
    }

    private fun codeFor(request: CoapMessage, count: Int): CoapCode = when {
        request.options.block1?.more == true -> CoapCode.CONTINUE
        count % 5 == 4 -> CoapCode.TOO_MANY_REQUESTS
        else -> CoapCode.CONTENT
    }

    /** Fills a response as a server doing Block-wise and Observe sends it, with every option a client reads. */
    private fun CoapMessage.Builder.plausible(request: CoapMessage, count: Int) {
        val hasMore = count < 2
        payload = ByteArray(if (hasMore) 64 else 9) { 'a'.code.toByte() }
        options {
            request.options.observe?.let { observe(count.toLong()) }
            contentFormat(ContentFormat.LINK_FORMAT)
            maxAge(1)
            etag(byteArrayOf(1, 2))
            request.options.block1?.let { block1(it) }
            block2(BlockOption(request.options.block2?.number ?: 0, hasMore, 2))
            size2(137)
        }
    }

    /**
     * [message] with bytes changed after its header, or null when that is no CoAP message, which a client never sees;
     * else with one more option, or another value for it: most bytes are payload, so a changed one rarely gives an
     * option that still parses a length outside its range.
     */
    private fun mutate(message: CoapMessage, random: Random): CoapMessage? {
        if (random.nextBoolean()) {
            val option = CoapOption(CoapOptions.all.random(random).number, random.nextBytes(random.nextInt(10)))
            return message.toBuilder().options { if (random.nextBoolean()) remove(option.number); add(option) }.build()
        }
        val encoded = UdpMessageCodec.encode(message)
        val header = 4 + message.token.size
        val mutated = encoded.copyOfRange(0, header) + ByteMutator.mutate(encoded.copyOfRange(header, encoded.size), random)
        return runCatching { UdpMessageCodec.decode(mutated) }.getOrNull()
    }

    private companion object {
        const val MAX_ANSWERS = 12

        /** More than the calls need, so a transfer that a mutation keeps going ends. */
        const val MAX_SENT = 100
    }
}
