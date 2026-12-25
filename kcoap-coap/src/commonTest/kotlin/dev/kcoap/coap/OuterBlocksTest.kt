package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * The server's side of RFC 8613 §4.1.3.4.2 (ADR 0022): a protected request that a proxy cut into Outer Block1 blocks is
 * put together before message security sees it, and its response goes back in the Outer Block2 blocks a proxy asks for.
 * [Proxy] plays the proxy, and those who have no key, with the messages of [Toy].
 */
class OuterBlocksTest {
    /** Sends messages as a test makes them from one address, and returns the answer to each. */
    private class Proxy(val transport: InMemoryTransport, private val server: Endpoint) {
        private var next = 1

        suspend fun ask(message: CoapMessage, type: CoapMessageType = CoapMessageType.CON): CoapMessage {
            send(message, type)
            return receive()
        }

        suspend fun receive(): CoapMessage =
            UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)

        suspend fun send(message: CoapMessage, type: CoapMessageType = CoapMessageType.CON) {
            val numbered = message.toBuilder().apply {
                this.type = type
                messageId = next++
                token = byteArrayOf(next.toByte(), (next shr 8).toByte())
            }.build()
            transport.send(server, UdpMessageCodec.encode(numbered))
        }
    }

    private class Setup(
        val fixture: StackFixture,
        val server: CoapServer,
        val security: ServerSide,
        val received: List<ByteArray>,
    ) {
        suspend fun proxy() = Proxy(fixture.transport(), fixture.address(server.endpoint))
    }

    private fun CoapEndpointConfig.with(change: CoapEndpointConfig.Builder.() -> Unit): CoapEndpointConfig =
        toBuilder().apply(change).build()

    /** A server whose `/r` keeps what is posted, and answers it, as it answers a GET, with [answer]. */
    private suspend fun TestScope.setup(
        maxSize: Int = CoapEndpointConfig.DEFAULT_MAX_UNFRAGMENTED_SIZE,
        maxConcurrentTransfers: Int = 64,
        kids: Set<Byte> = setOf(1, 2),
        answer: ByteArray = "done".encodeToByteArray(),
        change: CoapEndpointConfig.Builder.() -> Unit = {},
    ): Setup {
        val fixture = StackFixture(this)
        val security = ServerSide(kids = kids)
        val received = mutableListOf<ByteArray>()
        val endpointConfig = fixture.endpointConfig().with {
            maxUnfragmentedSize = maxSize
            change()
        }
        val config = CoapServerConfig(security = security, maxConcurrentTransfers = maxConcurrentTransfers)
        val server = fixture.server(config, endpointConfig) {
            resource("r") {
                get { CoapResponse.content(answer) }
                post {
                    received += payload
                    CoapResponse(CoapCode.CHANGED, payload = answer)
                }
            }
        }
        return Setup(fixture, server, security, received)
    }

    private fun bytes(size: Int, seed: Int = 0) = ByteArray(size) { (it * 31 + it / 256 + seed).toByte() }

    /** A protected POST of [body] to `/r`, from the context [kid], as one message. */
    private fun protected(body: ByteArray, kid: Byte = 1): CoapMessage = Toy.seal(
        CoapMessage.request(CoapCode.POST) {
            options { uriPath("r") }
            payload = body
        },
        CoapCode.POST,
        byteArrayOf(kid),
    )

    /** Block [number] of [whole] in blocks of [size] bytes. */
    private fun block(whole: CoapMessage, number: Int, size: Int = 64): CoapMessage {
        val from = number * size
        val end = minOf(whole.payloadSize, from + size)
        return whole.toBuilder().apply {
            payload = whole.payload.copyOfRange(from, end)
            options { block1(BlockOption(number.toLong(), end < whole.payloadSize, BlockOption.sizeExponentFor(size))) }
        }.build()
    }

    private fun blocks(whole: CoapMessage, size: Int = 64): List<CoapMessage> =
        List((whole.payloadSize + size - 1) / size) { block(whole, it, size) }

    private fun assertDone(response: CoapMessage, control: BlockOption? = null) {
        assertNotNull(response.options.oscore, "protected: $response")
        assertEquals("done", Toy.open(response).payload.decodeToString())
        control?.let { assertEquals(it, response.options.block1) }
    }

    // ---------------------------------------------------------------- Block1

    /**
     * "An endpoint receiving an OSCORE message with an Outer Block option SHALL first process this option according to
     * [RFC7959], until all blocks of the OSCORE message have been received ... In the former case, the processing of the
     * OSCORE message continues as defined in this document."
     */
    @Test
    fun rfc8613Section4_1_3_4_2ARequestInOuterBlocksIsPutTogetherBeforeItIsVerified() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val body = bytes(200)
        val blocks = blocks(protected(body))

        for ((number, block) in blocks.dropLast(1).withIndex()) {
            val answer = proxy.ask(block)
            assertEquals(CoapCode.CONTINUE, answer.code)
            assertEquals(BlockOption(number.toLong(), true, 2), answer.options.block1)
            assertNull(answer.options.oscore, "there is nothing to protect it for yet")
            assertEquals(1, setup.server.stats().block1Transfers)
        }
        assertDone(proxy.ask(blocks.last()), BlockOption(blocks.size - 1L, false, 2))
        assertContentEquals(body, setup.received.single())
        assertEquals(0, setup.server.stats().block1Transfers)
        assertEquals(0, setup.security.challenged)
    }

    @Test
    fun aMessageThatFitsOneOuterBlockIsWhole() = runTest {
        val setup = setup()
        val whole = protected(bytes(10)).toBuilder().options { block1(BlockOption(0, false, 6)) }.build()
        assertDone(setup.proxy().ask(whole), BlockOption(0, false, 6))
    }

    @Test
    fun rfc7959Section2_3TheServerAsksForItsBlockSizeOnTheOuterLayerToo() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = ServerSide(), maxBlockSize = 32)) {
            resource("r") { post { CoapResponse(CoapCode.CHANGED, payload = "done".encodeToByteArray()) } }
        }
        val proxy = Proxy(fixture.transport(), fixture.address(server.endpoint))
        val whole = protected(bytes(100))

        assertEquals(BlockOption(0, true, 1), proxy.ask(block(whole, 0)).options.block1)
        val rest = (2 until (whole.payloadSize + 31) / 32).map { proxy.ask(block(whole, it, size = 32)) }
        assertDone(rest.last())
    }

    /**
     * "A proxy SHOULD mitigate a potential mix-up of blocks from concurrent requests to the same server": one that does
     * not, and sends the blocks of two requests as they come, mixes up nothing here.
     */
    @Test
    fun rfc8613Section4_1_3_4_2BlocksOfTwoRequestsThroughOneProxyNeverMix() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val bodies = listOf(bytes(200, seed = 1), bytes(200, seed = 2))
        val requests = bodies.mapIndexed { index, body -> blocks(protected(body, kid = (index + 1).toByte())) }

        for (number in requests[0].indices) for (request in requests) proxy.ask(request[number])
        assertEquals(2, setup.received.size)
        bodies.forEachIndexed { index, body -> assertContentEquals(body, setup.received[index]) }
    }

    @Test
    fun blocksOfAnotherSenderNeverMix() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val stranger = setup.proxy()
        val body = bytes(200)
        val blocks = blocks(protected(body))

        proxy.ask(blocks[0])
        val forged = blocks[1].toBuilder().apply { payload = ByteArray(64) }.build()
        // Whether the other has begun, it does not learn.
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, stranger.ask(forged).code)
        blocks.drop(1).forEach { proxy.ask(it) }
        assertContentEquals(body, setup.received.single())
    }

    @Test
    fun rfc7959Section2_5AStrayBlockGets408AndTheMessageGoesOn() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val blocks = blocks(protected(bytes(300)))

        val unknown = proxy.ask(blocks[1])
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, unknown.code)
        assertEquals(0L, unknown.options.maxAge, "no proxy may answer the next request with it (RFC 8613 §8.2)")
        assertNull(unknown.options.oscore)

        proxy.ask(blocks[0])
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, proxy.ask(blocks[2]).code)
        assertEquals(CoapCode.CONTINUE, proxy.ask(blocks[1]).code)
        assertEquals(CoapCode.CONTINUE, proxy.ask(blocks[1]).code, "sent again since its answer was lost")
        assertEquals(CoapCode.CONTINUE, proxy.ask(blocks[0]).code, "the network repeated it: no new start")
        blocks.drop(2).forEach { proxy.ask(it) }
        assertContentEquals(bytes(300), setup.received.single())
    }

    @Test
    fun anotherFirstBlockStartsOver() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val first = blocks(protected(bytes(200, seed = 1)))
        val second = blocks(protected(bytes(200, seed = 2)))
        proxy.ask(first[0])
        proxy.ask(first[1])
        second.forEach { proxy.ask(it) }
        assertContentEquals(bytes(200, seed = 2), setup.received.single())
    }

    @Test
    fun aForgedBlockSpoilsItsMessageOnly() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val blocks = blocks(protected(bytes(200)))
        proxy.ask(blocks[0].toBuilder().apply { payload = ByteArray(64) }.build())
        val last = blocks.drop(1).map { proxy.ask(it) }.last()
        assertEquals(CoapCode.BAD_REQUEST, last.code, "it does not decrypt")
        assertEquals(blocks.last().options.block1, last.options.block1)
        assertTrue(setup.received.isEmpty())
    }

    // ---------------------------------------------------------------- bounds

    /** "... or the cumulated message size of the blocks exceeds MAX_UNFRAGMENTED_SIZE ... the message SHALL be discarded." */
    @Test
    fun rfc8613Section4_1_3_4_2AMessageBeyondMaxUnfragmentedSizeIsDiscarded() = runTest {
        val setup = setup(maxSize = 256)
        val proxy = setup.proxy()
        val blocks = blocks(protected(bytes(400)))

        val answers = blocks.take(5).map { proxy.ask(it) }
        assertEquals(List(4) { CoapCode.CONTINUE } + CoapCode.REQUEST_ENTITY_TOO_LARGE, answers.map { it.code })
        assertEquals(256L, answers.last().options.size1, "RFC 7959 §2.9.3")
        assertEquals(0L, answers.last().options.maxAge)
        assertEquals(0, setup.server.stats().block1Transfers)
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, proxy.ask(blocks[5]).code)
        assertTrue(setup.received.isEmpty())
    }

    @Test
    fun aMessageOfExactlyMaxUnfragmentedSizeIsTaken() = runTest {
        val setup = setup(maxSize = 256)
        val overhead = protected(ByteArray(0)).payloadSize + 1
        val whole = protected(bytes(256 - overhead))
        assertEquals(256, whole.payloadSize)
        val proxy = setup.proxy()
        assertDone(blocks(whole).map { proxy.ask(it) }.last())
    }

    @Test
    fun aSizeAnnouncedBeyondTheBoundIsRefusedAtOnce() = runTest {
        val setup = setup(maxSize = 256)
        val announced = block(protected(bytes(100)), 0).toBuilder().options { size1(257) }.build()
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, setup.proxy().ask(announced).code)
        assertEquals(0, setup.server.stats().block1Transfers)
    }

    @Test
    fun aMessageIsForgottenAnExchangeLifetimeAfterItsLastBlock() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val blocks = blocks(protected(bytes(200)))
        proxy.ask(blocks[0])
        delay(4.minutes)
        assertEquals(CoapCode.CONTINUE, proxy.ask(blocks[1]).code)
        delay(5.minutes)
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, proxy.ask(blocks[2]).code)
    }

    /**
     * RFC 8613 §4.1.3.4.2: "As a consequence, a proxy can maliciously inject block fragments indefinitely". Whoever has no
     * key fills the places for outer blocks at most, and neither ends the upload of a verified client nor keeps new
     * requests out.
     */
    @Test
    fun aFloodOfFirstBlocksFromForgedAddressesTakesNothingFromVerifiedClients() = runTest {
        val setup = setup(maxConcurrentTransfers = 4) {
            maxDeduplicationEntries = 40
            maxConcurrentRequests = 1_000
        }
        val fixture = setup.fixture
        fixture.network.conditions = LinkConditions(latency = 10.milliseconds)
        val clientConfig = CoapClientConfig {
            security = ClientSide()
            preferredBlockSize = 64
        }
        val client = fixture.client(clientConfig)
        // Its blocks stay in the deduplication cache, of which POSTs take three quarters at most.
        val upload = async { client.post(fixture.uri(setup.server, "/r"), bytes(1_000)) }
        val first = block(protected(bytes(200)), 0)
        repeat(400) { index ->
            val forged = first.toBuilder().apply {
                type = CoapMessageType.CON
                messageId = index
                token = byteArrayOf(1)
            }.build()
            val source = Endpoint.Udp("10.0.${index / 256}.${index % 256}", 40_000)
            fixture.network.spoof(source, fixture.address(setup.server.endpoint), UdpMessageCodec.encode(forged))
            if (index % 10 == 0) delay(10.milliseconds)
        }
        assertEquals(CoapCode.CHANGED, upload.await().code)
        assertContentEquals(bytes(1_000), setup.received.single())
        assertEquals(4, setup.server.stats().block1Transfers)
        val limits = fixture.events.filterIsInstance<EndpointEvent.LimitReached>().map { it.limit }.toSet()
        // None for deduplication: blocks may be forgotten for room.
        assertEquals(setOf(Limit.BLOCKWISE_TRANSFERS), limits)
    }

    @Test
    fun theAnswersToBlocksAreTheSameForAContextThatDoesNotExist() = runTest {
        val setup = setup(kids = setOf(1))
        val answers = listOf<Byte>(1, 9).map { kid ->
            val proxy = setup.proxy()
            val blocks = blocks(protected(bytes(200), kid))
            listOf(blocks[1], blocks[0], blocks[2], blocks[1]).map { proxy.ask(it) }.map { CoapResponse.from(it) }
        }
        assertEquals(answers[0], answers[1])
    }

    // ---------------------------------------------------------------- options that break the rules

    @Test
    fun rfc7959Section2_2AReservedOrUnfilledOuterBlockIsABadRequest() = runTest {
        val proxy = setup().proxy()
        val whole = protected(bytes(200))
        val bertOptions = listOf<OptionSet.Builder.() -> Unit>(
            { block1(BlockOption(0, true, 7)) },
            { block2(BlockOption(0, false, 7)) },
        )
        for (option in bertOptions) {
            assertEquals(CoapCode.BAD_REQUEST, proxy.ask(whole.toBuilder().options(option).build()).code)
        }
        val unfilled = block(whole, 0).toBuilder().apply { payload = ByteArray(63) }.build()
        assertEquals(CoapCode.BAD_REQUEST, proxy.ask(unfilled).code)
    }

    @Test
    fun rfc7252Section5_4_1AnUnreadableOuterBlockOptionIsRefused() = runTest {
        val setup = setup()
        val proxy = setup.proxy()
        val tooLong = protected(bytes(10)).toBuilder().options {
            add(CoapOption(CoapOptions.BLOCK1.number, ByteArray(4)))
        }.build()
        val twice = protected(bytes(10)).toBuilder().options {
            repeat(2) { add(CoapOption.uint(CoapOptions.BLOCK2.number, 2)) }
        }.build()
        for (message in listOf(tooLong, twice)) {
            assertEquals(CoapCode.BAD_OPTION, proxy.ask(message).code)
            assertEquals(CoapMessageType.RST, proxy.ask(message, CoapMessageType.NON).type)
        }
        assertTrue(setup.received.isEmpty())
    }

    @Test
    fun aServerWithoutMessageSecurityKeepsNoProtectedBlocks() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("r") { post { CoapResponse.changed() } } }
        val answer = Proxy(fixture.transport(), fixture.address(server.endpoint)).ask(block(protected(bytes(200)), 0))
        assertEquals(CoapCode.BAD_OPTION, answer.code)
        assertEquals(0, server.stats().block1Transfers)
    }

    // ---------------------------------------------------------------- Block2

    private fun asking(
        whole: CoapMessage,
        block: BlockOption,
        withPayload: Boolean = true,
    ): CoapMessage = whole.toBuilder().apply {
        if (!withPayload) payload = ByteArray(0)
        options { block2(block) }
    }.build()

    /** "A server MUST use the block size indicated or a smaller size" (RFC 7959 §2.4), here for the protected response. */
    @Test
    fun rfc8613Section4_1_3_4_2TheResponseGoesInTheOuterBlocksAProxyAsksFor() = runTest {
        val body = bytes(200)
        val setup = setup(answer = body)
        val proxy = setup.proxy()
        val request = protected(bytes(10))

        val first = proxy.ask(asking(request, BlockOption(0, false, 2)))
        assertEquals(BlockOption(0, true, 2), first.options.block2)
        assertEquals(1, setup.server.stats().block2Transfers)
        var whole = first.payload
        var last = first
        while (last.options.block2!!.more) {
            val next = BlockOption(last.options.block2!!.number + 1, false, 2)
            last = proxy.ask(asking(request, next, withPayload = false))
            assertContentEquals(first.options.oscore, last.options.oscore)
            assertContentEquals(first.options.etags.single(), last.options.etags.single())
            whole += last.payload
        }
        assertEquals(first.options.size2, whole.size.toLong())
        assertContentEquals(body, Toy.open(first.toBuilder().apply { payload = whole }.build()).payload)
        assertEquals(1, setup.received.size, "the request ran once")
        assertEquals(1, setup.security.protects, "and its response was protected once")
    }

    @Test
    fun bothDirectionsInOuterBlocks() = runTest {
        val body = bytes(200)
        val setup = setup(answer = body)
        val proxy = setup.proxy()
        val request = protected(bytes(100))
        val blocks = blocks(request)
        blocks.dropLast(1).forEach { proxy.ask(it) }

        val first = proxy.ask(asking(blocks.last(), BlockOption(0, false, 3)))
        assertEquals(blocks.last().options.block1, first.options.block1)
        assertEquals(BlockOption(0, true, 3), first.options.block2)
        val second = proxy.ask(asking(request, BlockOption(1, false, 3), withPayload = false))
        assertNull(second.options.block1, "it answers no block of the request")
        val whole = first.toBuilder().apply { payload = first.payload + second.payload }.build()
        assertContentEquals(body, Toy.open(whole).payload)
    }

    @Test
    fun aLaterOuterBlockOfNoKnownResponseGets408() = runTest {
        val setup = setup()
        val answer = setup.proxy().ask(asking(protected(bytes(10)), BlockOption(1, false, 2)))
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, answer.code)
        assertEquals(0L, answer.options.maxAge)
        assertTrue(setup.received.isEmpty(), "asking for more of a response runs nothing")
    }

    @Test
    fun anErrorWithoutProtectionIsNotKeptInBlocks() = runTest {
        val setup = setup(kids = setOf(1))
        val answer = setup.proxy().ask(asking(protected(bytes(10), kid = 9), BlockOption(0, false, 0)))
        assertEquals(CoapCode.UNAUTHORIZED, answer.code)
        assertTrue(answer.payloadSize > 16)
        assertFalse(CoapOptions.BLOCK2.number in answer.options)
        assertEquals(0, setup.server.stats().block2Transfers)
    }

    /** RFC 7959 §2.4, §2.5: EXCHANGE_LIFETIME after its last use, also when nobody asks any more. */
    @Test
    fun expiredOuterBlocksGoWithoutAnotherRequest() = runTest {
        val setup = setup(answer = bytes(200))
        val proxy = setup.proxy()
        assertEquals(CoapCode.CONTINUE, proxy.ask(block(protected(bytes(200)), 0)).code)
        val answer = proxy.ask(asking(protected(bytes(10)), BlockOption(0, false, 2)))
        assertEquals(BlockOption(0, true, 2), answer.options.block2)
        assertEquals(1 to 1, setup.server.stats().let { it.block1Transfers to it.block2Transfers })

        delay(setup.server.endpoint.parameters.exchangeLifetime + 1.seconds)
        assertEquals(0 to 0, setup.server.stats().let { it.block1Transfers to it.block2Transfers })
    }

    // ---------------------------------------------------------------- connections

    /** RFC 8323 §6: on a connection a proxy may send BERT blocks. */
    @Test
    fun outerBertBlocksOnAConnection() = runTest {
        val fixture = ReliableFixture(this, chunkSize = 512)
        val received = mutableListOf<ByteArray>()
        val small = fixture.endpointConfig(ReliableTransportConfig(maxMessageSize = 3_072 + 256))
        fixture.server(config = CoapServerConfig(security = ServerSide()), endpointConfig = small) {
            resource("r") {
                post {
                    received += payload
                    CoapResponse(CoapCode.CHANGED, payload = "done".encodeToByteArray())
                }
            }
        }
        // The client of this side is the proxy: what it uploads is the ciphertext, and it leaves the OSCORE option alone.
        val body = bytes(5_000)
        val whole = protected(body)
        val proxy = fixture.client(CoapClientConfig { security = PassThrough })
        val response = proxy.request(CoapCode.POST, CoapUri.parse(fixture.uri())) {
            options { oscore(byteArrayOf(1)) }
            payload = whole.payload
        }
        assertContentEquals(body, received.single())
        assertEquals(CoapCode.CHANGED, response.code)
        assertTrue(fixture.sent(CoapCode.POST).any { it.options.block1?.isBert == true }, "in BERT blocks")
    }

    @Test
    fun whatAClosedConnectionLeftIsForgotten() = runTest {
        val fixture = ReliableFixture(this, chunkSize = 512)
        val server = fixture.server(config = CoapServerConfig(security = ServerSide())) {}
        val proxy = fixture.client(CoapClientConfig { security = PassThrough })
        val first = block(protected(bytes(200)), 0)
        val answer = proxy.request(CoapCode.POST, CoapUri.parse(fixture.uri())) {
            options { first.options.forEach { add(it) } }
            payload = first.payload
        }
        assertEquals(CoapCode.CONTINUE, answer.code)
        assertEquals(1, server.stats().block1Transfers)
        proxy.endpoint.close()
        delay(1.seconds)
        assertEquals(0, server.stats().block1Transfers)
    }
}
