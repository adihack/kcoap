package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.RawPeer
import dev.kcoap.testkit.InMemoryTransport
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * The client's side of RFC 8613 §4.1.3.4.2 (ADR 0022): a protected response, or a notification, that a proxy cut into
 * Outer Block2 blocks is fetched whole before message security sees it. The proxy is scripted, with the messages of [Toy].
 */
class OuterBlockResponseTest {
    private class Setup(
        val fixture: StackFixture,
        val proxy: InMemoryTransport,
        val security: ClientSide,
        val client: CoapClient,
    ) {
        /** The requests that reached the proxy. */
        val requests: List<CoapMessage>
            get() = fixture.traffic.filter { it.to == proxy.localEndpoint }.mapNotNull { it.message }
                .filter { it.isRequest }

        val rejected: Int get() = fixture.events.count { it is EndpointEvent.ResponseRejected }
    }

    private suspend fun TestScope.setup(
        maxSize: Int = CoapEndpointConfig.DEFAULT_MAX_UNFRAGMENTED_SIZE,
        maxExchangesPerPeer: Int = CoapEndpointConfig.DEFAULT_MAX_EXCHANGES_PER_PEER,
        timeout: Duration? = null,
    ): Setup {
        val fixture = StackFixture(this)
        val security = ClientSide()
        val config = fixture.endpointConfig().toBuilder().apply {
            maxUnfragmentedSize = maxSize
            this.maxExchangesPerPeer = maxExchangesPerPeer
        }.build()
        val clientConfig = CoapClientConfig {
            this.security = security
            requestTimeout = timeout
        }
        val client = fixture.client(clientConfig, config)
        return Setup(fixture, fixture.transport(), security, client)
    }

    private fun bytes(size: Int, seed: Int = 0) = ByteArray(size) { (it * 31 + it / 256 + seed).toByte() }

    /** A protected response with [body], with [oscore] as OSCORE option, and with [observe] a notification. */
    private fun protected(
        body: ByteArray,
        oscore: ByteArray = ByteArray(0),
        observe: Long? = null,
    ): CoapMessage = Toy.seal(
        CoapMessage.build {
            code = CoapCode.CONTENT
            options { observe?.let { observe(it) } }
            payload = body
        },
        if (observe == null) CoapCode.CHANGED else CoapCode.CONTENT,
        oscore,
    )

    /** Block [number] of [whole] in blocks of 64 bytes, all with the ETag [etag]. */
    private fun block(whole: CoapMessage, number: Long, etag: Byte? = 1): CoapMessage {
        val from = number.toInt() * 64
        val end = minOf(whole.payloadSize, from + 64)
        return whole.toBuilder().apply {
            payload = whole.payload.copyOfRange(from, end)
            options {
                etag?.let { etag(byteArrayOf(it)) }
                block2(BlockOption(number, end < whole.payloadSize, 2))
                if (number > 0) remove(CoapOptions.OBSERVE.number)
            }
        }.build()
    }

    /** What the request for a block names, 0 for the request itself. */
    private val CoapMessage.asked: Long get() = options.block2?.number ?: 0

    /** "If Block-wise is present in the response, then process the Outer Block options according to [RFC7959], until all blocks of the response have been received". */
    @Test
    fun rfc8613Section8_4_1AResponseInOuterBlocksIsFetchedBeforeItIsVerified() = runTest {
        val setup = setup()
        val body = bytes(300)
        setup.fixture.scripted(setup.proxy) { block(protected(body), it.asked) }

        val response = setup.client.post(setup.proxy.uri(), bytes(20))
        assertContentEquals(body, response.payload)
        assertNull(response.options.block2)
        assertEquals(1, setup.security.protects, "one request, one sequence number")
        assertEquals(1, setup.security.unprotects, "one response")

        val requests = setup.requests
        assertEquals(List((protected(body).payloadSize + 63) / 64) { it.toLong() }, requests.map { it.asked })
        for (followUp in requests.drop(1)) {
            assertContentEquals(requests[0].options.oscore, followUp.options.oscore, "RFC 7959 §2.4: the same options")
            assertEquals(CoapCode.POST, followUp.code)
            assertEquals(0, followUp.payloadSize)
            assertEquals(CoapMessageType.CON, followUp.type)
        }
        assertEquals(requests.size, requests.map { it.tokenHex }.toSet().size)
        assertEquals(0, setup.client.endpoint.stats().exchanges)
    }

    @Test
    fun aProxyWithoutETagsAndASmallerSecondBlock() = runTest {
        val setup = setup()
        val whole = protected(bytes(100))
        setup.fixture.scripted(setup.proxy) { request ->
            val asked = request.options.block2 ?: return@scripted block(whole, 0, etag = null)
            // It goes on in blocks of 32 bytes, from where the client is.
            val from = asked.offset.toInt()
            val end = minOf(whole.payloadSize, from + 32)
            whole.toBuilder().apply {
                payload = whole.payload.copyOfRange(from, end)
                options { block2(BlockOption(from / 32L, end < whole.payloadSize, 1)) }
            }.build()
        }
        assertContentEquals(bytes(100), setup.client.get(setup.proxy.uri()).payload)
    }

    @Test
    fun aNonConfirmableRequestIsContinuedNonConfirmable() = runTest {
        val setup = setup()
        val peer = RawPeer(setup.proxy)
        val response = async { setup.client.get(peer.uri("/r")) { nonConfirmable() } }
        repeat(2) { number ->
            val request = peer.receive()
            assertEquals(CoapMessageType.NON, request.type)
            assertEquals(number.toLong(), request.asked)
            peer.send(
                block(protected(bytes(70)), request.asked).toBuilder().apply {
                    type = CoapMessageType.NON
                    messageId = 100 + number
                    token = request.token
                }.build(),
            )
        }
        assertContentEquals(bytes(70), response.await().payload)
        assertTrue(setup.fixture.now < 1.seconds, "the request does not hold its NSTART slot against its own rest")
    }

    @Test
    fun aSeparateResponseInOuterBlocksIsAcknowledgedAndEndsTheRetransmission() = runTest {
        val setup = setup()
        val peer = RawPeer(setup.proxy)
        val response = async { setup.client.get(peer.uri("/r")) }
        val request = peer.receive()
        peer.send(
            block(protected(bytes(70)), 0).toBuilder().apply {
                type = CoapMessageType.CON
                messageId = 77
                token = request.token
            }.build(),
        )
        val ack = peer.receive()
        assertEquals(CoapMessageType.ACK, ack.type)
        assertEquals(77, ack.messageId)
        val followUp = peer.receive()
        assertEquals(1, followUp.asked)
        delay(20.seconds)
        assertEquals(1, setup.requests.count { it.asked == 0L }, "the request is not sent again")
        peer.send(
            block(protected(bytes(70)), 1).toBuilder().apply {
                type = CoapMessageType.ACK
                messageId = followUp.messageId
                token = followUp.token
            }.build(),
        )
        assertContentEquals(bytes(70), response.await().payload)
    }

    @Test
    fun theRestHasAPlaceOfItsOwnAmongTheExchanges() = runTest {
        val setup = setup(maxExchangesPerPeer = 1)
        setup.fixture.scripted(setup.proxy) { block(protected(bytes(300)), it.asked) }
        assertContentEquals(bytes(300), setup.client.get(setup.proxy.uri()).payload)
    }

    // ---------------------------------------------------------------- answers that are no block of it

    /** A proxy that lost the response passes the request on, and the server takes it for a replay (RFC 8613 §7.4). */
    @Test
    fun anUnprotectedErrorToARequestForABlockEndsTheRequest() = runTest {
        val setup = setup()
        setup.fixture.scripted(setup.proxy) { request ->
            if (request.asked == 0L) {
                block(protected(bytes(300)), 0)
            } else {
                CoapMessage.build { code = CoapCode.UNAUTHORIZED }
            }
        }
        val error = assertFailsWith<CoapException> { setup.client.get(setup.proxy.uri()) }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, error.reason)
        assertEquals(CoapCode.UNAUTHORIZED, error.response?.code)
        assertEquals(1, setup.security.protects, "ADR 0008: nothing goes out again")
        assertEquals(0, setup.client.endpoint.stats().exchanges)
    }

    /** The blocks a proxy answers with after a first one, and why they are no message, as the client's exception says it. */
    private suspend fun TestScope.assertDropped(
        reason: String,
        maxSize: Int = 65_535,
        answer: (CoapMessage) -> CoapMessage,
    ) {
        val setup = setup(maxSize = maxSize, timeout = 60.seconds)
        setup.fixture.scripted(setup.proxy, answer)
        val error = assertFailsWith<CoapException> { setup.client.get(setup.proxy.uri()) }
        // Dropped like one that does not verify.
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason, "$error")
        assertTrue(reason in error.message.orEmpty(), "$reason: ${error.message}")
        assertEquals(1, setup.rejected)
        assertEquals(0, setup.security.unprotects)
        assertTrue(setup.requests.size < 10, "${setup.requests.size}")
        assertEquals(0, setup.client.endpoint.stats().exchanges)
    }

    @Test
    fun rfc7959Section2_4BlocksOfDifferentMessagesAreNotPutTogether() = runTest {
        val whole = protected(bytes(300))
        assertDropped("different messages") { block(whole, it.asked, etag = it.asked.toByte()) }
        assertDropped("different messages") {
            block(protected(bytes(300), oscore = byteArrayOf(it.asked.toByte())), it.asked)
        }
        assertDropped("different messages") { request ->
            block(whole, request.asked).toBuilder().apply { if (request.asked > 0) code = CoapCode.CONTENT }.build()
        }
    }

    @Test
    fun aBlockThatDoesNotContinueTheMessageEndsIt() = runTest {
        val whole = protected(bytes(300))
        assertDropped("does not continue") { block(whole, if (it.asked == 0L) 0 else it.asked + 1) }
        assertDropped("does not continue") {
            block(whole, it.asked).toBuilder().apply { payload = ByteArray(0) }.build()
        }
        assertDropped("lacks Block2") { request ->
            val block = block(whole, request.asked)
            if (request.asked == 0L) block else block.toBuilder().options { remove(CoapOptions.BLOCK2.number) }.build()
        }
        // SZX 7 on a datagram (RFC 7959 §2.2).
        assertDropped("does not continue") {
            whole.toBuilder().apply {
                payload = ByteArray(1024)
                options { block2(BlockOption(0, true, 7)) }
            }.build()
        }
    }

    /** "... until ... the cumulated message size of the blocks exceeds MAX_UNFRAGMENTED_SIZE ... the message SHALL be discarded." */
    @Test
    fun rfc8613Section4_1_3_4_2AResponseBeyondMaxUnfragmentedSizeIsDiscarded() = runTest {
        // It would never end.
        assertDropped("more than 300 bytes", maxSize = 300) {
            protected(bytes(64)).toBuilder().apply {
                payload = ByteArray(64)
                options { block2(BlockOption(it.asked, true, 2)) }
            }.build()
        }
    }

    @Test
    fun aProxyThatFallsSilentCostsTheRequestItsTimeoutOnly() = runTest {
        val setup = setup(timeout = 30.seconds)
        setup.fixture.scripted(setup.proxy) { request ->
            if (request.asked == 0L) block(protected(bytes(300)), 0) else null
        }
        val error = assertFailsWith<CoapException> { setup.client.get(setup.proxy.uri()) }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
        assertEquals(30.seconds, setup.fixture.now)
        delay(1.seconds)
        assertEquals(0, setup.client.endpoint.stats().exchanges, "the request for the block ended with it")
    }

    @Test
    fun aBlockThatNeverComesIsWhyTheRequestFailed() = runTest {
        val setup = setup(timeout = 5.minutes)
        setup.fixture.scripted(setup.proxy) { request ->
            if (request.asked == 0L) block(protected(bytes(300)), 0) else null
        }
        val error = assertFailsWith<CoapException> { setup.client.get(setup.proxy.uri()) }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
        assertTrue("No ACK" in error.message.orEmpty(), error.message)
        assertNotNull(error.cause)
    }

    @Test
    fun aCancelledCallerLeavesNothing() = runTest {
        val setup = setup()
        setup.fixture.scripted(setup.proxy) { request ->
            if (request.asked == 0L) block(protected(bytes(300)), 0) else null
        }
        val call = launch { setup.client.get(setup.proxy.uri()) }
        delay(1.seconds)
        assertEquals(2, setup.client.endpoint.stats().exchanges)
        call.cancel()
        delay(1.seconds)
        assertEquals(0, setup.client.endpoint.stats().exchanges)
    }

    /** Without message security there is no protected message to put together: the blocks are those of RFC 7959. */
    @Test
    fun aClientWithoutMessageSecurityTakesNoProtectedBlock() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { block(protected(bytes(300)), it.asked) }
        val error = assertFailsWith<CoapException> { fixture.client().get(transport.uri()) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        assertEquals(1, fixture.traffic.count { it.message?.isRequest == true })
    }

    // ---------------------------------------------------------------- notifications

    @Test
    fun rfc7959Section2_6ANotificationInOuterBlocksIsFetchedWhole() = runTest {
        val setup = setup()
        val peer = RawPeer(setup.proxy)
        val notifications = async { setup.client.observe(peer.uri("/r")).take(3).toList() }
        val registration = peer.receive()
        assertEquals(CoapCode.FETCH, registration.code)

        suspend fun answer(request: CoapMessage, response: CoapMessage) = peer.send(
            response.toBuilder().apply {
                type = CoapMessageType.ACK
                messageId = request.messageId
                token = request.token
            }.build(),
        )

        suspend fun notify(id: Int, response: CoapMessage) = peer.send(
            response.toBuilder().apply {
                type = CoapMessageType.NON
                messageId = id
                token = registration.token
            }.build(),
        )

        suspend fun followUp(number: Long): CoapMessage = peer.receive().also {
            assertEquals(number, it.asked)
            assertNull(it.options.observe, "RFC 7959 §2.6: it asks for a block, not for another observation")
            // RFC 8132 §2: the body of a FETCH is part of what it asks for.
            assertContentEquals(registration.payload, it.payload)
        }

        val first = protected(bytes(100, seed = 1), oscore = byteArrayOf(1), observe = 1)
        answer(registration, block(first, 0))
        answer(followUp(1), block(first, 1))
        // An observation keeps the newest notification only, so the application takes each one before the next comes.
        delay(1.seconds)

        // The second one is given up for the third, which comes while its blocks are fetched.
        val second = protected(bytes(100, seed = 2), oscore = byteArrayOf(2), observe = 2)
        val third = protected(bytes(100, seed = 3), oscore = byteArrayOf(3), observe = 3)
        notify(1, block(second, 0))
        followUp(1)
        notify(2, block(third, 0))
        answer(followUp(1), block(third, 1))
        delay(1.seconds)
        notify(3, protected(bytes(10, seed = 4), oscore = byteArrayOf(4), observe = 4))

        val bodies = notifications.await().map { it.payload }
        assertContentEquals(bytes(100, seed = 1), bodies[0])
        assertContentEquals(bytes(100, seed = 3), bodies[1])
        assertContentEquals(bytes(10, seed = 4), bodies[2])
        assertEquals(0, setup.rejected)
    }

    @Test
    fun aNotificationWhoseRestIsGoneDoesNotEndTheObservation() = runTest {
        val setup = setup()
        val peer = RawPeer(setup.proxy)
        val notifications = async { setup.client.observe(peer.uri("/r")).take(2).toList() }
        val registration = peer.receive()

        suspend fun send(type: CoapMessageType, id: Int, token: ByteArray, response: CoapMessage) = peer.send(
            response.toBuilder().apply {
                this.type = type
                messageId = id
                this.token = token
            }.build(),
        )
        val whole = protected("a".encodeToByteArray(), observe = 1)
        send(CoapMessageType.ACK, registration.messageId, registration.token, whole)
        send(CoapMessageType.NON, 1, registration.token, block(protected(bytes(100), observe = 2), 0))
        val followUp = peer.receive()
        val gone = CoapMessage.build { code = CoapCode.REQUEST_ENTITY_INCOMPLETE }
        send(CoapMessageType.ACK, followUp.messageId, followUp.token, gone)
        send(CoapMessageType.NON, 2, registration.token, protected("c".encodeToByteArray(), observe = 3))

        assertEquals(listOf("a", "c"), notifications.await().map { it.payloadAsText() })
        assertIs<EndpointEvent.ResponseRejected>(setup.fixture.events.first { it is EndpointEvent.ResponseRejected })
    }
}
