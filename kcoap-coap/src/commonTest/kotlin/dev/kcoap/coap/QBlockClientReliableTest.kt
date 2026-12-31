package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.ReliableStreamDecoder
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.Signal
import dev.kcoap.testkit.InMemoryByteStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * The Q-Block client on a reliable transport (RFC 9177 Appendix B, RFC 8323) against a peer scripted by hand
 * on an in-memory connection: bodies of more blocks than the endpoint has exchanges per peer, and than a
 * body's inbox holds on an unreliable transport, back to back.
 */
class QBlockClientReliableTest {
    /** The server side of one connection: it sends its CSM and hands every request to the script. */
    private class Peer(private val connection: InMemoryByteStream) {
        /** Requests in the order they came. */
        val requests = mutableListOf<CoapMessage>()

        /** Writes [messages] in one write, as a server that sends blocks back to back fills its socket. */
        suspend fun write(messages: List<CoapMessage>) {
            connection.write(messages.map { ReliableMessageCodec.Tcp.encode(it) }.reduce { all, next -> all + next })
        }
    }

    private suspend fun TestScope.peer(fixture: ReliableFixture, script: suspend Peer.(CoapMessage) -> Unit): Lazy<Peer> {
        val listener = fixture.listen()
        var peer: Peer? = null
        backgroundScope.launch {
            val connection = listener.accept() as InMemoryByteStream
            val accepted = Peer(connection).also { peer = it }
            connection.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, false).toMessage()))
            val decoder = ReliableStreamDecoder()
            val buffer = ByteArray(READ_SIZE)
            while (true) {
                val count = connection.read(buffer, 0, buffer.size)
                if (count < 0) break
                for (message in decoder.feed(buffer.copyOf(count))) {
                    if (!message.isRequest) continue
                    accepted.requests += message
                    accepted.script(message)
                }
            }
        }
        return lazy { checkNotNull(peer) { "No connection was accepted" } }
    }

    private fun body(size: Int): ByteArray = ByteArray(size) { (it * 13 + it / 256).toByte() }

    private fun ReliableFixture.qBlockClient(
        timeout: Duration? = null,
        perPeer: Int = CoapEndpointConfig.DEFAULT_MAX_EXCHANGES_PER_PEER,
        total: Int = CoapEndpointConfig.DEFAULT_MAX_EXCHANGES,
    ): CoapClient = client(
        CoapClientConfig {
            requestTimeout = timeout
            preferredBlockSize = 64
            qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, onReliableTransports = true)
        },
        endpointConfig().toBuilder().apply {
            maxExchangesPerPeer = perPeer
            maxExchanges = total
        }.build(),
    )

    @Test
    fun rfc9177AppendixBAnUploadOfMoreBlocksThanExchangesPerPeerReleasesEachTokenAsItGoes() = runTest {
        val fixture = ReliableFixture(this)
        val upload = body(300 * 64)
        val stored = ByteArray(upload.size)
        var most = 0
        lateinit var client: CoapClient
        val peer = peer(fixture) { request ->
            most = maxOf(most, client.endpoint.exchangeCount())
            val block = request.options.qBlock1 ?: return@peer
            request.payload.copyInto(stored, (block.number * 64).toInt())
            // Appendix B: only the last block is answered.
            if (!block.more) write(listOf(CoapMessage.response(request, CoapCode.CHANGED)))
        }
        client = fixture.qBlockClient()

        val response = client.put(fixture.uri("/store"), upload)

        assertEquals(CoapCode.CHANGED, response.code)
        assertContentEquals(upload, stored)
        assertEquals((0L until 300L).toList(), peer.value.requests.map { it.options.qBlock1!!.number })
        assertTrue(most <= 42, "block 0, the 40 blocks before and the block being sent: $most")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /**
     * RFC 9177 §4.3: "The token to use MUST be one of the tokens that were received in a request for this block-wise
     * exchange. However, it is desirable to provide the one used in the last received request." A server that verifies
     * protected blocks at the same time may be done with a short last block before the one ahead of it.
     */
    @Test
    fun rfc9177Section4_3AResponseOnAnEarlierBlockThanTheLastEndsAnUpload() = runTest {
        val fixture = ReliableFixture(this)
        val peer = peer(fixture) { request ->
            if (request.options.qBlock1?.more != false) return@peer
            write(listOf(CoapMessage.response(requests[requests.size - 21], CoapCode.CHANGED)))
        }
        val client = fixture.qBlockClient()

        assertEquals(CoapCode.CHANGED, client.put(fixture.uri("/store"), body(300 * 64)).code)

        assertEquals(300, peer.value.requests.size)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /** Block 0 is the one that an early error comes on, so its request stays when the others go. */
    @Test
    fun rfc9177AppendixBAnErrorOnBlock0ArrivesWhereThePeerHasFewExchanges() = runTest {
        val fixture = ReliableFixture(this)
        val peer = peer(fixture) { request ->
            if (request.options.qBlock1?.more != false) return@peer
            write(listOf(CoapMessage.response(requests.first(), CoapCode.REQUEST_ENTITY_TOO_LARGE)))
        }
        val client = fixture.qBlockClient(perPeer = 3)

        val refusal = client.put(fixture.uri("/store"), body(300 * 64))

        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, refusal.code)
        assertEquals(300, peer.value.requests.size)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /**
     * What uploads hold while they wait for their answers is room for every other exchange with that peer: a request
     * goes out, and so do the blocks of more uploads.
     */
    @Test
    fun rfc9177AppendixBUploadsThatWaitForTheirAnswersKeepNoOtherRequestOut() = runTest {
        val fixture = ReliableFixture(this)
        peer(fixture) { request ->
            when (request.options.qBlock1?.more) {
                null -> write(listOf(CoapMessage.response(request, CoapCode.CONTENT)))
                true -> Unit
                false -> backgroundScope.launch {
                    delay(5.seconds)
                    write(listOf(CoapMessage.response(request, CoapCode.CHANGED)))
                }
            }
        }
        val client = fixture.qBlockClient()
        val uploads = List(20) { async { client.put(fixture.uri("/store"), body(100 * 64)).code } }
        delay(1.seconds)

        val responses = List(10) { async { client.get(fixture.uri("/status")).code } }.awaitAll()

        assertEquals(List(10) { CoapCode.CONTENT }, responses)
        assertTrue(uploads.none { it.isCompleted })
        assertEquals(List(20) { CoapCode.CHANGED }, uploads.awaitAll())
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /** What an upload holds for that goes first when the endpoint has no room for its next block. */
    @Test
    fun rfc9177AppendixBAnUploadGoesOnWhereThereIsRoomForFewerExchangesThanItWouldHold() = runTest {
        for ((perPeer, total) in listOf(3 to 100, 100 to 3)) {
            val fixture = ReliableFixture(this)
            val peer = peer(fixture) { request ->
                if (request.options.qBlock1?.more == false) {
                    write(listOf(CoapMessage.response(request, CoapCode.CHANGED)))
                }
            }
            val client = fixture.qBlockClient(perPeer = perPeer, total = total)

            assertEquals(CoapCode.CHANGED, client.put(fixture.uri("/store"), body(300 * 64)).code)

            assertEquals((0L until 300L).toList(), peer.value.requests.map { it.options.qBlock1!!.number })
            assertEquals(0, client.endpoint.exchangeCount())
        }
    }

    @Test
    fun rfc9177AppendixBAResponseBodyOfMoreBlocksThanAnInboxHoldsOnDatagramsArrivesWhole() = runTest {
        val fixture = ReliableFixture(this)
        val whole = body(20 * 1024)
        val peer = peer(fixture) { request ->
            val count = whole.size / 64
            // Every block back to back in one write: the client reads them all before its driver runs.
            write(
                (0 until count).map { num ->
                    CoapMessage.response(request, CoapCode.CONTENT) {
                        payload = whole.copyOfRange(num * 64, num * 64 + 64)
                        options {
                            etag(byteArrayOf(9))
                            size2(whole.size.toLong())
                            qBlock2(BlockOption(num.toLong(), num < count - 1, 2))
                        }
                    }
                },
            )
        }
        val client = fixture.qBlockClient()

        val response = client.get(fixture.uri("/big"))

        assertEquals(CoapCode.CONTENT, response.code)
        assertContentEquals(whole, response.payload)
        assertEquals(listOf(listOf(0L)), peer.value.requests.map { request -> request.options.qBlock2List.map { it.number } }, "no Continue")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    // ---------------------------------------------------------------- registrations that nobody will take care of

    /**
     * RFC 8323 §7.4: "For CoAP over reliable transports, a client MUST explicitly deregister by issuing a GET request
     * that has the Token field set to the Token of the observation to be canceled and includes an Observe Option with
     * the value set to 1 (deregister)." There is no Reset to answer notifications with: a server that registered the
     * client but answers too late would go on for as long as the connection lasts.
     */
    @Test
    fun rfc8323Section7_4ARegistrationThatTimesOutIsDeregistered() = runTest {
        val fixture = ReliableFixture(this)
        val peer = peer(fixture) { request ->
            if (request.options.observe == 1L) write(listOf(CoapMessage.response(request, CoapCode.CONTENT)))
        }

        // Sooner than the connection counts as idle (30 seconds): releasing it would end the observation as well.
        val client = fixture.qBlockClient(timeout = 5.seconds)
        val failure = assertFailsWith<CoapException> { client.observe(fixture.uri("/obs")).collect {} }
        delay(1.seconds)

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failure.reason)
        val (registration, deregistration) = peer.value.requests
        assertEquals(listOf(0L, 1L), peer.value.requests.map { it.options.observe })
        assertTrue(registration.options.qBlock2List.isNotEmpty(), "with Q-Block")
        assertTrue(deregistration.hasToken(registration.token), "§3.6: the token of the observation")
    }

    @Test
    fun rfc8323Section7_4SoIsAFetchOnTheTokenOfItsLastBlock() = runTest {
        val fixture = ReliableFixture(this)
        val peer = peer(fixture) { request ->
            if (request.options.observe == 1L) write(listOf(CoapMessage.response(request, CoapCode.CONTENT)))
        }
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse(fixture.uri("/obs"))).apply {
            payload = body(2000)
            contentFormat(ContentFormat.OCTET_STREAM)
        }.build()

        assertFailsWith<CoapException> { fixture.qBlockClient(timeout = 5.seconds).observe(request).collect {} }
        delay(1.seconds)

        val blocks = peer.value.requests.dropLast(1)
        val deregistration = peer.value.requests.last()
        assertEquals(32, blocks.size)
        assertTrue(blocks.all { it.options.observe == 0L })
        assertEquals(1L, deregistration.options.observe)
        assertTrue(deregistration.hasToken(blocks.last().token), "§4.5, Figure 14: the block that completed the body")
        assertEquals(0, deregistration.payloadSize, "2000 bytes do not fit the 1152 that the server takes")
    }

    /**
     * RFC 7641 §4.1: "If an entry with a matching endpoint/token pair is already present in the list [...], the server
     * MUST NOT add a new entry but MUST replace or update the existing one."
     */
    @Test
    fun rfc7641Section4_1ARegistrationAnsweredWithBlock2GoesOnUnderItsToken() = runTest {
        val fixture = ReliableFixture(this)
        val whole = body(100)
        val peer = peer(fixture) { request ->
            val number = request.options.block2?.number ?: 0
            val part = whole.copyOfRange(number.toInt() * 64, minOf(whole.size, number.toInt() * 64 + 64))
            write(
                listOf(
                    CoapMessage.response(request, CoapCode.CONTENT) {
                        payload = part
                        options {
                            etag(byteArrayOf(1))
                            if (request.options.observe == 0L) observe(5)
                            block2(BlockOption(number, number == 0L, 2))
                        }
                    },
                ),
            )
        }
        val received = mutableListOf<List<Byte>>()
        val client = fixture.qBlockClient()
        val observation = launch { client.observe(fixture.uri("/obs")).collect { received += it.payload.toList() } }
        delay(1.seconds)
        observation.cancel()
        delay(1.seconds)

        assertEquals(listOf(whole.toList()), received)
        val requests = peer.value.requests
        val registrations = requests.filter { it.options.observe == 0L }
        assertEquals(listOf(true, false), registrations.map { it.options.qBlock2List.isNotEmpty() })
        assertTrue(registrations[1].hasToken(registrations[0].token), "not a second observer on another token")
        assertEquals(1L, requests.last().options.observe)
        assertTrue(requests.last().hasToken(registrations[0].token))
        assertEquals(0, client.endpoint.exchangeCount())
    }

    private companion object {
        const val READ_SIZE = 8192
    }
}
