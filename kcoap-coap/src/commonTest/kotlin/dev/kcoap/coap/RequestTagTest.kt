package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.testkit.InMemoryDatagram
import dev.kcoap.testkit.LinkConditions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Requests to one resource whose bodies are under way at the same time, or were, are told apart by Request-Tag
 * (RFC 9175 §3): each gets its own answer, and the server gets each body as it was sent.
 */
class RequestTagTest {
    private fun body(letter: Char, size: Int) = ByteArray(size) { letter.code.toByte() }

    /** Which letters [bytes] has, in blocks of [size]: `AAB` for two blocks of A and one of B. */
    private fun blocks(bytes: ByteArray, size: Int = 256): String =
        bytes.toList().chunked(size).joinToString("") { block ->
            block.distinct().joinToString("") { "${it.toInt().toChar()}" }
        }

    /** A resource that answers every method with [answerSize] copies of the first letter of the request's body. */
    private class Rpc(private val answerSize: Int, private val sameETag: Boolean = false) {
        val bodies = mutableListOf<ByteArray>()

        fun routes(): ResourceBuilder.() -> Unit = {
            resource("rpc") {
                get { answer(payload.firstOrNull()?.toInt()?.toChar() ?: 'G') }
                post { answer() }
                put { answer() }
                delete { answer('D') }
                fetch { answer() }
                patch { answer() }
                ipatch { answer() }
            }
        }

        private fun RequestContext.answer(letter: Char = payload[0].toInt().toChar()): CoapResponse {
            bodies += payload
            val response = CoapResponse(CoapCode.CHANGED, payload = ByteArray(answerSize) { letter.code.toByte() })
            return if (sameETag) response.withOptions { etag(byteArrayOf(1)) } else response
        }
    }

    private fun tags(messages: List<CoapMessage>): Set<List<List<Byte>>> =
        messages.filter { it.isRequest }.map { request -> request.options.requestTags.map { it.toList() } }.toSet()

    /** Sends a request of [size] bytes for each letter of [letters] at once, and checks that each gets its own answer. */
    private suspend fun TestScope.eachGetsItsOwnAnswer(
        client: CoapClient,
        uri: String,
        method: CoapCode,
        answerSize: Int,
        size: Int = 5,
        letters: String = "ABCD",
        isConfirmable: Boolean = true,
    ) {
        val answers = letters.map { letter ->
            async {
                client.request(method, CoapUri.parse(uri)) {
                    payload = body(letter, size)
                    contentFormat(ContentFormat.OCTET_STREAM)
                    this.isConfirmable = isConfirmable
                }
            }
        }.awaitAll()
        for ((letter, answer) in letters.toList().zip(answers)) {
            assertContentEquals(body(letter, answerSize), answer.payload, "$method $letter")
        }
    }

    private suspend fun StackFixture.rpc(rpc: Rpc): CoapServer {
        network.conditions = LinkConditions(latency = 20.milliseconds, jitter = 5.milliseconds)
        return server(routes = rpc.routes())
    }

    @Test
    fun rfc9175Section3_5_2SmallRequestsAtOnceGetTheirOwnAnswersInBlocks() = runTest {
        for (method in listOf(CoapCode.POST, CoapCode.PUT, CoapCode.PATCH, CoapCode.IPATCH, CoapCode.FETCH)) {
            val fixture = StackFixture(this)
            val rpc = Rpc(answerSize = 3000)
            val server = fixture.rpc(rpc)
            val client = fixture.client()

            eachGetsItsOwnAnswer(client, fixture.uri(server, "/rpc"), method, answerSize = 3000)

            assertEquals(4, rpc.bodies.size, "$method: each ran once")
            assertEquals(
                setOf(emptyList(), listOf(listOf<Byte>(1)), listOf(listOf<Byte>(2)), listOf(listOf<Byte>(3))),
                tags(fixture.sentBy(client.endpoint)),
                "$method: the first goes without the option, the others have a short value each (RFC 9175 §3.4)",
            )
        }
    }

    @Test
    fun answersWithTheSameETagDoNotMix() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.rpc(Rpc(answerSize = 3000, sameETag = true))

        // RFC 9175 §3.8 forbids the server one ETag for two representations, and no client could tell them apart.
        eachGetsItsOwnAnswer(fixture.client(), fixture.uri(server, "/rpc"), CoapCode.POST, answerSize = 3000)
    }

    @Test
    fun protectedRequestsAtOnceGetTheirOwnAnswersInBlocks() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = ServerSide()), routes = Rpc(answerSize = 3000).routes())
        val client = fixture.client(CoapClientConfig { security = ClientSide() })

        eachGetsItsOwnAnswer(client, fixture.uri(server, "/rpc"), CoapCode.POST, answerSize = 3000)
    }

    @Test
    fun requestsAtOnceOverTcpGetTheirOwnAnswersInBlocks() = runTest {
        val fixture = ReliableFixture(this, chunkSize = 4096)
        fixture.server(routes = Rpc(answerSize = 300_000).routes())

        eachGetsItsOwnAnswer(fixture.client(), fixture.uri("/rpc"), CoapCode.POST, answerSize = 300_000)
    }

    @Test
    fun requestsAtOnceGetTheirOwnAnswersInQBlock2() = runTest {
        for (isConfirmable in listOf(true, false)) {
            val fixture = StackFixture(this)
            val config = CoapServerConfig(
                amplification = AmplificationPolicy.OFF,
                qBlock = QBlockServerConfig(isEnabled = true),
            )
            val server = fixture.server(config, routes = Rpc(answerSize = 3000).routes())
            fixture.network.conditions = LinkConditions(latency = 20.milliseconds)
            val client = fixture.client(
                CoapClientConfig {
                    preferredBlockSize = 64
                    qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
                },
                // With one slot, Non-confirmable bodies wait for each other (RFC 9177 §7.2).
                fixture.endpointConfig(parameters = TransmissionParameters(nstart = 4)),
            )

            // More blocks than MAX_PAYLOADS, so the client has to ask for the rest of each body (RFC 9177 §4.4).
            val uri = fixture.uri(server, "/rpc")
            eachGetsItsOwnAnswer(client, uri, CoapCode.POST, 3000, letters = "AB", isConfirmable = isConfirmable)
        }
    }

    @Test
    fun rfc9175Section3_4RequestsThatRunAloneCarryNoTag() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.rpc(Rpc(answerSize = 3000))
        val client = fixture.client()
        val uri = fixture.uri(server, "/rpc")

        for (size in listOf(5, 2000, 5)) client.post(uri, body('A', size))
        client.delete(uri)
        // Neither do GETs at once: they ask for the same representation.
        List(3) { async { client.get(uri) } }.awaitAll()

        assertEquals(setOf(emptyList()), tags(fixture.sentBy(client.endpoint)))
        assertEquals(0, client.endpoint.requestTags.untaggedCount())
    }

    /** What a GET does with a body is up to the server, so one that has a body may ask for something else. */
    @Test
    fun rfc9175Section3_5_2AGetWithABodyIsToldApartFromEveryOther() = runTest {
        // In one message, and in blocks.
        for (size in listOf(5, 1000)) {
            val fixture = StackFixture(this)
            val rpc = Rpc(answerSize = 3000, sameETag = true)
            val server = fixture.rpc(rpc)
            val client = fixture.client(CoapClientConfig { preferredBlockSize = 256 })
            val uri = fixture.uri(server, "/rpc")

            val plain = async { client.get(uri) }
            val withBody = "AB".map { letter -> async { client.get(uri) { payload = body(letter, size) } } }

            assertEquals("G", blocks(plain.await().payload, size = 3000))
            assertEquals(listOf("A", "B"), withBody.awaitAll().map { blocks(it.payload, size = 3000) }, "$size bytes")
            assertEquals(setOf(0, size), rpc.bodies.map { it.size }.toSet())
            assertEquals(2, tags(fixture.sentBy(client.endpoint)).count { it.isNotEmpty() }, "the plain one has none")
        }
    }

    /**
     * A download that starts over asks with the body again. After an upload in blocks it does not start over: without
     * the body it would ask for something else.
     */
    @Test
    fun aGetWithABodyStartsOverWithIt() = runTest {
        for (size in listOf(5, 1000)) {
            val fixture = StackFixture(this)
            var reads = 0
            val server = fixture.server(CoapServerConfig(maxBlockSize = 256, maxConcurrentTransfers = 1)) {
                resource("r") {
                    get {
                        val letter = payload.firstOrNull() ?: 'G'.code.toByte()
                        CoapResponse.content(ByteArray(3000) { letter })
                            .withOptions { etag(byteArrayOf(reads++.toByte())) }
                    }
                }
            }
            val client = fixture.client(CoapClientConfig { preferredBlockSize = 256 })
            var isLost = false
            fixture.network.filter = { datagram ->
                val isThird = !isLost && datagram.from == fixture.address(client.endpoint) &&
                    UdpMessageCodec.decode(datagram.bytes).options.block2?.number == 3L
                if (isThird) isLost = true
                !isThird
            }
            val uri = fixture.uri(server, "/r")

            val answer = async { runCatching { client.get(uri) { payload = body('A', size) } } }
            // Before block 3 goes out again, the server has made room for the body of somebody else.
            delay(1.seconds)
            assertEquals("G", blocks(fixture.client().get(uri).payload, size = 3000))

            val result = answer.await()
            if (size == 5) {
                assertEquals("A", blocks(result.getOrThrow().payload, size = 3000))
            } else {
                val failure = result.exceptionOrNull() as? CoapException
                assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure?.reason)
            }
        }
    }

    @Test
    fun observationsWithABodyAreNotShared() = runTest {
        val fixture = StackFixture(this)
        val states = object : ObservableResource("states") {
            override suspend fun handle(context: RequestContext): CoapResponse {
                val letter = context.payload.firstOrNull() ?: 'G'.code.toByte()
                return CoapResponse.content(ByteArray(3000) { letter }).withOptions { etag(byteArrayOf(1)) }
            }
        }
        val server = fixture.server { add(states) }
        val client = fixture.client()
        fixture.network.conditions = LinkConditions(latency = 20.milliseconds, jitter = 5.milliseconds)
        val uri = CoapUri.parse(fixture.uri(server, "/states"))

        val seen = listOf("", "A", "B").map { text ->
            async {
                client.observe(uri) { payload = text.encodeToByteArray() }.take(2).toList()
                    .map { blocks(it.payload, size = 3000) }
            }
        }
        delay(2.seconds)
        states.notifyObservers()

        assertEquals(listOf(listOf("G", "G"), listOf("A", "A"), listOf("B", "B")), seen.awaitAll())
    }

    @Test
    fun rfc7959Section2_9_3ARequestThatHasToGoInBlocksAfterAllKeepsItsTag() = runTest {
        val fixture = StackFixture(this)
        val refused = mutableSetOf<Byte>()
        val server = fixture.server {
            resource("picky") {
                post {
                    if (refused.add(payload[0])) {
                        CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE)
                            .withOptions { block1(BlockOption(0, true, 4)) }
                    } else {
                        CoapResponse(CoapCode.CHANGED, payload = ByteArray(3000) { payload[it % payload.size] })
                    }
                }
            }
        }
        val client = fixture.client()
        fixture.network.conditions = LinkConditions(latency = 20.milliseconds)

        eachGetsItsOwnAnswer(client, fixture.uri(server, "/picky"), CoapCode.POST, answerSize = 3000, size = 500)

        val operations = fixture.sentBy(client.endpoint).filter { it.isRequest }
            .groupBy({ request -> request.options.requestTags.map { it.toList() } }) { it.options }
        assertEquals(4, operations.size)
        for ((tag, requests) in operations) {
            assertEquals(listOf(null, 0L, 1L, null, null), requests.map { it.block1?.number }, "$tag: first whole")
            assertEquals(listOf(1L, 2L), requests.mapNotNull { it.block2?.number }, "$tag: the rest of the answer")
        }
    }

    @Test
    fun rfc9175Section3_5_2ClientsOfOneEndpointTellTheirRequestsApart() = runTest {
        val fixture = StackFixture(this)
        val rpc = Rpc(answerSize = 3000)
        val server = fixture.rpc(rpc)
        val endpoint = fixture.endpoint()
        val clients = List(2) { CoapClient(endpoint, CoapClientConfig { preferredBlockSize = 256 }) }

        val answers = clients.zip("AB".toList()).map { (client, letter) ->
            async { client.put(fixture.uri(server, "/rpc"), body(letter, 1000)) }
        }.awaitAll()

        assertEquals(listOf("AAAA", "BBBB"), rpc.bodies.map(::blocks).sorted())
        assertEquals(listOf(setOf('A'), setOf('B')), answers.map { it.payloadAsText().toSet() })
    }

    /** RFC 7959 §2.4: the restart of one download must not end another, or none of them would come to its end. */
    @Test
    fun getsAtOnceOfAResourceThatChangesWithEveryReadAllComeToAnEnd() = runTest {
        for (blockSize in listOf(1024, 64)) {
            val fixture = StackFixture(this)
            var reads = 0
            val server = fixture.server(CoapServerConfig(maxBlockSize = blockSize)) {
                resource("ticks") { get { CoapResponse.content(body('a' + reads++ % 26, 3000)) } }
            }
            val client = fixture.client()
            fixture.network.conditions = LinkConditions(latency = 20.milliseconds, jitter = 5.milliseconds)
            val uri = fixture.uri(server, "/ticks")

            val answers = List(8) { async { client.get(uri) } }.awaitAll()

            assertEquals(List(8) { 1 }, answers.map { it.payload.toSet().size }, "each of one representation")
            assertEquals(List(8) { 3000 }, answers.map { it.payloadSize })
            assertEquals(15, reads, "all but one started over, once")
            assertEquals(7, tags(fixture.sentBy(client.endpoint)).count { it.isNotEmpty() })
        }
    }

    // ---------------------------------------------------------------- after an operation that did not conclude

    private fun serverConfig(isProtected: Boolean): CoapServerConfig =
        CoapServerConfig(security = if (isProtected) ServerSide() else null)

    /**
     * The client gives up the upload of A since the network holds its block number [late] back, and uploads B. The late
     * block arrives when the server has the blocks before it of B, whose own one is held back as well. Returns the
     * bodies that the server stored.
     */
    private suspend fun TestScope.uploadAfterALateBlock(late: Int, isProtected: Boolean): List<String> {
        val fixture = StackFixture(this)
        val rpc = Rpc(answerSize = 1)
        val server = fixture.server(serverConfig(isProtected), routes = rpc.routes())
        val client = fixture.client(
            CoapClientConfig {
                security = if (isProtected) ClientSide() else null
                preferredBlockSize = 256
            },
        )
        val sent = mutableListOf<List<Byte>>()
        val heldBack = mutableListOf<InMemoryDatagram>()
        var isHolding = true
        fixture.network.filter = { datagram ->
            val bytes = datagram.bytes.toList()
            if (datagram.from == fixture.address(client.endpoint) && bytes !in sent) sent += bytes
            val isHeldBack = isHolding && sent.indexOf(bytes) == late
            if (isHeldBack) heldBack += datagram
            !isHeldBack
        }
        val uri = fixture.uri(server, "/rpc")
        assertEquals(null, withTimeoutOrNull(5.seconds) { client.put(uri, body('A', 1000)) })
        val block = heldBack.first()

        sent.clear()
        val second = async { client.put(uri, body('B', 1000)) }
        // Before the client sends its own block again, ACK_TIMEOUT after the first time at the earliest (RFC 7252 §4.2).
        delay(1.seconds)
        assertEquals(2, heldBack.map { it.bytes.toList() }.distinct().size, "the block of either body")
        isHolding = false
        fixture.network.spoof(fixture.address(client.endpoint), block.to, block.bytes)

        assertEquals(CoapCode.CHANGED, second.await().code)
        return rpc.bodies.map(::blocks)
    }

    @Test
    fun rfc9175Section3_5_1ALateBlockOfAnUploadGivenUpStaysOutOfTheNextBody() = runTest {
        for (isProtected in listOf(false, true)) {
            assertEquals(listOf("BBBB"), uploadAfterALateBlock(late = 2, isProtected), "protected: $isProtected")
            // The last block completes the upload it belongs to, late but whole.
            val bodies = uploadAfterALateBlock(late = 3, isProtected)
            assertEquals(setOf("AAAA", "BBBB"), bodies.toSet(), "protected: $isProtected")
        }
    }

    @Test
    fun rfc9175Section3_5_2AnAnswerThatIsStillToComeStaysOutOfTheNextOne() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(maxBlockSize = 64)) {
            resource("slow") {
                post {
                    val letter = payload[0]
                    delay(if (letter == 'A'.code.toByte()) 3.seconds else 0.5.seconds)
                    CoapResponse(CoapCode.CHANGED, payload = ByteArray(3000) { letter })
                }
            }
        }
        val client = fixture.client()
        fixture.network.conditions = LinkConditions(latency = 100.milliseconds)
        val uri = fixture.uri(server, "/slow")

        // The server finishes the answer to A while the client fetches the blocks of the one to B.
        assertEquals(null, withTimeoutOrNull(2.seconds) { client.post(uri, body('A', 5)) })
        assertContentEquals(body('B', 3000), client.post(uri, body('B', 5)).payload)
    }

    @Test
    fun rfc9175Section3_4TheOptionIsLeftOutAgainOnceNoMessageOfTheOperationCanArrive() = runTest {
        for (isProtected in listOf(false, true)) {
            val fixture = StackFixture(this)
            val server = fixture.server(serverConfig(isProtected), routes = Rpc(answerSize = 1).routes())
            val security = ClientSide()
            val client = fixture.client(
                CoapClientConfig {
                    this.security = if (isProtected) security else null
                    requestTimeout = 5.seconds
                },
            )
            val uri = fixture.uri(server, "/rpc")
            suspend fun CoapClient.tagsOfUpload(size: Int): Int {
                fixture.traffic.clear()
                put(uri, body('A', size))
                val requests = fixture.sentBy(endpoint).filter { it.isRequest }
                return (if (isProtected) requests.map(Toy::open) else requests).sumOf { it.options.requestTags.size }
            }
            suspend fun CoapClient.fails(size: Int) {
                fixture.network.filter = { false }
                val failure = assertFailsWith<CoapException> { put(uri, body('A', size)) }
                assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failure.reason)
                fixture.network.filter = { true }
            }

            client.fails(size = 5)
            assertEquals(1, client.tagsOfUpload(5), "a request without an answer holds the option")
            delay(247.seconds)
            assertEquals(0, client.tagsOfUpload(5), "for EXCHANGE_LIFETIME (RFC 7252 §4.8.2)")
            client.fails(size = 2000)
            assertEquals(2, client.tagsOfUpload(2000), "so do the blocks of an upload")
            delay(247.seconds)
            val expected = if (isProtected) 2 else 0
            assertEquals(expected, client.tagsOfUpload(2000), "for good, if somebody could replay a protected one")
        }
    }

    @Test
    fun anOperationWhoseEveryMessageWasAnsweredHoldsNothing() = runTest {
        val fixture = StackFixture(this)
        val config = CoapServerConfig(security = ServerSide(), maxRequestBodySize = 2000)
        val server = fixture.server(config, routes = Rpc(answerSize = 3000).routes())
        val client = fixture.client(
            CoapClientConfig {
                security = ClientSide()
                maxResponseBodySize = 2000
            },
        )
        val uri = fixture.uri(server, "/rpc")

        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, client.put(uri, body('A', 2500)).code)
        val answerTooLarge = assertFailsWith<CoapException> { client.put(uri, body('A', 1500)) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, answerTooLarge.reason)
        val long = "x".repeat(200)
        val tooLarge = assertFailsWith<CoapException> {
            client.put(uri, body('A', 5)) { options { repeat(6) { uriQuery(long) } } }
        }
        assertEquals(CoapException.Reason.MESSAGE_TOO_LARGE, tooLarge.reason)

        assertEquals(0, client.endpoint.requestTags.heldCount())
        assertEquals(0, client.endpoint.requestTags.untaggedCount())
    }

    @Test
    fun rfc9175Section3_5_1AConnectionKeepsTheOrderSoAnUploadHoldsTheOptionForItsLifetimeOnly() = runTest {
        val fixture = ReliableFixture(this, chunkSize = 4096)
        fixture.server(config = CoapServerConfig(security = ServerSide())) {
            resource("slow") {
                put {
                    delay(10.seconds)
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client(
            CoapClientConfig {
                security = ClientSide()
                preferredBlockSize = 256
            },
        )
        suspend fun tagsOfUpload(): Int {
            fixture.wire.clear()
            client.put(fixture.uri("/slow"), body('A', 1000))
            return fixture.sent(CoapCode.POST, byServer = false).sumOf { Toy.open(it).options.requestTags.size }
        }

        assertEquals(null, withTimeoutOrNull(5.seconds) { client.put(fixture.uri("/slow"), body('A', 1000)) })
        assertEquals(4, tagsOfUpload())
        delay(247.seconds)
        assertEquals(0, tagsOfUpload())
    }
}
