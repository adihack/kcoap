package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.MissingBlocks
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.testkit.LinkConditions
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** Bodies in pieces that go with Q-Block (RFC 9177, ADR 0032), from the application of one side to that of the other. */
class StreamedQBlockTest {
    private val large = Random(5).nextBytes(3000)
    private val version = byteArrayOf(1, 2)
    private val blockOptions = setOf(CoapOptions.BLOCK1.number, CoapOptions.BLOCK2.number)

    private fun List<ByteArray>.joined(): ByteArray = fold(ByteArray(0)) { all, piece -> all + piece }

    private inner class Setup(val fixture: StackFixture, val server: CoapServer, val client: CoapClient) {
        fun uri(path: String): String = fixture.uri(server, path)
        val messages: List<CoapMessage> get() = fixture.traffic.mapNotNull { it.message }

        /** Everything went with Q-Block, and nothing is left once NON_PARTIAL_TIMEOUT has passed. */
        suspend fun assertDone() {
            assertEquals(emptyList(), messages.filter { message -> message.options.any { it.number in blockOptions } })
            assertEquals(0, client.endpoint.exchangeCount(), "client exchanges left")
            delay(TransmissionParameters.Default.nonPartialTimeout + 1.seconds)
            assertEquals(0, client.endpoint.leaseCount(), "client leases left")
            assertEquals(0, server.endpoint.leaseCount(), "server leases left")
            val state = server.qBlock.state()
            assertTrue(state.isEmpty, "server Q-Block state left: $state")
        }
    }

    private suspend fun TestScope.setup(
        seed: Int = 1,
        maxRequestBodySize: Int = 1 shl 20,
        maxResponseBodySize: Int = 1 shl 20,
        hasQBlock: Boolean = true,
        routes: ResourceBuilder.() -> Unit,
    ): Setup {
        val fixture = StackFixture(this, seed)
        val config = CoapServerConfig(
            maxRequestBodySize = maxRequestBodySize,
            amplification = AmplificationPolicy.OFF,
            qBlock = QBlockServerConfig(isEnabled = hasQBlock),
        )
        val client = fixture.client(CoapClientConfig {
            preferredBlockSize = 64
            this.maxResponseBodySize = maxResponseBodySize
            qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
        })
        return Setup(fixture, fixture.server(config, routes = routes), client)
    }

    /** What a handler of `upload` got: the pieces of each body that came to its end, and why others did not. */
    private class Received {
        val bodies = mutableListOf<List<ByteArray>>()
        val failures = mutableListOf<String>()
    }

    private fun ResourceBuilder.upload(received: Received, onPiece: suspend (ByteArray) -> Unit = {}) {
        resource("upload") {
            putStreamed(maxSize = 1_000_000) { body ->
                val pieces = mutableListOf<ByteArray>()
                try {
                    body.collect { piece ->
                        onPiece(piece)
                        pieces += piece
                    }
                } catch (e: CoapException) {
                    received.failures += e.message.orEmpty()
                    throw e
                }
                received.bodies += pieces
                CoapResponse.changed()
            }
        }
    }

    // ---------------------------------------------------------------- uploads

    @Test
    fun anUploadGoesFromASourceToAHandlerInPieces() = runTest {
        for (isConfirmable in listOf(false, true)) {
            val received = Received()
            val setup = setup(maxRequestBodySize = 100) { upload(received) }
            val lengths = mutableListOf<Int>()
            val source = BodySource(3000) { offset, length ->
                lengths += length
                large.copyOfRange(offset.toInt(), offset.toInt() + length)
            }

            val response = setup.client.put(setup.uri("/upload"), source) { if (!isConfirmable) nonConfirmable() }

            assertEquals(CoapCode.CHANGED, response.code)
            val pieces = received.bodies.single()
            assertEquals(List(46) { 64 } + 56, pieces.map { it.size })
            assertContentEquals(large, pieces.joined())
            assertEquals(pieces.map { it.size }, lengths, "each block is read once")
            setup.assertDone()
        }
    }

    @Test
    fun aHandlerLearnsTheSizeAndTheOptionsOfTheBody() = runTest {
        var seen: OptionSet? = null
        val setup = setup {
            resource("upload") {
                postStreamed(maxSize = 3000) { body ->
                    seen = options
                    CoapResponse.content(body.toList().joined().reversedArray().asBodySource(), version)
                }
            }
        }

        val response = setup.client.post(setup.uri("/upload"), large, ContentFormat.CBOR) { nonConfirmable() }

        assertContentEquals(large.reversedArray(), response.payload)
        assertEquals(3000L, seen?.size1)
        assertEquals(ContentFormat.CBOR, seen?.contentFormat)
        assertNull(seen?.qBlock1)
        setup.assertDone()
    }

    /** RFC 9177 §7.2: the client sends its next set some seconds later without a 2.31 too. */
    @Test
    fun aHandlerThatIsSlowGetsAllOfTheBody() = runTest(timeout = 2.minutes) {
        val received = Received()
        // Room for two sets only, and a handler that needs longer for a block than the client for a set.
        val setup = setup(maxRequestBodySize = 20 * 64) { upload(received) { delay(3.seconds) } }

        val response = setup.client.put(setup.uri("/upload"), large.asBodySource()) { nonConfirmable() }

        assertEquals(CoapCode.CHANGED, response.code)
        assertContentEquals(large, received.bodies.single().joined())
        setup.assertDone()
    }

    @Test
    fun noMoreIsHeldThanAnUploadMayHave() = runTest(timeout = 2.minutes) {
        val received = Received()
        val setup = setup(maxRequestBodySize = 2000) { upload(received) { delay(5.seconds) } }
        var most = 0L
        backgroundScope.launch {
            while (true) {
                delay(1.seconds)
                most = maxOf(most, setup.server.qBlock.state().partialBytes)
            }
        }

        val response = setup.client.put(setup.uri("/upload"), large.asBodySource()) { nonConfirmable() }

        assertEquals(CoapCode.CHANGED, response.code)
        assertContentEquals(large, received.bodies.single().joined())
        assertTrue(most in 1280..2000, "$most bytes at most")
    }

    @Test
    fun anErrorOfTheHandlerEndsAnUploadEarly() = runTest {
        for (isConfirmable in listOf(false, true)) {
            val setup = setup {
                resource("upload") {
                    putStreamed(maxSize = 100_000) { body ->
                        body.first()
                        CoapResponse.error(CoapCode.UNSUPPORTED_CONTENT_FORMAT, "no image")
                    }
                }
            }
            val body = Random(1).nextBytes(20_000).asBodySource()

            val response = setup.client.put(setup.uri("/upload"), body) { if (!isConfirmable) nonConfirmable() }

            assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, response.code)
            assertEquals("no image", response.payloadAsText())
            val blocks = setup.messages.count { it.options.qBlock1 != null && it.isRequest }
            assertTrue(blocks <= 20, "$blocks of 313 blocks went out")
            setup.assertDone()
        }
    }

    @Test
    fun aSuccessBeforeTheEndWaitsForTheLastBlock() = runTest {
        val setup = setup {
            resource("upload") {
                putStreamed(maxSize = 100_000) { body ->
                    body.first()
                    CoapResponse.changed()
                }
            }
        }
        val answer = setup.client.put(setup.uri("/upload"), large.asBodySource()) { nonConfirmable() }
        assertEquals(CoapCode.CHANGED, answer.code)
        assertEquals(47, setup.messages.count { it.options.qBlock1 != null && it.isRequest })
        setup.assertDone()
    }

    /** What the handler did not take is dropped then, or it would fill the window and hold back the rest of the body. */
    @Test
    fun aHandlerWithItsAnswerLetsALongUploadPass() = runTest(timeout = 2.minutes) {
        for (isConfirmable in listOf(false, true)) {
            for (pause in listOf(0.seconds, 1.seconds, 20.seconds)) {
                val setup = setup(maxRequestBodySize = 20 * 64) {
                    resource("upload") {
                        putStreamed(maxSize = 100_000) { body ->
                            body.first()
                            delay(pause)
                            CoapResponse.changed()
                        }
                    }
                }
                val body = Random(1).nextBytes(20_000).asBodySource()
                // A handler that pauses for so long ends a Confirmable upload, whose client does not slow down for it.
                if (isConfirmable && pause > 1.seconds) continue
                val answer = setup.client.put(setup.uri("/upload"), body) { if (!isConfirmable) nonConfirmable() }
                assertEquals(CoapCode.CHANGED, answer.code, "Confirmable: $isConfirmable, pause $pause")
                setup.assertDone()
            }
        }
    }

    @Test
    fun anErrorThatComesWhenTheWindowIsFullReachesTheClient() = runTest(timeout = 2.minutes) {
        val setup = setup(maxRequestBodySize = 20 * 64) {
            resource("upload") {
                putStreamed(maxSize = 100_000) { body ->
                    body.first()
                    delay(20.seconds)
                    CoapResponse.error(CoapCode.UNSUPPORTED_CONTENT_FORMAT)
                }
            }
        }
        val source = Random(1).nextBytes(20_000).asBodySource()
        val answer = setup.client.put(setup.uri("/upload"), source) { nonConfirmable() }
        assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, answer.code)
        setup.assertDone()
    }

    /** A Non-confirmable answer that got lost comes again with the next set, or the client would go on into the void. */
    @Test
    fun anErrorBeforeTheEndThatGotLostComesAgain() = runTest(timeout = 2.minutes) {
        val setup = setup {
            resource("upload") {
                putStreamed(maxSize = 100_000) { body ->
                    body.first()
                    CoapResponse.error(CoapCode.UNSUPPORTED_CONTENT_FORMAT)
                }
            }
        }
        var losses = 2
        setup.fixture.network.filter = { datagram ->
            val isError = UdpMessageCodec.decode(datagram.bytes).code == CoapCode.UNSUPPORTED_CONTENT_FORMAT
            !isError || losses-- <= 0
        }
        val source = Random(1).nextBytes(20_000).asBodySource()
        val answer = setup.client.put(setup.uri("/upload"), source) { nonConfirmable() }
        assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, answer.code)
        val blocks = setup.messages.count { it.options.qBlock1 != null && it.isRequest }
        assertTrue(blocks <= 40, "$blocks of 313 blocks went out")
        setup.assertDone()
    }

    @Test
    fun aBodyBeyondTheLimitOfTheHandlerIsRefused() = runTest {
        var starts = 0
        val setup = setup {
            resource("upload") {
                putStreamed(maxSize = 2999) {
                    starts++
                    CoapResponse.changed()
                }
            }
        }
        val response = setup.client.put(setup.uri("/upload"), large.asBodySource()) { nonConfirmable() }
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, response.code)
        assertEquals(2999L, response.options.size1)
        assertEquals(0, starts)
    }

    @Test
    fun aSourceThatFailsFailsTheUploadAndTheHandlerLearnsOfIt() = runTest {
        val received = Received()
        val setup = setup { upload(received) }
        val source = BodySource(3000) { offset, length ->
            if (offset < 1000) ByteArray(length) else error("bad sector")
        }

        val failure = assertFailsWith<CoapException> {
            setup.client.put(setup.uri("/upload"), source) { nonConfirmable() }
        }

        assertEquals("bad sector", failure.cause?.message)
        delay(5.minutes)
        assertEquals(1, received.failures.size)
        assertEquals(emptyList(), received.bodies)
        setup.assertDone()
    }

    /** Blocks sent by hand, in an order no client has. */
    private suspend fun QBlockPeer.block(
        num: Long,
        type: CoapMessageType = CoapMessageType.NON,
        size: Int = large.size,
    ) {
        val start = (num * 64).toInt()
        send(
            CoapMessage.request(CoapCode.PUT) {
                this.type = type
                token = token()
                payload = large.copyOfRange(start, minOf(size, start + 64))
                options {
                    uriPath("upload")
                    requestTag(byteArrayOf(1))
                    size1(size.toLong())
                    qBlock1(BlockOption(num, start + 64 < size, 2))
                }
            },
        )
    }

    @Test
    fun blocksInAnyOrderReachTheHandlerInTheirs() = runTest {
        val received = Received()
        val setup = setup { upload(received) }
        val peer = QBlockPeer.of(setup.fixture, setup.server)

        for (num in listOf(3L, 0L, 0L, 2L, 1L, 5L, 4L)) peer.block(num, size = 6 * 64 - 10)

        assertEquals(CoapCode.CHANGED, peer.next()?.code)
        assertContentEquals(large.copyOf(6 * 64 - 10), received.bodies.single().joined())
        peer.block(5, size = 6 * 64 - 10)
        assertEquals(CoapCode.CHANGED, peer.next()?.code, "the last block again has the answer again (§4.3)")
        assertEquals(1, received.bodies.size)
    }

    @Test
    fun whatThereWasNoRoomForIsAskedForAgain() = runTest {
        val received = Received()
        var isBusy = true
        val setup = setup(maxRequestBodySize = 1) { upload(received) { while (isBusy) delay(1.seconds) } }
        val peer = QBlockPeer.of(setup.fixture, setup.server)

        // Two sets are held, and the third finds no room. Nobody is asked for it while the handler is busy.
        for (num in 0L..29L) peer.block(num)
        assertEquals(emptyList(), peer.drain(60.seconds))
        assertEquals(20 * 64L, setup.server.qBlock.state().partialBytes)
        isBusy = false
        assertEquals(CoapCode.CONTINUE, peer.next()?.code, "the first set is done with")
        val asked = assertNotNull(peer.next(60.seconds))

        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, asked.code)
        assertEquals((20L..29L).toList(), MissingBlocks.decode(asked.payload))
        var answer: CoapMessage = asked
        while (answer.code != CoapCode.CHANGED) {
            if (answer.code == CoapCode.REQUEST_ENTITY_INCOMPLETE) {
                MissingBlocks.decode(answer.payload)?.forEach { peer.block(it) }
            }
            answer = assertNotNull(peer.next(60.seconds))
        }
        assertContentEquals(large, received.bodies.single().joined())
    }

    /** A Confirmable block was acknowledged by the time it finds no room, and comes no second time. */
    @Test
    fun confirmableBlocksThatComeTooFastEndTheUpload() = runTest {
        val received = Received()
        val setup = setup(maxRequestBodySize = 1) { upload(received) { delay(1.minutes) } }
        val peer = QBlockPeer.of(setup.fixture, setup.server)

        for (num in 0L..20L) peer.block(num, CoapMessageType.CON)

        val refusal = peer.drain(30.seconds).single { it.code != CoapCode.EMPTY }
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, refusal.code)
        delay(20.minutes)
        assertEquals(1, received.failures.size)
        assertEquals(0, setup.server.qBlock.state().partialBodies)
    }

    @Test
    fun aHandlerThatStopsTakingEndsTheUpload() = runTest {
        val received = Received()
        val setup = setup(maxRequestBodySize = 1) { upload(received) { delay(30.minutes) } }
        val peer = QBlockPeer.of(setup.fixture, setup.server)
        for (num in 0L..29L) peer.block(num)
        delay(6.minutes)
        assertEquals(0, setup.server.qBlock.state().partialBodies)
        assertTrue(setup.fixture.events.any { it is EndpointEvent.PartialBodyDropped })
        delay(30.minutes)
        assertEquals(1, received.failures.size)
    }

    // ---------------------------------------------------------------- downloads

    private fun ResourceBuilder.firmware(body: ByteArray = large) {
        val source = body.asBodySource()
        resource("firmware") { get { CoapResponse.content(source, version, ContentFormat.OCTET_STREAM) } }
    }

    @Test
    fun aDownloadGoesFromASourceToTheApplicationInPieces() = runTest {
        for (isConfirmable in listOf(false, true)) {
            val setup = setup(maxResponseBodySize = 100) { firmware() }

            val firmware = setup.uri("/firmware")
            val pieces = setup.client.download(firmware, { if (!isConfirmable) nonConfirmable() }) { response ->
                assertEquals(CoapCode.CONTENT, response.code)
                assertEquals(ContentFormat.OCTET_STREAM, response.contentFormat)
                assertEquals(3000L, response.size)
                assertNull(response.options.qBlock2)
                assertNull(response.options.size2)
                response.body.toList()
            }

            assertEquals(List(46) { 64 } + 56, pieces.map { it.size })
            assertContentEquals(large, pieces.joined())
            assertTrue(setup.messages.any { it.options.qBlock2 != null && it.isResponse })
            setup.assertDone()
        }
    }

    @Test
    fun anApplicationThatIsSlowGetsAllOfTheBody() = runTest(timeout = 2.minutes) {
        for (isConfirmable in listOf(false, true)) {
            val body = Random(3).nextBytes(8000)
            val setup = setup(maxResponseBodySize = 1) { firmware(body) }

            val firmware = setup.uri("/firmware")
            val pieces = setup.client.download(firmware, { if (!isConfirmable) nonConfirmable() }) { response ->
                response.body.toListSlowly()
            }

            assertContentEquals(body, pieces.joined())
            setup.assertDone()
        }
    }

    private suspend fun kotlinx.coroutines.flow.Flow<ByteArray>.toListSlowly(): List<ByteArray> {
        val pieces = mutableListOf<ByteArray>()
        collect {
            delay(1.seconds)
            pieces += it
        }
        return pieces
    }

    /** NSTART is 1 (RFC 7252 §4.7), so a download that kept its slot would hold up every other request. */
    @Test
    fun anApplicationMaySendOtherRequestsInTheMiddle() = runTest {
        val setup = setup {
            firmware()
            resource("progress") { put { CoapResponse.changed() } }
        }
        var taken = 0
        setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { response ->
            response.body.collect {
                taken += it.size
                setup.client.put(setup.uri("/progress"), "$taken".encodeToByteArray()) { nonConfirmable() }
            }
        }
        assertEquals(3000, taken)
        setup.assertDone()
    }

    /** What is no body in blocks gives the slot back as well, and so does a body that comes with Block2. */
    @Test
    fun anApplicationMaySendOtherRequestsWhenTheResponseIsWhole() = runTest {
        val setup = setup {
            resource("small") { get { CoapResponse.content("abc") } }
            resource("progress") { put { CoapResponse.changed() } }
        }
        val start = setup.fixture.now
        setup.client.download(setup.uri("/small"), { nonConfirmable() }) { response ->
            setup.client.put(setup.uri("/progress"), byteArrayOf(1)) { nonConfirmable() }
            assertEquals("abc", response.toResponse().payloadAsText())
        }
        assertTrue(setup.fixture.now - start < 1.seconds, "it took ${setup.fixture.now - start}")
        setup.assertDone()
    }

    /**
     * A server that needs longer than NON_RECEIVE_TIMEOUT gets the request again and answers it twice, each time with a body
     * of its own (RFC 9177 §4.4). The application gets one of them, and it is the one that the server goes on with.
     */
    @Test
    fun aServerThatIsSlowToAnswerDoesNotFailTheDownload() = runTest(timeout = 2.minutes) {
        for (pause in listOf(5.seconds, 13.seconds, 30.seconds)) {
            val setup = setup {
                resource("firmware") {
                    get {
                        delay(pause)
                        CoapResponse.content(large.asBodySource(), version)
                    }
                }
            }
            val pieces = setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { it.body.toListSlowly() }
            assertContentEquals(large, pieces.joined(), "$pause")
            setup.assertDone()
        }
    }

    /** A lost copy of the request is not waited for longer than an answer to it can take. */
    @Test
    fun aRequestThatGotLostDoesNotHoldUpTheDownload() = runTest {
        val setup = setup { firmware() }
        setup.fixture.network.conditions = LinkConditions(latency = 50.milliseconds)
        var requests = 0
        setup.fixture.network.filter = { it.from != setup.fixture.address(setup.client.endpoint) || requests++ > 0 }
        val start = setup.fixture.now
        setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { response ->
            assertTrue(setup.fixture.now - start < 5.seconds, "it began after ${setup.fixture.now - start}")
            assertContentEquals(large, response.body.toList().joined())
        }
        setup.assertDone()
    }

    @Test
    fun aDownloadMayEndEarly() = runTest {
        val setup = setup { firmware() }
        val first = setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { it.body.first() }
        assertContentEquals(large.copyOf(64), first)
        assertEquals(0, setup.client.endpoint.exchangeCount())
        // The server sends the sets that nobody asked for, until a Reset.
        delay(30.seconds)
        setup.assertDone()
    }

    @Test
    fun whatIsNoBodyInBlocksComesWhole() = runTest {
        val setup = setup {
            resource("none") { get { CoapResponse.error(CoapCode.NOT_FOUND, "no such file") } }
            resource("small") { get { CoapResponse.content("abc") } }
            resource("empty") { get { CoapResponse.content("") } }
        }
        setup.client.download(setup.uri("/none")) { response ->
            assertEquals(CoapCode.NOT_FOUND, response.code)
            assertEquals("no such file", response.toResponse().payloadAsText())
        }
        assertEquals("abc", setup.client.download(setup.uri("/small")) { it.toResponse().payloadAsText() })
        assertEquals(emptyList(), setup.client.download(setup.uri("/empty")) { it.body.toList() })
    }

    @Test
    fun aServerOutOfReachFailsTheDownload() = runTest(timeout = 2.minutes) {
        val setup = setup { firmware() }
        setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { response ->
            response.body.first()
            setup.fixture.network.conditions = LinkConditions(lossRate = 1.0)
            val failure = assertFailsWith<CoapException> { response.body.collect { } }
            assertEquals(failure, assertFailsWith<CoapException> { response.body.collect { } }, "it stays at that")
        }
        assertEquals(0, setup.client.endpoint.exchangeCount())
    }

    @Test
    fun aSourceThatFailsEndsTheDownload() = runTest {
        val setup = setup {
            resource("broken") {
                get {
                    val source = BodySource(3000) { offset, n ->
                        if (offset < 1000) ByteArray(n) else error("bad sector")
                    }
                    CoapResponse.content(source, version)
                }
            }
        }
        setup.client.download(setup.uri("/broken"), { nonConfirmable() }) { response ->
            val failure = assertFailsWith<CoapException> { response.body.collect { } }
            assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
            assertTrue("5.00" in failure.message.orEmpty(), failure.message)
        }
        val failure = assertFailsWith<CoapException> { setup.client.get(setup.uri("/broken")) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
        setup.assertDone()
    }

    /** RFC 9177 §4.7: a FETCH whose query goes in Q-Block1 blocks, and whose answer comes in Q-Block2. */
    @Test
    fun anUploadedFetchDownloads() = runTest {
        val setup = setup { resource("search") { fetch { CoapResponse.content(payload.reversedArray()) } } }
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse(setup.uri("/search"))).apply {
            payload = large
            contentFormat(ContentFormat.OCTET_STREAM)
            nonConfirmable()
        }.build()
        assertContentEquals(large.reversedArray(), setup.client.download(request) { it.body.toList().joined() })
        setup.assertDone()
    }

    @Test
    fun aNotificationBodyIsReadFromItsSource() = runTest {
        var state = 0
        val setup = setup {
            resource("state") {
                observable()
                get { CoapResponse.content(Random(state).nextBytes(2500).asBodySource(), byteArrayOf(state.toByte())) }
            }
        }
        val seen = mutableListOf<ByteArray>()
        val job = launch { setup.client.observe(setup.uri("/state")).collect { seen += it.payload } }
        delay(1.minutes)
        state = 1
        (setup.server.root.child("state") as dev.kcoap.coap.server.ObservableResource).notifyObservers()
        delay(1.minutes)
        job.cancel()
        assertEquals(2, seen.size)
        assertContentEquals(Random(0).nextBytes(2500), seen[0])
        assertContentEquals(Random(1).nextBytes(2500), seen[1])
    }

    // ---------------------------------------------------------------- both, over a bad network and a connection

    @Test
    fun bodiesInPiecesSurviveLoss() = runTest(timeout = 5.minutes) {
        var completed = 0
        for (seed in 1..20) {
            val body = Random(seed).nextBytes(12_000)
            val received = Received()
            val setup = setup(seed, maxRequestBodySize = 2000, maxResponseBodySize = 2000) {
                upload(received)
                firmware(body)
            }
            setup.fixture.network.conditions = LinkConditions(lossRate = 0.1)
            for (isUpload in listOf(true, false)) {
                try {
                    if (isUpload) {
                        setup.client.put(setup.uri("/upload"), body.asBodySource()) { nonConfirmable() }
                    } else {
                        setup.client.download(setup.uri("/firmware"), { nonConfirmable() }) { response ->
                            assertContentEquals(body, response.body.toList().joined(), "seed $seed")
                        }
                    }
                    completed++
                } catch (e: CoapException) {
                    val timedOut = e.reason == CoapException.Reason.RESPONSE_TIMEOUT
                    val isClean = timedOut || e.reason == CoapException.Reason.BLOCKWISE_FAILED
                    assertTrue(isClean, "seed $seed: $e")
                }
            }
            received.bodies.forEach { assertContentEquals(body, it.joined(), "seed $seed") }
            setup.assertDone()
        }
        assertTrue(completed >= 36, "$completed of 40 completed")
    }

    @Test
    fun oneSourceServesManyClientsAtOnce() = runTest {
        val setup = setup { firmware() }
        val clients = List(8) {
            setup.fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) })
        }
        val bodies = clients.map { client ->
            async { client.download(setup.uri("/firmware"), { nonConfirmable() }) { it.body.toList().joined() } }
        }.awaitAll()
        bodies.forEach { assertContentEquals(large, it) }
    }

    /** RFC 9177 §4.1: the source is read again from its start, and the peer is not asked with Q-Block a second time. */
    @Test
    fun withAServerWithoutQBlockBodiesInPiecesGoWithBlockwiseTransfer() = runTest {
        for (isConfirmable in listOf(false, true)) {
            for (uploadsFirst in listOf(false, true)) {
                val received = Received()
                val setup = setup(hasQBlock = false) {
                    upload(received)
                    firmware()
                }
                val upload = suspend {
                    val source = large.asBodySource()
                    val answer = setup.client.put(setup.uri("/upload"), source) { if (!isConfirmable) nonConfirmable() }
                    assertEquals(CoapCode.CHANGED, answer.code)
                }
                val download = suspend {
                    val firmware = setup.uri("/firmware")
                    val body = setup.client.download(firmware, { if (!isConfirmable) nonConfirmable() }) { response ->
                        assertEquals(3000L, response.size)
                        response.body.toList().joined()
                    }
                    assertContentEquals(large, body)
                }

                for (transfer in if (uploadsFirst) listOf(upload, download) else listOf(download, upload)) transfer()

                assertContentEquals(large, received.bodies.single().joined())
                val tries = setup.messages.filter { it.options.qBlock1 != null || it.options.qBlock2 != null }
                assertTrue(tries.isNotEmpty())
                assertEquals(1, tries.map { it.options.path }.distinct().size, "only the first transfer tries")
                assertEquals(0, setup.client.endpoint.exchangeCount())
                assertEquals(0, setup.client.endpoint.leaseCount())
            }
        }
    }

    /** A server may answer Q-Block2 with Block2, as a proxy would that got the body so. */
    @Test
    fun aDownloadAnsweredWithBlock2GoesOnWithBlockwiseTransfer() = runTest {
        val fixture = StackFixture(this)
        val server = QBlockTestServer(fixture.transport(), backgroundScope, { fixture.now })
        server.script = { from, request ->
            val block = request.options.block2 ?: BlockOption(0, false, 2)
            val end = minOf(large.size.toLong(), block.offset + 64).toInt()
            send(from, nonResponse(request, CoapCode.CONTENT, large.copyOfRange(block.offset.toInt(), end)) {
                block2(BlockOption(block.number, end < large.size, 2))
            })
            true
        }
        val client = fixture.client(CoapClientConfig {
            preferredBlockSize = 64
            maxResponseBodySize = 100
            qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
        })

        val start = fixture.now
        val pieces = client.download(server.uri("/firmware"), { nonConfirmable() }) { it.body.toList() }

        assertTrue(fixture.now - start < 1.seconds, "it took ${fixture.now - start}")
        assertEquals(List(46) { 64 } + 56, pieces.map { it.size })
        assertContentEquals(large, pieces.joined())
        val requests = fixture.sentBy(client.endpoint).filter { it.isRequest }
        assertEquals(47, requests.size)
        assertNotNull(requests.first().options.qBlock2)
        assertTrue(requests.drop(1).all { it.options.qBlock2 == null && it.options.block2 != null }, "never both")
        assertEquals(0, client.endpoint.leaseCount())
    }

    /** RFC 9177 Appendix B: there nothing holds back who sends, so bodies in pieces go with RFC 7959 instead. */
    @Test
    fun overAConnectionBodiesInPiecesGoWithBlockwiseTransfer() = runTest {
        val body = Random(2).nextBytes(100_000)
        val fixture = ReliableFixture(this)
        val received = Received()
        val onServer = QBlockServerConfig(isEnabled = true, onReliableTransports = true)
        fixture.server(config = CoapServerConfig(qBlock = onServer)) {
            upload(received)
            firmware(body)
            resource("whole") { put { CoapResponse.content("${payload.size}") } }
        }
        val client = fixture.client(CoapClientConfig {
            qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, onReliableTransports = true)
        })
        assertEquals("100000", client.put(fixture.uri("/whole"), body.asBodySource()).payloadAsText())
        assertTrue(fixture.wire.any { it.message.options.qBlock1 != null })
        assertContentEquals(body, client.download(fixture.uri("/firmware")) { it.body.toList().joined() })
        assertEquals(CoapCode.CHANGED, client.put(fixture.uri("/upload"), body.asBodySource()).code)
        assertContentEquals(body, received.bodies.single().joined())
    }
}
