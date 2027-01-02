package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.CoapResponseException
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.DatagramEvent
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest

/** Requests whose body the client reads in pieces, and those whose body the server's handler takes in pieces (ADR 0032). */
class StreamedUploadTest {
    private val large = Random(9).nextBytes(3000)

    private fun StackFixture.requests(): List<CoapMessage> = traffic.mapNotNull { it.message }.filter { it.isRequest }
    private fun StackFixture.responses(): List<CoapMessage> = traffic.mapNotNull { it.message }.filter { it.isResponse }
    private fun List<ByteArray>.joined(): ByteArray = fold(ByteArray(0)) { all, piece -> all + piece }

    // ---------------------------------------------------------------- the client reads a body in pieces

    private suspend fun StackFixture.receiver(
        config: CoapServerConfig = CoapServerConfig(),
        onBody: (ByteArray) -> Unit,
    ): CoapServer =
        server(config) {
            resource("upload") {
                for (method in listOf(CoapCode.PUT, CoapCode.POST, CoapCode.FETCH, CoapCode.PATCH)) {
                    on(method) {
                        onBody(payload)
                        CoapResponse.changed()
                    }
                }
            }
        }

    @Test
    fun aClientReadsABlockWhenItSendsIt() = runTest {
        val fixture = StackFixture(this)
        var received: ByteArray? = null
        val server = fixture.receiver { received = it }
        val reads = mutableListOf<Pair<Long, Int>>()
        val source = BodySource(3000) { offset, length ->
            assertEquals(fixture.responses().size, reads.size, "the block before was answered")
            reads += offset to length
            large.copyOfRange(offset.toInt(), offset.toInt() + length)
        }

        val response = fixture.client().put(fixture.uri(server, "/upload"), source, ContentFormat.OCTET_STREAM)

        assertEquals(CoapCode.CHANGED, response.code)
        assertContentEquals(large, received)
        assertEquals(listOf(0L to 1024, 1024L to 1024, 2048L to 952), reads)
        assertEquals(3000L, fixture.requests().first().options.size1)
        assertEquals(ContentFormat.OCTET_STREAM, fixture.requests().first().options.contentFormat)
    }

    @Test
    fun aServerThatWantsSmallerBlocksHasTheSourceReadAgain() = runTest {
        val fixture = StackFixture(this)
        var received: ByteArray? = null
        val server = fixture.receiver(CoapServerConfig(maxBlockSize = 256)) { received = it }

        fixture.client().post(fixture.uri(server, "/upload"), large.asBodySource())

        assertContentEquals(large, received)
        assertEquals(256, fixture.requests().last().options.block1?.size)
    }

    @Test
    fun oneSourceGoesToManyServersAtOnce() = runTest {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(lossRate = 0.1, latency = 20.milliseconds)
        val received = mutableListOf<ByteArray>()
        val servers = List(8) { fixture.receiver { body -> received += body } }
        val client = fixture.client()
        val source = large.asBodySource()

        servers.map { server -> async { client.put(fixture.uri(server, "/upload"), source) } }.awaitAll()

        assertEquals(8, received.size)
        received.forEach { assertContentEquals(large, it) }
    }

    @Test
    fun aSmallSourceGoesInOneMessage() = runTest {
        val fixture = StackFixture(this)
        val received = mutableListOf<ByteArray>()
        val server = fixture.receiver { received += it }
        val client = fixture.client()

        client.put(fixture.uri(server, "/upload"), byteArrayOf(1, 2, 3).asBodySource())
        client.put(fixture.uri(server, "/upload"), BodySource(0) { _, _ -> error("there is nothing to read") })

        assertContentEquals(byteArrayOf(1, 2, 3), received[0])
        assertContentEquals(ByteArray(0), received[1])
        assertTrue(fixture.requests().all { it.options.block1 == null })
    }

    @Test
    fun aFetchAndAPatchSendASourceInTheirFormat() = runTest {
        val fixture = StackFixture(this)
        val received = mutableListOf<ByteArray>()
        val server = fixture.receiver { received += it }
        val client = fixture.client()
        val uri = CoapUri.parse(fixture.uri(server, "/upload"))

        for (method in listOf(CoapCode.FETCH, CoapCode.PATCH)) {
            val request = CoapRequest.Builder(method, uri).apply { contentFormat(ContentFormat.CBOR) }.build()
            assertEquals(CoapCode.CHANGED, client.request(request, large.asBodySource()).code)
        }
        assertEquals(2, received.size)
        received.forEach { assertContentEquals(large, it) }
        assertFailsWith<IllegalArgumentException> {
            client.request(CoapRequest(CoapCode.PATCH, uri), large.asBodySource())
        }
    }

    @Test
    fun aSourceThatFailsFailsTheRequest() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.receiver { }
        val client = fixture.client()
        val uri = fixture.uri(server, "/upload")
        val broken = BodySource(3000) { offset, length -> if (offset == 0L) ByteArray(length) else error("bad sector") }

        val failure = assertFailsWith<CoapException> { client.put(uri, broken) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
        assertEquals("bad sector", failure.cause?.message)
        assertFailsWith<CoapException> { client.put(uri, BodySource(3000) { _, _ -> ByteArray(1) }) }
        assertFailsWith<CoapException> { client.put(uri, BodySource(10) { _, _ -> ByteArray(11) }) }
        assertFailsWith<CoapException> {
            client.put(uri, BodySource(BodySource.MAX_SIZE + 1) { _, length -> ByteArray(length) })
        }
    }

    @Test
    fun aSourceBeyondTheLargestBodyFailsTheRequest() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("upload") { put { CoapResponse.changed() } } }
        for (mode in QBlockMode.entries) {
            val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(mode) })
            for (size in listOf(BodySource.MAX_SIZE + 1, 1L shl 31, (1L shl 32) + 5)) {
                val body = BodySource(size) { _, _ -> error("nobody reads it") }
                val failure = assertFailsWith<CoapException> {
                    client.put(fixture.uri(server, "/upload"), body) { nonConfirmable() }
                }
                assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason, "$mode, $size bytes")
            }
        }
    }

    @Test
    fun aRequestHasOneBodyAtMost() = runTest {
        val client = StackFixture(this).client()
        val uri = CoapUri.parse("coap://10.0.0.1/a")
        val source = large.asBodySource()
        assertFailsWith<IllegalArgumentException> { client.request(CoapRequest(CoapCode.GET, uri), source) }
        assertFailsWith<IllegalArgumentException> {
            client.request(CoapRequest(CoapCode.PUT, uri, payload = byteArrayOf(1)), source)
        }
        assertFailsWith<IllegalArgumentException> { BodySource(-1) { _, _ -> ByteArray(0) } }
    }

    // ---------------------------------------------------------------- the handler takes a body in pieces

    /** Sends the blocks of one upload, each in a message of its own, as a client does or as one never would. */
    private class Uploader(
        private val fixture: StackFixture,
        private val server: CoapServer,
        private val raw: InMemoryTransport,
    ) {
        private var messageIds = 0

        suspend fun post(block: BlockOption, payload: ByteArray, options: OptionSet.Builder.() -> Unit = {}) {
            val message = CoapMessage.request(CoapCode.PUT) {
                messageId = ++messageIds
                token = byteArrayOf(messageIds.toByte())
                options {
                    uriPath("upload")
                    block1(block)
                    options()
                }
                this.payload = payload
            }
            raw.send(fixture.address(server.endpoint), UdpMessageCodec.encode(message))
        }

        suspend fun receive(): CoapMessage {
            while (true) {
                val message = UdpMessageCodec.decode((raw.receive() as DatagramEvent.Received).datagram)
                if (!message.code.isEmpty) return message
            }
        }

        suspend fun send(
            number: Long,
            more: Boolean,
            payload: ByteArray,
            options: OptionSet.Builder.() -> Unit = {},
        ): CoapMessage {
            post(BlockOption(number, more, 2), payload, options)
            return receive()
        }
    }

    private fun block(value: Int, size: Int = 64) = ByteArray(size) { value.toByte() }

    @Test
    fun aHandlerTakesABodyLargerThanTheServerHolds() = runTest {
        val fixture = StackFixture(this)
        val pieces = mutableListOf<ByteArray>()
        val server = fixture.server(CoapServerConfig(maxRequestBodySize = 100)) {
            resource("upload") {
                putStreamed(maxSize = 3000) { body ->
                    assertEquals(3000L, options.size1, "how much will come")
                    assertNull(options.block1)
                    assertEquals(ContentFormat.OCTET_STREAM, options.contentFormat)
                    assertEquals(0, payloadSize)
                    body.collect { pieces += it }
                    CoapResponse.changed()
                }
            }
        }

        val response = fixture.client().put(fixture.uri(server, "/upload"), large, ContentFormat.OCTET_STREAM)

        assertEquals(CoapCode.CHANGED, response.code)
        assertEquals(listOf(1024, 1024, 952), pieces.map { it.size })
        assertContentEquals(large, pieces.joined())
        val answers = listOf(CoapCode.CONTINUE, CoapCode.CONTINUE, CoapCode.CHANGED)
        assertEquals(answers, fixture.responses().map { it.code })
        assertEquals(BlockOption(2, false, 6), fixture.responses().last().options.block1, "§2.3 control usage")
        assertEquals(0, server.stats().block1Transfers)
    }

    @Test
    fun aSlowHandlerSlowsTheClientDown() = runTest {
        val fixture = StackFixture(this)
        val waiting = mutableListOf<Int>()
        val server = fixture.server {
            resource("upload") {
                postStreamed(maxSize = 10_000) { body ->
                    body.collect {
                        delay(20.seconds)
                        waiting += fixture.requests().size
                    }
                    CoapResponse.changed()
                }
            }
        }

        assertEquals(CoapCode.CHANGED, fixture.client().post(fixture.uri(server, "/upload"), large).code)
        assertEquals(listOf(1, 2, 3), waiting, "one block after the other, and none sent twice")
    }

    @Test
    fun aBodyOfOneMessageComesInOnePiece() = runTest {
        val fixture = StackFixture(this)
        val bodies = mutableListOf<List<String>>()
        val server = fixture.server {
            resource("upload") {
                putStreamed(maxSize = 5) { body ->
                    bodies += body.toList().map { it.decodeToString() }
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client()
        val uri = fixture.uri(server, "/upload")

        assertEquals(CoapCode.CHANGED, client.put(uri, "hello".encodeToByteArray()).code)
        assertEquals(CoapCode.CHANGED, client.put(uri).code)
        val single = Uploader(fixture, server, fixture.transport()).send(0, more = false, "block".encodeToByteArray())
        assertEquals(CoapCode.CHANGED, single.code)
        assertEquals(listOf(listOf("hello"), emptyList(), listOf("block")), bodies)
        val refused = client.put(uri, "longer".encodeToByteArray())
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, refused.code)
        assertEquals(5L, refused.options.size1)
    }

    /** RFC 7959 §2.9.3: 4.13 with Size1, before anything of the body is taken if its size is known. */
    @Test
    fun aBodyBeyondTheLimitIsRefused() = runTest {
        val fixture = StackFixture(this)
        var starts = 0
        var failure: Throwable? = null
        val server = fixture.server {
            resource("upload") {
                putStreamed(maxSize = 2000) { body ->
                    starts++
                    try {
                        body.collect { }
                    } catch (e: CoapException) {
                        failure = e
                        throw e
                    }
                    CoapResponse.changed()
                }
            }
        }

        val announced = fixture.client().put(fixture.uri(server, "/upload"), large)
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, announced.code)
        assertEquals(2000L, announced.options.size1)
        assertEquals(0, starts)

        val uploads = Uploader(fixture, server, fixture.transport())
        uploads.post(BlockOption(0, true, 6), ByteArray(1024))
        assertEquals(CoapCode.CONTINUE, uploads.receive().code)
        uploads.post(BlockOption(1, true, 6), ByteArray(1024))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, uploads.receive().code)
        assertEquals(1, starts)
        assertIs<CoapException>(failure)
    }

    @Test
    fun anErrorBeforeTheEndEndsTheUpload() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("upload") {
                putStreamed(maxSize = 100_000) { body ->
                    check(body.first()[0] == large[0])
                    CoapResponse.error(CoapCode.UNSUPPORTED_CONTENT_FORMAT, "no image")
                }
            }
            resource("thrown") {
                putStreamed(maxSize = 100_000) { throw CoapResponseException(CoapResponse(CoapCode.FORBIDDEN)) }
            }
            resource("failing") {
                putStreamed(maxSize = 100_000) { body ->
                    body.collect { error("disk full") }
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client()

        val response = client.put(fixture.uri(server, "/upload"), large)
        assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, response.code)
        assertEquals("no image", response.payloadAsText())
        assertEquals(1, fixture.requests().size, "the client sends nothing more")
        assertEquals(CoapCode.FORBIDDEN, client.put(fixture.uri(server, "/thrown"), large).code)
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, client.put(fixture.uri(server, "/failing"), large).code)
        assertEquals(0, server.stats().block1Transfers)
    }

    /** RFC 7959 §2.3: a 2.04 before the last block would be the answer to that block alone. */
    @Test
    fun aSuccessBeforeTheEndWaitsForTheLastBlock() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("upload") {
                putStreamed(maxSize = 100_000) { body ->
                    body.first()
                    CoapResponse.changed()
                }
            }
        }

        assertEquals(CoapCode.CHANGED, fixture.client().put(fixture.uri(server, "/upload"), large).code)
        val answers = listOf(CoapCode.CONTINUE, CoapCode.CONTINUE, CoapCode.CHANGED)
        assertEquals(answers, fixture.responses().map { it.code })
    }

    /** Collects what became of the handler's uploads. */
    private class Log {
        val bodies = mutableListOf<ByteArray>()
        val failures = mutableListOf<String>()
    }

    private suspend fun StackFixture.logging(
        log: Log,
        config: CoapServerConfig = CoapServerConfig(),
    ): CoapServer = server(config) {
        resource("upload") {
            putStreamed(maxSize = 100_000) { body ->
                val pieces = mutableListOf<ByteArray>()
                try {
                    body.collect { pieces += it }
                    log.bodies += pieces.fold(ByteArray(0)) { all, piece -> all + piece }
                } catch (e: CoapException) {
                    log.failures += e.message.orEmpty()
                    throw e
                }
                CoapResponse.changed()
            }
        }
    }

    @Test
    fun aHandlerLearnsThatTheClientWentAway() = runTest {
        val fixture = StackFixture(this)
        val log = Log()
        val server = fixture.logging(log)
        val other = Uploader(fixture, server, fixture.transport())
        assertEquals(CoapCode.CONTINUE, other.send(0, more = true, block(1)).code)

        delay(4.minutes)
        assertEquals(emptyList(), log.failures)
        delay(1.minutes)
        assertEquals(1, log.failures.size)
        assertTrue("sent nothing" in log.failures.single(), log.failures.single())
        assertEquals(emptyList(), log.bodies)
    }

    @Test
    fun aBodyBegunAgainGoesToANewHandler() = runTest {
        val fixture = StackFixture(this)
        val log = Log()
        val uploads = Uploader(fixture, fixture.logging(log), fixture.transport())

        uploads.send(0, more = true, block(1))
        uploads.send(0, more = true, block(2))
        assertEquals(CoapCode.CHANGED, uploads.send(1, more = false, block(3)).code)

        assertContentEquals(block(2) + block(3), log.bodies.single())
        assertEquals(1, log.failures.size)
        uploads.send(0, more = true, block(1))
        assertEquals(CoapCode.CHANGED, uploads.send(0, more = false, block(4)).code)
        assertEquals(2, log.failures.size)
        assertContentEquals(block(4), log.bodies.last())
    }

    @Test
    fun aBlockThatComesAgainCountsOnce() = runTest {
        val fixture = StackFixture(this)
        val log = Log()
        val uploads = Uploader(fixture, fixture.logging(log), fixture.transport())

        uploads.send(0, more = true, block(1))
        uploads.send(1, more = true, block(2))
        assertEquals(CoapCode.CONTINUE, uploads.send(1, more = true, block(2)).code)
        assertEquals(CoapCode.CHANGED, uploads.send(2, more = false, block(3)).code)

        assertContentEquals(block(1) + block(2) + block(3), log.bodies.single())
    }

    @Test
    fun aBlockOutOfSequenceEndsTheUpload() = runTest {
        val fixture = StackFixture(this)
        val wrongs = listOf(
            BlockOption(3, true, 2) to block(3),
            BlockOption(1, true, 2) to block(9),
            BlockOption(0, true, 2) to null,
        )
        for (wrong in wrongs) {
            val log = Log()
            val uploads = Uploader(fixture, fixture.logging(log), fixture.transport())
            uploads.send(0, more = true, block(1))
            uploads.send(1, more = true, block(2))
            val payload = wrong.second ?: continue
            uploads.post(wrong.first, payload)
            assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, uploads.receive().code, "${wrong.first}")
            assertEquals(1, log.failures.size)
            assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, uploads.send(2, more = false, block(3)).code)
        }
    }

    @Test
    fun anUploadThatGivesWayToAnotherFails() = runTest {
        val fixture = StackFixture(this)
        val log = Log()
        val server = fixture.logging(log, CoapServerConfig(maxConcurrentTransfers = 1))
        Uploader(fixture, server, fixture.transport()).send(0, more = true, block(1))
        Uploader(fixture, server, fixture.transport()).send(0, more = true, block(2))
        assertEquals(1, log.failures.size)
        assertTrue("gave way" in log.failures.single(), log.failures.single())
    }

    @Test
    fun aServerThatClosesEndsItsHandlers() = runTest {
        val fixture = StackFixture(this)
        var isOver = false
        val server = fixture.server {
            resource("upload") {
                putStreamed(maxSize = 1000) { body ->
                    try {
                        body.collect { }
                    } finally {
                        isOver = true
                    }
                    CoapResponse.changed()
                }
            }
        }
        Uploader(fixture, server, fixture.transport()).send(0, more = true, block(1))
        server.close()
        delay(1.milliseconds)
        assertTrue(isOver)
    }

    @Test
    fun ifNoneMatchOfTheFirstBlockReachesTheHandler() = runTest {
        val fixture = StackFixture(this)
        val seen = mutableListOf<Boolean>()
        val server = fixture.server {
            resource("upload") {
                recognize(CoapOptions.IF_NONE_MATCH.number)
                putStreamed(maxSize = 1000) { body ->
                    seen += options.ifNoneMatch
                    body.collect { }
                    CoapResponse.changed()
                }
            }
        }
        val uploads = Uploader(fixture, server, fixture.transport())
        uploads.send(0, more = true, block(1)) { ifNoneMatch() }
        assertEquals(CoapCode.CHANGED, uploads.send(1, more = false, block(2)).code)
        assertEquals(listOf(true), seen)
    }

    @Test
    fun aResourceClassTakesABodyInPieces() = runTest {
        class Firmware : CoapResource("firmware") {
            var received = ByteArray(0)
            override fun streamedBodyLimit(method: CoapCode): Long? = 100_000L.takeIf { method == CoapCode.PUT }
            override suspend fun handleStreamed(context: RequestContext, body: Flow<ByteArray>): CoapResponse {
                received = body.toList().joined()
                return CoapResponse.changed()
            }
            override suspend fun handlePost(context: RequestContext) = CoapResponse.content("${context.payloadSize}")
        }
        val fixture = StackFixture(this)
        val firmware = Firmware()
        val server = fixture.server { add(firmware) }
        val client = fixture.client()

        assertEquals(CoapCode.CHANGED, client.put(fixture.uri(server, "/firmware"), large.asBodySource()).code)
        assertContentEquals(large, firmware.received)
        assertEquals("3000", client.post(fixture.uri(server, "/firmware"), large).payloadAsText())
    }

    /** A class that gives a limit and no handler for it: a mistake that the client is told of. */
    @Test
    fun aResourceClassWithoutAHandlerForABodyInPiecesRefusesIt() = runTest {
        class Firmware : CoapResource("firmware") {
            override fun streamedBodyLimit(method: CoapCode): Long = 100_000
        }
        val fixture = StackFixture(this)
        val server = fixture.server { add(Firmware()) }
        val answer = fixture.client().put(fixture.uri(server, "/firmware"), large.asBodySource())
        assertEquals(CoapCode.METHOD_NOT_ALLOWED, answer.code)
    }

    @Test
    fun theLastHandlerOfAMethodCounts() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("a") {
                put { CoapResponse.content("whole") }
                putStreamed(maxSize = 100) { CoapResponse.content("streamed") }
            }
            resource("b") {
                putStreamed(maxSize = 100) { CoapResponse.content("streamed") }
                put { CoapResponse.content("whole") }
            }
            assertFailsWith<IllegalArgumentException> { onStreamed(CoapCode.GET, 100) { CoapResponse.changed() } }
            assertFailsWith<IllegalArgumentException> { putStreamed(0) { CoapResponse.changed() } }
        }
        val client = fixture.client()
        assertEquals("streamed", client.put(fixture.uri(server, "/a")).payloadAsText())
        assertEquals("whole", client.put(fixture.uri(server, "/b")).payloadAsText())
        assertEquals(CoapCode.METHOD_NOT_ALLOWED, client.get(fixture.uri(server, "/a")).code)
        val targets = client.discover(fixture.uri(server)).map { it.target }
        assertEquals(listOf("/a", "/b"), targets.filter { it.length == 2 })
    }

    @Test
    fun aLargeResponseFollowsAStreamedUpload() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("upload") {
                postStreamed(maxSize = 100_000) { body ->
                    val all = body.toList().joined()
                    CoapResponse.content(all.reversedArray().asBodySource(), byteArrayOf(7))
                }
            }
        }
        val answer = fixture.client().post(fixture.uri(server, "/upload"), large.asBodySource())
        assertContentEquals(large.reversedArray(), answer.payload)
    }

    @Test
    fun anUploadSurvivesALossyNetwork() = runTest {
        val body = Random(4).nextBytes(60_000)
        val fixture = StackFixture(this)
        val delay = 30.milliseconds
        fixture.network.conditions =
            LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = delay, jitter = delay)
        val log = Log()
        val server = fixture.logging(log)
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 512 })
        assertEquals(CoapCode.CHANGED, client.put(fixture.uri(server, "/upload"), body.asBodySource()).code)
        assertContentEquals(body, log.bodies.single())
        assertEquals(emptyList(), log.failures)
    }

    @Test
    fun overAConnectionAHandlerTakesLargerPieces() = runTest {
        val body = Random(2).nextBytes(200_000)
        val fixture = ReliableFixture(this)
        val pieces = mutableListOf<ByteArray>()
        fixture.server {
            resource("upload") {
                putStreamed(maxSize = 1_000_000) { incoming ->
                    incoming.collect { pieces += it }
                    CoapResponse.changed()
                }
            }
        }
        assertEquals(CoapCode.CHANGED, fixture.client().put(fixture.uri("/upload"), body.asBodySource()).code)
        assertContentEquals(body, pieces.joined())
        assertNotNull(pieces.find { it.size > 1024 }, "BERT blocks carry more than 1024 bytes each (RFC 8323 §6)")
    }
}
