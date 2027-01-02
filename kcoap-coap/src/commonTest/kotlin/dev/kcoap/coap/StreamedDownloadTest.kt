package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.client.StreamedResponse
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.LinkConditions
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.retryWhen
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** Responses whose body the client takes in pieces, and those whose body the server reads in pieces (ADR 0032). */
class StreamedDownloadTest {
    private val large = Random(9).nextBytes(3000)
    private val version = byteArrayOf(1, 2)

    private fun StackFixture.requests(): List<CoapMessage> = traffic.mapNotNull { it.message }.filter { it.isRequest }

    private fun List<ByteArray>.joined(): ByteArray = fold(ByteArray(0)) { all, piece -> all + piece }

    private suspend fun StackFixture.serverOf(body: ByteArray): CoapServer = server {
        resource("large") { get { CoapResponse.content(body, ContentFormat.OCTET_STREAM) } }
    }

    // ---------------------------------------------------------------- the client takes a body in pieces

    @Test
    fun aBodyLargerThanTheClientHoldsComesBlockByBlock() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)
        val client = fixture.client(CoapClientConfig { maxResponseBodySize = 100 })

        val pieces = client.download(fixture.uri(server, "/large")) { response ->
            assertTrue(response.isSuccess)
            assertEquals(CoapCode.CONTENT, response.code)
            assertEquals(ContentFormat.OCTET_STREAM, response.contentFormat)
            assertEquals(3000L, response.size)
            assertNull(response.options.block2, "what describes a block is not the application's")
            assertNull(response.options.size2)
            assertTrue(response.toString().endsWith(", a body of 3000 bytes"), "no byte of it: $response")
            response.body.toList()
        }

        assertEquals(listOf(1024, 1024, 952), pieces.map { it.size })
        assertContentEquals(large, pieces.joined())
    }

    @Test
    fun theNextBlockIsAskedForWhenTheLastPieceIsDoneWith() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)
        val asked = mutableListOf<Int>()

        fixture.client().download(fixture.uri(server, "/large")) { response ->
            response.body.collect {
                delay(1.minutes)
                asked += fixture.requests().size
            }
        }

        assertEquals(listOf(1, 2, 3), asked)
    }

    @Test
    fun aDownloadEndsWithItsBlockAlsoInTheMiddle() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)
        var kept: StreamedResponse? = null

        val first = fixture.client().download(fixture.uri(server, "/large")) { response ->
            kept = response
            response.body.first()
        }

        assertContentEquals(large.copyOf(1024), first)
        assertEquals(1, fixture.requests().size)
        assertFailsWith<IllegalStateException> { kept?.body?.collect { } }
    }

    /** What was taken does not come again. */
    @Test
    fun aBodyCollectedAgainGoesOnWhereItStopped() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)

        fixture.client().download(fixture.uri(server, "/large")) { response ->
            val first = response.body.first()
            val rest = response.body.toList().joined()
            assertContentEquals(large, first + rest)
            assertEquals(emptyList(), response.body.toList(), "nothing is left")
        }
    }

    @Test
    fun aDownloadGoesOnWhenTheServerIsBackInReach() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)
        var failures = 0

        val body = fixture.client().download(fixture.uri(server, "/large")) { response ->
            val first = response.body.first()
            fixture.network.conditions = LinkConditions(lossRate = 1.0)
            launch {
                delay(3.minutes)
                fixture.network.conditions = LinkConditions.Perfect
            }
            val rest = response.body.retryWhen { cause, _ ->
                failures++
                (cause as CoapException).reason == CoapException.Reason.TRANSMISSION_TIMEOUT
            }
            first + rest.toList().joined()
        }

        assertContentEquals(large, body)
        assertTrue(failures > 0)
    }

    @Test
    fun anErrorAndASmallBodyComeInOnePiece() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("none") { get { CoapResponse.error(CoapCode.NOT_FOUND, "no such file") } }
            resource("small") { get { CoapResponse.content("abc") } }
            resource("empty") { get { CoapResponse.content("") } }
        }
        val client = fixture.client()

        client.download(fixture.uri(server, "/none")) { response ->
            assertFalse(response.isSuccess)
            val whole = response.toResponse()
            assertEquals(CoapCode.NOT_FOUND, whole.code)
            assertEquals("no such file", whole.payloadAsText())
        }
        client.download(fixture.uri(server, "/small")) { response ->
            assertEquals(3L, response.size)
            assertEquals(listOf("abc"), response.body.toList().map { it.decodeToString() })
        }
        client.download(fixture.uri(server, "/empty")) { assertEquals(emptyList(), it.body.toList()) }
    }

    @Test
    fun onlyAsMuchIsHeldAsTheClientHolds() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serverOf(large)
        val small = fixture.client(CoapClientConfig { maxResponseBodySize = 2999 })
        small.download(fixture.uri(server, "/large")) { response ->
            val failure = assertFailsWith<CoapException> { response.toResponse() }
            assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
        }
        val enough = fixture.client(CoapClientConfig { maxResponseBodySize = 3000 })
        enough.download(fixture.uri(server, "/large")) { response ->
            assertContentEquals(large, response.toResponse().payload)
        }
    }

    /** The pieces of the old one are with the application, so nothing can start over behind its back. */
    @Test
    fun aBodyThatChangesMeanwhileFailsTheDownload() = runTest {
        val fixture = StackFixture(this)
        var runs = 0
        val server = fixture.server(CoapServerConfig(maxConcurrentTransfers = 1)) {
            resource("changing") { get { CoapResponse.content(Random(++runs).nextBytes(3000)) } }
        }
        val uri = fixture.uri(server, "/changing")
        val other = fixture.client()

        fixture.client().download(uri) { response ->
            response.body.first()
            // Takes the only place the server has for a body, so that the handler runs again for the next block.
            other.get(uri)
            val failure = assertFailsWith<CoapException> { response.body.collect { } }
            assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
            assertTrue("changed" in failure.message.orEmpty(), failure.message)
        }
    }

    @Test
    fun aBlockThatIsRefusedFailsTheDownload() = runTest {
        val fixture = StackFixture(this)
        var isGone = false
        val server = fixture.server(CoapServerConfig(maxConcurrentTransfers = 1)) {
            resource("file") { get { if (isGone) CoapResponse(CoapCode.NOT_FOUND) else CoapResponse.content(large) } }
            resource("other") { get { CoapResponse.content(large) } }
        }

        fixture.client().download(fixture.uri(server, "/file")) { response ->
            response.body.first()
            isGone = true
            fixture.client().get(fixture.uri(server, "/other"))
            val failure = assertFailsWith<CoapException> { response.body.collect { } }
            assertTrue("4.04" in failure.message.orEmpty(), failure.message)
        }
    }

    @Test
    fun aFetchDownloadsToo() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("search") { fetch { CoapResponse.content(large + payload) } } }
        val query = "query".encodeToByteArray()
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse(fixture.uri(server, "/search"))).apply {
            payload = query
            contentFormat(ContentFormat.TEXT_PLAIN)
        }.build()

        assertContentEquals(large + query, fixture.client().download(request) { it.body.toList().joined() })
    }

    @Test
    fun onlyWhatReadsIsADownload() = runTest {
        val client = StackFixture(this).client()
        val post = CoapRequest(CoapCode.POST, CoapUri.parse("coap://10.0.0.1/a"))
        assertFailsWith<IllegalArgumentException> { client.download(post) { } }
    }

    @Test
    fun aDownloadGoesPastTheCache() = runTest {
        val fixture = StackFixture(this)
        var runs = 0
        val server = fixture.server { resource("counted") { get { CoapResponse.content("run ${++runs}") } } }
        val client = fixture.client(CoapClientConfig { responseCache = ResponseCacheConfig() })
        val uri = fixture.uri(server, "/counted")

        assertEquals("run 1", client.get(uri).payloadAsText())
        assertEquals("run 2", client.download(uri) { it.toResponse().payloadAsText() })
        assertEquals("run 1", client.get(uri).payloadAsText())
    }

    // ---------------------------------------------------------------- the server reads a body in pieces

    /** Counts what is read of [bytes]. */
    private class Reads(private val bytes: ByteArray) : BodySource {
        val lengths = mutableListOf<Int>()
        override val size: Long get() = bytes.size.toLong()
        override suspend fun read(offset: Long, length: Int): ByteArray {
            lengths += length
            return bytes.asBodySource().read(offset, length)
        }
    }

    @Test
    fun aServerReadsABlockWhenItSendsIt() = runTest {
        val fixture = StackFixture(this)
        val source = Reads(large)
        val server = fixture.server {
            resource("firmware") { get { CoapResponse.content(source, version, ContentFormat.OCTET_STREAM) } }
        }

        val response = fixture.client().get(fixture.uri(server, "/firmware"))

        assertContentEquals(large, response.payload)
        assertContentEquals(version, response.options.etags.single())
        assertEquals(listOf(1024, 1024, 952), source.lengths)
    }

    @Test
    fun oneSourceServesManyClientsAtOnce() = runTest {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 20.milliseconds)
        val source = large.asBodySource()
        // Fewer places than clients: each loses its own again and again, and goes on with the same ETag.
        val server = fixture.server(CoapServerConfig(maxConcurrentTransfers = 3)) {
            resource("firmware") { get { CoapResponse.content(source, version) } }
        }
        val uri = fixture.uri(server, "/firmware")

        val bodies = List(10) { async { fixture.client().download(uri) { it.body.toList().joined() } } }.awaitAll()

        bodies.forEach { assertContentEquals(large, it) }
    }

    @Test
    fun aClientThatHasTheBodyGetsNoneOfIt() = runTest {
        val fixture = StackFixture(this)
        val source = Reads(large)
        val server = fixture.server { resource("firmware") { get { CoapResponse.content(source, version) } } }

        val response = fixture.client().get(fixture.uri(server, "/firmware")) { options { etag(version) } }

        assertEquals(CoapCode.VALID, response.code)
        assertEquals(emptyList(), source.lengths)
    }

    @Test
    fun aSmallSourceIsReadAtOnce() = runTest {
        val fixture = StackFixture(this)
        val source = Reads(byteArrayOf(1, 2, 3))
        val server = fixture.server { resource("small") { get { CoapResponse.content(source, version) } } }

        val response = fixture.client().get(fixture.uri(server, "/small"))

        assertContentEquals(byteArrayOf(1, 2, 3), response.payload)
        assertNull(response.options.block2)
        assertEquals(listOf(3), source.lengths)
    }

    /** Block numbers have 20 bits (RFC 7959 §2.2). */
    @Test
    fun aBodyWithTooManyBlocksFailsAtOnce() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            val large = BodySource(BodySource.MAX_SIZE) { _, length -> ByteArray(length) }
            resource("large") { get { CoapResponse.content(large, version) } }
        }
        for ((blockSize, code) in listOf(512 to CoapCode.INTERNAL_SERVER_ERROR, 1024 to CoapCode.CONTENT)) {
            val client = fixture.client(CoapClientConfig { preferredBlockSize = blockSize })
            assertEquals(code, client.download(fixture.uri(server, "/large")) { it.code }, "blocks of $blockSize bytes")
        }
    }

    @Test
    fun aSourceThatFailsIsAnInternalError() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("broken") {
                get { CoapResponse.content(BodySource(5000) { _, _ -> error("bad sector") }, version) }
            }
            resource("short") { get { CoapResponse.content(BodySource(5000) { _, _ -> ByteArray(1) }, version) } }
            resource("small") { get { CoapResponse.content(BodySource(5) { _, _ -> ByteArray(1) }, version) } }
        }
        for (path in listOf("/broken", "/short", "/small")) {
            val response = fixture.client().get(fixture.uri(server, path))
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, response.code, path)
            assertEquals(0, response.payloadSize, "nothing of the failure is for the client")
        }
    }

    @Test
    fun overAConnectionBothSidesTakeLargerPieces() = runTest {
        val body = Random(2).nextBytes(200_000)
        val fixture = ReliableFixture(this)
        val source = Reads(body)
        fixture.server { resource("firmware") { get { CoapResponse.content(source, version) } } }

        val pieces = fixture.client().download(fixture.uri("/firmware")) { it.body.toList() }

        assertContentEquals(body, pieces.joined())
        assertEquals(source.lengths, pieces.map { it.size })
        // RFC 8323 §6: a BERT block carries more than 1024 bytes.
        assertTrue(pieces.size < 200, "${pieces.size} pieces")
    }

    @Test
    fun aNotificationCanHaveASource() = runTest {
        val fixture = StackFixture(this)
        var state = 0
        val server = fixture.server {
            resource("state") {
                observable()
                get { CoapResponse.content(Random(state).nextBytes(2500).asBodySource(), byteArrayOf(state.toByte())) }
            }
        }
        val seen = mutableListOf<ByteArray>()
        val job = launch { fixture.client().observe(fixture.uri(server, "/state")).collect { seen += it.payload } }
        delay(1.minutes)
        state = 1
        (server.root.child("state") as dev.kcoap.coap.server.ObservableResource).notifyObservers()
        delay(1.minutes)
        job.cancel()

        assertEquals(2, seen.size)
        assertContentEquals(Random(0).nextBytes(2500), seen[0])
        assertContentEquals(Random(1).nextBytes(2500), seen[1])
    }
}
