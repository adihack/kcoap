package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.TransmissionParameters
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** RFC 8132 §2: the body of a FETCH says what is asked for, so requests that differ only in it are different ones. */
class FetchBodyTest {
    /** Answers a FETCH with [size] copies of its body's first letter; every answer has the same ETag. */
    private class Query(private val size: Int) : ObservableResource("query") {
        val queries = mutableListOf<String>()
        var version = 1

        override suspend fun handleFetch(context: RequestContext): CoapResponse {
            val query = context.payloadAsText()
            queries += query
            val letter = query.firstOrNull()?.code?.toByte() ?: '?'.code.toByte()
            return CoapResponse.content(ByteArray(size) { letter }).withOptions { etag(byteArrayOf(version.toByte())) }
        }

        fun change() {
            version++
            notifyObservers()
        }
    }

    private fun request(uri: String, query: String) = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse(uri))
        .payload(query).contentFormat(ContentFormat.TEXT_PLAIN).build()

    private fun letters(response: CoapResponse): Set<Char> = response.payload.map { it.toInt().toChar() }.toSet()

    @Test
    fun rfc8132Section2ObservationsOfTwoQueriesGetTheirOwnValues() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(10)
        val server = fixture.server { add(resource) }
        val client = fixture.client()
        val received = List(3) { mutableListOf<CoapResponse>() }
        val jobs = listOf("a", "b", "a").mapIndexed { index, query ->
            launch { client.observe(request(fixture.uri(server, "/query"), query)).collect { received[index] += it } }
        }
        delay(1.seconds)
        assertEquals(2, resource.observerCount, "one registration for each query, shared by equal ones")
        resource.change()
        delay(1.seconds)

        assertEquals(listOf(setOf('a'), setOf('a')), received[0].map(::letters))
        assertEquals(listOf(setOf('b'), setOf('b')), received[1].map(::letters))
        assertEquals(listOf(setOf('a'), setOf('a')), received[2].map(::letters))
        jobs.forEach { it.cancel() }
        delay(1.seconds)
        assertEquals(0, resource.observerCount)
        assertEquals(0, client.observationCount())
    }

    @Test
    fun rfc8132Section2InterleavedDownloadsOfTwoQueriesDoNotMix() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(1000)
        val server = fixture.server(maxDatagramSize = 128) { add(resource) }
        val client = fixture.client(endpointConfig = fixture.endpointConfig(parameters = TransmissionParameters(nstart = 4)))
        fixture.network.conditions = dev.kcoap.testkit.LinkConditions(latency = 0.1.seconds)

        val answers = listOf("a", "b").map { query -> async { client.request(request(fixture.uri(server, "/query"), query)) } }.awaitAll()

        assertEquals(listOf(1000 to setOf('a'), 1000 to setOf('b')), answers.map { it.payloadSize to letters(it) })
        assertEquals(listOf("a", "b"), resource.queries, "each ran once: every later block came from its own representation")
    }

    @Test
    fun rfc7959Section2_7AFetchUploadedInBlocksIsContinuedWithoutItsBody() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(1000)
        val server = fixture.server(CoapServerConfig(maxBlockSize = 64)) { add(resource) }
        val client = fixture.client(
            CoapClientConfig { preferredBlockSize = 64 },
            fixture.endpointConfig(parameters = TransmissionParameters(nstart = 4)),
        )
        fixture.network.conditions = dev.kcoap.testkit.LinkConditions(latency = 0.1.seconds)

        val answers = listOf("a", "b").map { query ->
            async { client.request(request(fixture.uri(server, "/query"), query.repeat(200))) }
        }.awaitAll()

        assertEquals(listOf(1000 to setOf('a'), 1000 to setOf('b')), answers.map { it.payloadSize to letters(it) })
        assertEquals(setOf(200), resource.queries.map { it.length }.toSet())
        assertEquals(2, resource.queries.size, "the handler never ran with an empty body for a later block")
    }

    @Test
    fun aFollowUpThatLeavesOutTheBodyContinuesTheOnlyRepresentationItFits() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(100)
        val server = fixture.server(CoapServerConfig(maxBlockSize = 64)) { add(resource) }
        val raw = RawClient.of(fixture, server)
        suspend fun block(number: Long, query: String) = raw.ask(CoapCode.FETCH, "query", query.encodeToByteArray()) {
            formatFor(CoapCode.FETCH)
            block2(BlockOption(number, false, 2))
        }

        assertContentEquals(ByteArray(64) { 'a'.code.toByte() }, block(0, "a").payload)
        assertContentEquals(ByteArray(36) { 'a'.code.toByte() }, block(1, "").payload, "as with kcoap 0.1.0")
        assertEquals(listOf("a"), resource.queries)
        block(0, "b")
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, block(1, "").code, "with two it fits none for sure")
        assertEquals(CoapCode.CONTENT, block(1, "b").code, "and one with its body needs no guess")
        assertEquals(listOf("a", "b"), resource.queries, "the handler never answers a query nobody asked")
    }

    @Test
    fun aFollowUpWithoutItsBodyIsRefusedWhenItsRepresentationIsGone() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(100)
        val config = CoapServerConfig(maxBlockSize = 64, amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
        val server = fixture.server(config) { add(resource) }
        val raw = RawClient.of(fixture, server)
        suspend fun ask(query: String, block: OptionSet.Builder.() -> Unit) =
            raw.ask(CoapCode.FETCH, "query", query.encodeToByteArray()) {
                formatFor(CoapCode.FETCH)
                block()
            }

        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, ask("") { block2(BlockOption(1, false, 2)) }.code)
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, ask("") { qBlock2(BlockOption(1, false, 2)) }.code)
        assertEquals(emptyList(), resource.queries)
        val later = ask("a") { block2(BlockOption(1, false, 2)) }
        assertContentEquals(ByteArray(36) { 'a'.code.toByte() }, later.payload, "one that repeats its body says what to run")
    }

    @Test
    fun rfc7959Section2_7AnUploadedFetchDoesNotStartOverWithoutItsBody() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { request ->
            val part = request.options.block1
            val number = request.options.block2?.number ?: 0
            CoapMessage.build {
                code = if (part?.more == true) CoapCode.CONTINUE else CoapCode.CONTENT
                options {
                    part?.let { block1(it) }
                    if (part?.more != true) {
                        // Another representation with every block.
                        etag(byteArrayOf(number.toByte()))
                        block2(BlockOption(number, true, 2))
                    }
                }
                if (part?.more != true) payload = ByteArray(64)
            }
        }
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })

        val error = assertFailsWith<CoapException> { client.request(request(transport.uri(), "a".repeat(200))) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        val requests = fixture.traffic.mapNotNull { it.message }.filter { it.isRequest }
        assertEquals(5, requests.size, "four blocks up and one down: a FETCH without its body asks for something else")
    }

    @Test
    fun rfc9175Section3_3AFollowUpThatKeepsTheRequestTagContinuesItsOwnRepresentation() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(100)
        val server = fixture.server(CoapServerConfig(maxBlockSize = 64)) { add(resource) }
        val raw = RawClient.of(fixture, server)
        suspend fun block(number: Long, query: String, tag: Int) = raw.ask(CoapCode.FETCH, "query", query.encodeToByteArray()) {
            formatFor(CoapCode.FETCH)
            block2(BlockOption(number, false, 2))
            requestTag(byteArrayOf(tag.toByte()))
        }

        block(0, "a", tag = 1)
        block(0, "b", tag = 2)

        // As libcoap asks for later blocks: the options of the first request, but not its body.
        assertContentEquals(ByteArray(36) { 'a'.code.toByte() }, block(1, "", tag = 1).payload)
        assertContentEquals(ByteArray(36) { 'b'.code.toByte() }, block(1, "", tag = 2).payload)
        assertEquals(listOf("a", "b"), resource.queries)
    }

    @Test
    fun rfc9177Section4_4AQBlock2FollowUpThatKeepsTheRequestTagContinuesItsOwnBody() = runTest {
        val fixture = StackFixture(this)
        val resource = Query(100)
        val config = CoapServerConfig(maxBlockSize = 64, amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
        val server = fixture.server(config) { add(resource) }
        val peer = QBlockPeer.of(fixture, server)
        suspend fun ask(query: String, tag: Int, block: BlockOption): List<CoapMessage> {
            peer.send(
                CoapMessage.request(CoapCode.FETCH) {
                    type = CoapMessageType.NON
                    token = peer.token()
                    payload = query.encodeToByteArray()
                    options {
                        uriPath("query")
                        formatFor(CoapCode.FETCH)
                        qBlock2(block)
                        requestTag(byteArrayOf(tag.toByte()))
                    }
                },
            )
            return peer.drain()
        }

        for ((tag, query) in listOf("a", "b").withIndex()) assertEquals(2, ask(query, tag, BlockOption(0, true, 2)).size)

        for ((tag, query) in listOf("a", "b").withIndex()) {
            val missing = ask("", tag, BlockOption(1, false, 2)).single()
            assertEquals(CoapCode.CONTENT to 1L, missing.code to missing.options.qBlock2?.number)
            assertContentEquals(ByteArray(36) { query[0].code.toByte() }, missing.payload)
        }
        assertEquals(listOf("a", "b"), resource.queries)
    }
}
