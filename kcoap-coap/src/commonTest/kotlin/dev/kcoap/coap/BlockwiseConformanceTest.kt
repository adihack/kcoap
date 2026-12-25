package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.LinkConditions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** The rules of RFC 7959 that a peer may break or a client may leave out. */
class BlockwiseConformanceTest {
    private fun block(number: Long, more: Boolean, payload: ByteArray, exponent: Int = 2, etag: Byte = 1) = CoapMessage.build {
        code = CoapCode.CONTENT
        options {
            etag(byteArrayOf(etag))
            block2(BlockOption(number, more, exponent))
        }
        this.payload = payload
    }

    private fun StackFixture.requests(): List<CoapMessage> = traffic.mapNotNull { it.message }.filter { it.isRequest }

    private fun numbered(size: Int, block: Int = 64) = ByteArray(size) { ('0' + it / block).code.toByte() }

    // ---------------------------------------------------------------- blocks that do not fill their size

    /** The failure of a download whose first block is [head] and whose follow-ups are [next], and how many requests it took. */
    private suspend fun TestScope.broken(head: CoapMessage, next: (CoapMessage) -> CoapMessage): Int {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.network.conditions = LinkConditions(latency = 10.milliseconds)
        fixture.scripted(transport) { request -> if (request.options.block2 == null) head else next(request) }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val error = assertFailsWith<CoapException> { client.get(transport.uri()) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason, error.message)
        return fixture.requests().size
    }

    @Test
    fun rfc7959Section2_3ABlockWithMoreMustFillItsSize() = runTest {
        for (size in listOf(0, 10, 65)) {
            assertEquals(1, broken(block(0, true, ByteArray(size))) { block(1, false, ByteArray(1)) }, "a first block of $size bytes")
            val requests = broken(block(0, true, ByteArray(64))) { block(it.options.block2!!.number, true, ByteArray(size)) }
            assertEquals(2, requests, "a later block of $size bytes")
        }
    }

    @Test
    fun rfc8323Section6ABertBlockWithMoreIsAMultipleOf1024AndNotEmpty() = runTest {
        for (size in listOf(0, 1000)) {
            assertEquals(1, broken(block(0, true, ByteArray(size), exponent = 7)) { block(1, false, ByteArray(1)) }, "$size bytes")
        }
    }

    @Test
    fun rfc7959Section2_6ANotificationWithAnEmptyBlockEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { block(it.options.block2?.number ?: 0, true, ByteArray(0)).toBuilder().options { observe(1) }.build() }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val error = assertFailsWith<CoapException> { client.observe(transport.uri()).collect {} }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        assertTrue(fixture.requests().size <= 2, "the registration and its deregistration: ${fixture.requests()}")
    }

    @Test
    fun anEmptyLastBlockEndsTheBody() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { if (it.options.block2 == null) block(0, true, numbered(64)) else block(1, false, ByteArray(0)) }
        assertContentEquals(numbered(64), fixture.client().get(transport.uri()).payload)
    }

    // ---------------------------------------------------------------- random access

    @Test
    fun rfc7959Section2_4ABlockTheApplicationAsksForComesAloneWithItsOptions() = runTest {
        for (preferred in listOf(null, 32)) {
            val fixture = StackFixture(this)
            val body = numbered(300)
            val server = fixture.server { resource("r") { get { CoapResponse.content(body) } } }
            val client = fixture.client(CoapClientConfig { preferredBlockSize = preferred })

            val middle = client.get(fixture.uri(server, "/r")) { options { block2(BlockOption(2, false, 2)) } }
            assertContentEquals(ByteArray(64) { '2'.code.toByte() }, middle.payload)
            assertEquals(BlockOption(2, true, 2), middle.options.block2, "says which block it is")
            assertEquals(300L, middle.options.size2)
            assertEquals(1, fixture.requests().size)

            val last = client.get(fixture.uri(server, "/r")) { options { block2(BlockOption(4, false, 2)) } }
            assertContentEquals(ByteArray(44) { '4'.code.toByte() }, last.payload)
            assertEquals(BlockOption(4, false, 2), last.options.block2, "not to be taken for the whole body")

            val beyond = client.get(fixture.uri(server, "/r")) { options { block2(BlockOption(9, false, 2)) } }
            assertEquals(CoapCode.BAD_OPTION, beyond.code)
        }
    }

    @Test
    fun theApplicationsOwnBlock2OfNumber0SetsTheSizeOfTheWholeDownload() = runTest {
        val fixture = StackFixture(this)
        val body = numbered(300)
        val server = fixture.server { resource("r") { get { CoapResponse.content(body) } } }

        val response = fixture.client(CoapClientConfig { preferredBlockSize = 32 })
            .get(fixture.uri(server, "/r")) { options { block2(BlockOption(0, false, 3)) } }
        assertContentEquals(body, response.payload)
        assertTrue(fixture.requests().all { it.options.block2?.size == 128 }, "its size, not the configured one")
    }

    @Test
    fun rfc7959Section2_4ABodyThatStartsInTheMiddleFails() = runTest {
        for (more in listOf(true, false)) {
            val requests = broken(block(1, more, ByteArray(64))) { block(it.options.block2!!.number, false, ByteArray(10)) }
            assertEquals(1, requests, "M=$more")
        }
    }

    // ---------------------------------------------------------------- If-None-Match

    /** A resource that a PUT with If-None-Match creates only once. */
    private class Store(var stored: ByteArray? = null) {
        val preconditions = mutableListOf<Boolean>()
    }

    private suspend fun StackFixture.storeServer(store: Store) = server(CoapServerConfig(maxBlockSize = 64)) {
        resource("store") {
            recognize(CoapOptions.IF_NONE_MATCH.number)
            put {
                store.preconditions += options.ifNoneMatch
                if (options.ifNoneMatch && store.stored != null) {
                    CoapResponse(CoapCode.PRECONDITION_FAILED)
                } else {
                    store.stored = payload
                    CoapResponse.created()
                }
            }
        }
    }

    @Test
    fun rfc7959Section2_10IfNoneMatchGoesOnTheFirstBlockOnly() = runTest {
        val fixture = StackFixture(this)
        val store = Store()
        val server = fixture.storeServer(store)
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })
        val body = numbered(200)

        val created = client.put(fixture.uri(server, "/store"), body) { options { ifNoneMatch() } }

        assertEquals(CoapCode.CREATED, created.code)
        assertContentEquals(body, store.stored)
        assertEquals(listOf(true, false, false, false), fixture.requests().map { it.options.ifNoneMatch })
        val again = client.put(fixture.uri(server, "/store"), ByteArray(200)) { options { ifNoneMatch() } }
        assertEquals(CoapCode.PRECONDITION_FAILED, again.code, "the precondition of the first block holds for the body")
        assertContentEquals(body, store.stored, "nothing was written")
        assertEquals(listOf(true, true), store.preconditions)
    }

    @Test
    fun rfc7959Section2_10AServerTakesLaterBlocksWithAndWithoutIfNoneMatch() = runTest {
        val fixture = StackFixture(this)
        val store = Store()
        val server = fixture.storeServer(store)
        val raw = RawClient.of(fixture, server)
        suspend fun put(number: Long, more: Boolean, precondition: Boolean) = raw.ask(CoapCode.PUT, "store", ByteArray(64)) {
            block1(BlockOption(number, more, 2))
            if (precondition) ifNoneMatch()
        }.code

        assertEquals(CoapCode.CONTINUE, put(0, true, precondition = true))
        assertEquals(CoapCode.CREATED, put(1, false, precondition = false), "a client that follows RFC 7959")
        assertEquals(CoapCode.CONTINUE, put(0, true, precondition = true))
        assertEquals(CoapCode.PRECONDITION_FAILED, put(1, false, precondition = true), "one that repeats it, as kcoap 0.1.0")
        assertEquals(CoapCode.CONTINUE, put(0, true, precondition = false))
        assertEquals(CoapCode.CREATED, put(1, false, precondition = true), "only the first block's counts")
        assertEquals(listOf(true, true, false), store.preconditions)
    }

    // ---------------------------------------------------------------- No-Response

    @Test
    fun rfc7967AnUploadWithNoResponseArrivesWhole() = runTest {
        for (value in listOf(2, 8, 16, 26)) {
            val fixture = StackFixture(this)
            var stored: ByteArray? = null
            val server = fixture.server(CoapServerConfig(maxBlockSize = 64)) {
                resource("r") {
                    post {
                        stored = payload
                        CoapResponse.changed()
                    }
                }
            }
            val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds; preferredBlockSize = 64 })
            val body = numbered(300)

            val outcome = runCatching { client.post(fixture.uri(server, "/r"), body) { options { noResponse(value) } } }

            assertContentEquals(body, stored, "No-Response $value")
            if (value and 2 != 0) {
                assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, (outcome.exceptionOrNull() as? CoapException)?.reason, "$value: $outcome")
            } else {
                assertEquals(CoapCode.CHANGED, outcome.getOrThrow().code)
            }
            assertEquals(0, client.endpoint.exchangeCount())
        }
    }

    @Test
    fun rfc7967TheAnswerToABlockThatMoreFollowIsNeverSuppressed() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(maxRequestBodySize = 200)) { resource("r") { post { CoapResponse.changed() } } }
        val raw = RawClient.of(fixture, server)
        suspend fun post(number: Long, more: Boolean, size1: Long? = null) = raw.ask(CoapCode.POST, "r", ByteArray(64)) {
            block1(BlockOption(number, more, 2))
            size1?.let { size1(it) }
            noResponse(26)
        }

        assertEquals(CoapCode.CONTINUE, post(0, true).code, "a client that sends No-Response on every block goes on")
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, post(0, true, size1 = 300).code, "and learns that it cannot")
        assertEquals(CoapCode.CONTINUE, post(0, true).code)
        assertEquals(CoapMessageType.ACK, post(1, false).type)
        assertNull(fixture.traffic.last().message?.code?.takeIf { it != CoapCode.EMPTY }, "the last block's answer is suppressed")
    }

    /** A client that leaves out the Request-Tag it needs may have a late block of an older upload in this one. */
    @Test
    fun rfc9175Section3_5_1ABlockRepeatedWithOtherBytesEndsTheUpload() = runTest {
        val fixture = StackFixture(this)
        val stored = mutableListOf<String>()
        val server = fixture.server {
            resource("r") {
                put {
                    stored += payloadAsText()
                    CoapResponse.changed()
                }
            }
        }
        val raw = RawClient.of(fixture, server)
        suspend fun put(number: Long, letter: Char, size: Int = 64, more: Boolean = true): CoapCode {
            val block = ByteArray(size) { letter.code.toByte() }
            return raw.ask(CoapCode.PUT, "r", block) { block1(BlockOption(number, more, 2)) }.code
        }

        put(0, 'b')
        assertEquals(CoapCode.CONTINUE, put(1, 'a'), "the late one: nothing is wrong with it so far")
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, put(1, 'b'))
        val last = put(2, 'b', size = 5, more = false)
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, last, "nothing is left to complete")
        assertEquals(emptyList(), stored)

        put(0, 'b')
        put(1, 'b')
        assertEquals(CoapCode.CONTINUE, put(1, 'b'), "the same block again, after its answer was lost")
        assertEquals(CoapCode.CHANGED, put(2, 'b', size = 5, more = false))
        assertEquals(listOf("b".repeat(133)), stored)
    }

    // ---------------------------------------------------------------- errors in answer to a later block

    @Test
    fun rfc7959Section2_4AnErrorInAnswerToALaterBlockStaysThatError() = runTest {
        val fixture = StackFixture(this)
        var answer = CoapResponse(CoapCode.NOT_FOUND)
        val server = fixture.server { resource("r") { get { answer } } }
        val raw = RawClient.of(fixture, server)
        suspend fun third() = raw.ask(CoapCode.GET, "r") { block2(BlockOption(3, false, 2)) }

        assertEquals(CoapCode.NOT_FOUND, third().code)
        answer = CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE, "soon").withOptions { maxAge(7) }
        val unavailable = third()
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, unavailable.code)
        assertEquals(7L, unavailable.options.maxAge)
        assertEquals("soon", unavailable.payloadAsText())
        assertNull(unavailable.options.block2, "it is no block of the body")
        answer = CoapResponse(CoapCode.VALID, OptionSet.build { etag(byteArrayOf(1)) })
        assertEquals(CoapCode.VALID, third().code)
        answer = CoapResponse.error(CoapCode.NOT_FOUND, "x".repeat(100))
        val long = third()
        assertEquals(CoapCode.NOT_FOUND, long.code)
        assertEquals(BlockOption(0, true, 2), long.options.block2, "one larger than the block starts at its beginning")
        val rest = raw.ask(CoapCode.GET, "r") { block2(BlockOption(1, false, 2)) }
        assertEquals(CoapCode.NOT_FOUND to 36, rest.code to rest.payloadSize)
        answer = CoapResponse.content("short")
        assertEquals(CoapCode.BAD_OPTION, third().code, "a representation too short for the block")
    }

    @Test
    fun rfc8516AnErrorToALaterBlockIsTheResponseAndIsNotAskedForAgain() = runTest {
        for (error in listOf(CoapCode.TOO_MANY_REQUESTS, CoapCode.SERVICE_UNAVAILABLE)) {
            val fixture = StackFixture(this)
            val transport = fixture.transport()
            fixture.scripted(transport) { request ->
                if (request.options.block2 == null) {
                    block(0, true, ByteArray(64))
                } else {
                    CoapMessage.build {
                        code = error
                        options { maxAge(7) }
                        payload = "later".encodeToByteArray()
                    }
                }
            }

            val response = fixture.client().get(transport.uri())
            assertEquals(error to 7L, response.code to response.options.maxAge)
            assertEquals("later", response.payloadAsText())
            assertEquals(2, fixture.requests().size, "Max-Age says when to ask again")
        }
    }

    @Test
    fun rfc7959Section2_4AnErrorInBlocksComesWhole() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fun gone(number: Long) = block(number, number == 0L, numbered(128).copyOfRange(64 * number.toInt(), 64 * number.toInt() + 64), etag = 2)
            .toBuilder().apply { code = CoapCode.NOT_FOUND }.build()
        var isGone = false
        fixture.scripted(transport) { request ->
            val number = request.options.block2?.number ?: 0
            // The first request for block 1 finds the resource gone, and gets the start of the error.
            if (number > 0 && !isGone) gone(0).also { isGone = true } else if (isGone) gone(number) else block(0, true, ByteArray(64))
        }

        val response = fixture.client().get(transport.uri())
        assertEquals(CoapCode.NOT_FOUND, response.code)
        assertContentEquals(numbered(128), response.payload, "not only its first block")
        assertNull(response.options.block2)
    }

    @Test
    fun aLaterBlockThatIsAlwaysRefusedFailsTheDownloadAndSaysWhy() = runTest {
        val cases = listOf(
            Triple(CoapCode.GET, CoapCode.BAD_OPTION, 6),
            Triple(CoapCode.POST, CoapCode.BAD_OPTION, 2),
            Triple(CoapCode.POST, CoapCode.SERVICE_UNAVAILABLE, 2),
        )
        for ((method, refusal, count) in cases) {
            val fixture = StackFixture(this)
            val transport = fixture.transport()
            fixture.scripted(transport) { request ->
                if ((request.options.block2?.number ?: 0) == 0L) block(0, true, ByteArray(64)) else CoapMessage.build { code = refusal }
            }

            val error = assertFailsWith<CoapException> {
                fixture.client().request(CoapRequest.Builder(method, CoapUri.parse(transport.uri())).build())
            }
            assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
            assertTrue("$refusal" in error.message.orEmpty(), "${error.message}")
            assertEquals(count, fixture.requests().size, "$method: only a safe method starts over, and not for ever")
        }
    }
}
