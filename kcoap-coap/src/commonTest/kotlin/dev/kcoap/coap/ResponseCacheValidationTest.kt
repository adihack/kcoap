package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryTransport
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** RFC 7252 §5.6.2: how a client with a cache has a response that is no longer fresh validated, against scripted servers. */
class ResponseCacheValidationTest {
    private val v1 = byteArrayOf(1)
    private val v2 = byteArrayOf(2)

    private class Setup(val client: CoapClient, transport: InMemoryTransport) {
        val uri = transport.uri()

        /** The ETags of each request the server got, in order. */
        val asked = mutableListOf<List<Byte>>()

        suspend fun get(): CoapResponse = client.get(uri)

        suspend fun entries(): Int = checkNotNull(client.caching).store.sizes().entries

        suspend fun fills(): Int = checkNotNull(client.caching).store.sizes().fills
    }

    /** A client with a cache and a server that gives [answer] to the request of each index, null for silence. */
    private suspend fun TestScope.setup(answer: suspend (Int, CoapMessage) -> CoapResponse?): Setup {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val setup = Setup(fixture.client(CoapClientConfig { responseCache = ResponseCacheConfig() }), transport)
        fixture.scripted(transport) { request ->
            setup.asked += request.options.etags.map { it.single() }
            answer(setup.asked.size - 1, request)?.toMessage(request.token)
        }
        return setup
    }

    private fun content(body: String, etag: ByteArray, maxAge: Long) =
        CoapResponse.content(body).withOptions { etag(etag).maxAge(maxAge) }

    private fun valid(etag: ByteArray?, maxAge: Long? = null) = CoapResponse(
        CoapCode.VALID,
        OptionSet.build {
            etag?.let { etag(it) }
            maxAge?.let { maxAge(it) }
        },
    )

    @Test
    fun rfc7252Section5_9_1_3A203RefreshesTheStoredResponse() = runTest {
        val setup = setup { index, _ -> if (index == 0) content("body", v1, 10) else valid(v1, 20) }
        setup.get()
        delay(11.seconds)

        val refreshed = setup.get()

        assertEquals(CoapCode.CONTENT to "body", refreshed.code to refreshed.payloadAsText(), "the caller never sees the 2.03")
        assertEquals(20, refreshed.options.maxAge)
        assertEquals(ContentFormat.TEXT_PLAIN, refreshed.contentFormat)
        delay(20.seconds)
        assertEquals("body", setup.get().payloadAsText())
        assertEquals(listOf(emptyList(), listOf<Byte>(1)), setup.asked, "the second one validated, the third came from the cache")
        delay(1.seconds)
        setup.get()
        assertEquals(3, setup.asked.size)
    }

    @Test
    fun a203WithoutMaxAgeMeans60Seconds() = runTest {
        val setup = setup { index, _ -> if (index == 0) content("body", v1, 10) else valid(v1) }
        setup.get()
        delay(11.seconds)

        assertEquals(60, setup.get().options.maxAge, "the default, not the 10 seconds of before")
        delay(60.seconds)
        setup.get()
        assertEquals(2, setup.asked.size)
        delay(1.seconds)
        setup.get()
        assertEquals(3, setup.asked.size)
    }

    @Test
    fun another205Replaces() = runTest {
        val setup = setup { index, _ -> if (index == 0) content("old", v1, 10) else content("new", v2, 10) }
        setup.get()
        delay(11.seconds)

        assertEquals("new", setup.get().payloadAsText())
        assertEquals("new", setup.get().payloadAsText())
        delay(11.seconds)
        setup.get()
        assertEquals(listOf(emptyList(), listOf<Byte>(1), listOf<Byte>(2)), setup.asked)
        assertEquals(1, setup.entries())
    }

    @Test
    fun aForeign203IsAskedAgainOnce() = runTest {
        for (tag in listOf(v2, null)) {
            val setup = setup { index, _ ->
                when (index) {
                    0 -> content("old", v1, 10)
                    1 -> valid(tag)
                    else -> content("new", v2, 10)
                }
            }
            setup.get()
            delay(11.seconds)

            assertEquals("new", setup.get().payloadAsText())
            assertEquals(listOf(emptyList(), listOf<Byte>(1), emptyList()), setup.asked, "the second time without an ETag")
        }
    }

    @Test
    fun aServerThatAnswersEverythingWith203IsAskedTwice() = runTest {
        val setup = setup { index, _ -> if (index == 0) content("old", v1, 10) else valid(v2) }
        setup.get()
        delay(11.seconds)

        assertEquals(CoapCode.VALID, setup.get().code, "what it says to a request without an ETag is the answer")
        assertEquals(3, setup.asked.size)
        assertEquals(0, setup.fills())
    }

    @Test
    fun a203InTheMiddleOfADownloadStartsOver() = runTest {
        val old = ByteArray(100) { 1 }
        val setup = setup { index, request ->
            val block = request.options.block2 ?: BlockOption(0, false, 2)
            fun block(etag: ByteArray, body: ByteArray): CoapResponse {
                val slice = body.copyOfRange(block.offset.toInt(), minOf(body.size, block.offset.toInt() + 64))
                val more = block.offset + 64 < body.size
                return CoapResponse.content(slice).withOptions { etag(etag).maxAge(10).block2(BlockOption(block.number, more, 2)) }
            }
            when (index) {
                0, 1 -> block(v1, old)
                2 -> block(v2, ByteArray(100) { 2 })
                // Back at the first representation, whose ETag every request for a block names.
                else -> valid(v1, 10)
            }
        }
        setup.get()
        delay(11.seconds)

        assertContentEquals(old, setup.get().payload)
        assertEquals(5, setup.asked.size, "two blocks, a block of another one, the 2.03 to its second block and that to block 0")
        assertEquals(List(3) { listOf<Byte>(1) }, setup.asked.drop(2))
        assertContentEquals(old, setup.get().payload)
        assertEquals(5, setup.asked.size)
    }

    @Test
    fun aCancelledValidationKeepsTheEntry() = runTest {
        val silent = CompletableDeferred<Unit>()
        val setup = setup { index, _ ->
            when (index) {
                0 -> content("body", v1, 10)
                1 -> null.also { silent.complete(Unit) }
                else -> valid(v1, 10)
            }
        }
        setup.get()
        delay(11.seconds)
        val validation = async { setup.get() }
        silent.await()
        assertEquals(1, setup.fills())

        validation.cancelAndJoin()

        assertEquals(0, setup.fills())
        assertEquals("body", setup.get().payloadAsText())
        assertEquals(listOf<Byte>(1), setup.asked.last())
    }

    @Test
    fun a503KeepsTheEntryForLater() = runTest {
        val setup = setup { index, _ ->
            when (index) {
                0 -> content("body", v1, 10)
                1 -> CoapResponse(CoapCode.SERVICE_UNAVAILABLE)
                else -> valid(v1, 10)
            }
        }
        setup.get()
        delay(11.seconds)

        assertEquals(CoapCode.SERVICE_UNAVAILABLE, setup.get().code, "never an old response in place of what the server says")
        assertEquals("body", setup.get().payloadAsText())
        assertEquals(listOf(emptyList(), listOf<Byte>(1), listOf<Byte>(1)), setup.asked)
    }

    @Test
    fun aServerThatIsGoneIsNoReasonToServeAnOldResponse() = runTest {
        val setup = setup { index, _ -> if (index == 0) content("body", v1, 10) else null }
        setup.get()
        delay(10.seconds)
        assertEquals("body", setup.get().payloadAsText())
        delay(1.seconds)

        assertFailsWith<CoapException> { setup.get() }

        assertEquals(1, setup.entries(), "it can still be validated later")
        assertEquals(0, setup.fills())
    }

    @Test
    fun aResponseWithSeveralETagsIsNotNominated() = runTest {
        val setup = setup { _, _ -> content("body", v1, 10).withOptions { etag(v2) } }
        setup.get()
        delay(11.seconds)
        setup.get()

        assertEquals(listOf(emptyList<Byte>(), emptyList()), setup.asked, "RFC 7252 §5.10.6.1 allows a response one ETag")
    }
}
