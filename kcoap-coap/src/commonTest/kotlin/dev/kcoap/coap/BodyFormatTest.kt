package dev.kcoap.coap

import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * RFC 8132 §2.3.1: "A FETCH request MUST include a Content-Format option (see Section 5.10.3 of [RFC7252]) to specify
 * the media type and content coding of the request body." §3 for PATCH and iPATCH: "The set of changes is represented
 * in a format identified by a media type." For all three "The server can determine if the payload is supported by
 * checking the CoAP Content-Format specified with the request" (§2.2, §3.4), and answers 4.15 when it is not.
 */
class BodyFormatTest {
    private val methods = listOf(CoapCode.FETCH, CoapCode.PATCH, CoapCode.IPATCH)

    /** Notes what its handlers were given. */
    private class Store : ObservableResource("r") {
        val handled = mutableListOf<String>()

        private fun note(context: RequestContext): CoapResponse {
            handled += "${context.method} ${context.payloadSize}"
            return CoapResponse.content(ByteArray(100))
        }

        override suspend fun handlePost(context: RequestContext) = note(context)
        override suspend fun handlePut(context: RequestContext) = note(context)
        override suspend fun handleFetch(context: RequestContext) = note(context)
        override suspend fun handlePatch(context: RequestContext) = note(context)
        override suspend fun handleIPatch(context: RequestContext) = note(context)
    }

    private val store = Store()

    private suspend fun TestScope.client(config: CoapServerConfig = CoapServerConfig(maxBlockSize = 64)): RawClient {
        val fixture = StackFixture(this)
        return RawClient.of(fixture, fixture.server(config) { add(store) })
    }

    private suspend fun RawClient.askForAnything(
        method: CoapCode,
        size: Int,
        options: OptionSet.Builder.() -> Unit = {},
    ): CoapMessage = ask(method, "r", ByteArray(size) { 1 }, options)

    private fun assertRefused(response: CoapMessage, what: String) {
        assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, response.code, what)
        assertEquals("${what.substringBefore(',')} body without Content-Format", response.payloadAsText())
    }

    @Test
    fun rfc8132Section2_3_1ABodyWithoutContentFormatIsRefused() = runTest {
        val client = client()
        for (method in methods) {
            val name = checkNotNull(method.description)
            assertRefused(client.askForAnything(method, 10), "$name, bare")
            assertRefused(client.askForAnything(method, 10) { observe(0) }, "$name, with Observe")
            // RFC 7252 §5.4.3: ignored for its length, so the server knows as little as without it.
            assertRefused(
                client.askForAnything(method, 10) { add(CoapOption(CoapOptions.CONTENT_FORMAT.number, ByteArray(3))) },
                "$name, of a length no Content-Format has",
            )
        }
        assertEquals(emptyList(), store.handled)
        assertEquals(0, store.observerCount)
    }

    @Test
    fun rfc8132Section2_3_1TheFirstBlockOfSuchABodyIsRefusedAlready() = runTest {
        val qBlock = QBlockServerConfig(isEnabled = true)
        val client = client(CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = qBlock))
        for (method in methods) {
            val name = checkNotNull(method.description)
            assertRefused(client.askForAnything(method, 64) { block1(BlockOption(0, true, 2)) }, "$name, Block1")
            assertRefused(
                client.askForAnything(method, 64) { qBlock1(BlockOption(0, true, 2)).requestTag(byteArrayOf(1)) },
                "$name, Q-Block1",
            )
        }
        assertEquals(emptyList(), store.handled)
    }

    @Test
    fun aBodyWithItsFormatIsServedAndOtherMethodsNeedNone() = runTest {
        val client = client()
        for (method in methods) {
            // Text is format 0, whose option value is empty (RFC 7252 §12.3, §3.2): there, but of no length.
            val served = client.askForAnything(method, 3) { contentFormat(ContentFormat.TEXT_PLAIN) }
            assertEquals(CoapCode.CONTENT, served.code)
        }
        assertEquals(CoapCode.CONTENT, client.askForAnything(CoapCode.POST, 3).code)
        assertEquals(CoapCode.CONTENT, client.askForAnything(CoapCode.PUT, 3).code)
        val all = listOf("0.05 FETCH 3", "0.06 PATCH 3", "0.07 iPATCH 3", "0.02 POST 3", "0.03 PUT 3")
        assertEquals(all, store.handled)
    }

    /** RFC 7959 §2.7: the requests for the later blocks of a response leave out the body: there is nothing to read. */
    @Test
    fun rfc7959Section2_7AFollowUpWithoutABodyNeedsNoFormat() = runTest {
        val client = client()
        suspend fun ask(size: Int, block: Long) = client.askForAnything(CoapCode.FETCH, size) {
            contentFormat(ContentFormat.TEXT_PLAIN)
            block2(BlockOption(block, false, 2))
        }
        val first = ask(size = 3, block = 0)
        assertEquals(BlockOption(0, true, 2), first.options.block2)
        assertContentEquals(ByteArray(36), ask(size = 0, block = 1).payload)

        val bare = client.askForAnything(CoapCode.FETCH, 0)
        assertEquals(CoapCode.CONTENT, bare.code, "a FETCH without a body has nothing the server could misread")
        assertNull(bare.options.contentFormat)
    }

    /** The rest is for the type system: `fetch`, `patch` and `ipatch` cannot be called without a format. */
    @Test
    fun rfc8132Section2_3_1TheClientBuildsNoSuchRequest() {
        val uri = CoapUri.parse("coap://[::1]/r")
        fun refusal(method: CoapCode, body: String) =
            assertFailsWith<IllegalArgumentException> { CoapRequest.Builder(method, uri).payload(body).build() }.message
        val fetch = "A FETCH needs a Content-Format (RFC 8132 §2.3.1)"
        assertEquals(fetch, refusal(CoapCode.FETCH, "q"))
        assertEquals(fetch, refusal(CoapCode.FETCH, ""), "an empty body has a format too")
        val patch = "The body of a PATCH or iPATCH needs a Content-Format (RFC 8132 §3)"
        assertEquals(patch, refusal(CoapCode.PATCH, "p"))
        assertEquals(patch, refusal(CoapCode.IPATCH, "p"))
        assertFailsWith<IllegalArgumentException> { CoapRequest(CoapCode.FETCH, uri, payload = ByteArray(1)) }

        for (method in methods) {
            CoapRequest.Builder(method, uri).payload("x").contentFormat(ContentFormat.TEXT_PLAIN).build()
        }
        CoapRequest.Builder(CoapCode.POST, uri).payload("any bytes").build()
    }
}
