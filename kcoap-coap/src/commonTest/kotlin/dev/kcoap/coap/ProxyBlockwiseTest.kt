package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.INSIDE
import dev.kcoap.coap.ProxyFixture.Companion.LONG
import dev.kcoap.coap.ProxyFixture.Companion.PROXY
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.testkit.LinkConditions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest

/**
 * Block-wise transfer on each side by itself (RFC 7959 §2.10): the proxy has the whole body before it goes on, in the
 * blocks that suit the other side.
 */
class ProxyBlockwiseTest {
    private fun body(size: Int, seed: Int = 0) = ByteArray(size) { (it * 31 + it / 251 + seed).toByte() }

    private fun ProxyFixture.blockSizes(
        from: dev.kcoap.transport.Endpoint, option: (OptionSet) -> BlockOption?,
    ): Set<Int> =
        stack.traffic.filter { it.from == from }.mapNotNull { it.message?.options?.let(option)?.size }.toSet()

    @Test
    fun rfc7959Section2_10EachSideHasItsOwnBlocks() = runTest {
        val setup = proxied()
        val received = mutableListOf<ByteArray>()
        setup.origin(config = CoapServerConfig(maxBlockSize = 64)) {
            resource("store") {
                put {
                    received += payload
                    CoapResponse.content(body(3000, seed = 7))
                }
            }
        }
        val client = setup.client { preferredBlockSize = 256 }
        val answer = client.put("coap://10.20.0.7/store", body(5000))
        assertContentEquals(body(3000, seed = 7), answer.payload)
        assertContentEquals(body(5000), received.single())
        assertEquals(setOf(64), setup.blockSizes(ProxyFixture.ORIGIN) { it.block2 })
        assertEquals(setOf(256), setup.blockSizes(PROXY) { it.block1 })
        // What describes the client's transfer stays on its side: the proxy's tags and sizes are its own.
        assertNull(setup.forwarded.last().options.size2)
        setup.assertIdle()
        assertEquals(0, setup.proxy.stats().block1Transfers)
    }

    @Test
    fun survivesLoss() = runTest {
        val setup = proxied()
        setup.origin { resource("echo") { put { CoapResponse.content(payload) } } }
        setup.stack.network.conditions =
            LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = 10.milliseconds, jitter = 30.milliseconds)
        val answers = List(3) { index ->
            val client = setup.client { requestTimeout = LONG }
            async { client.put("coap://10.20.0.7/echo", body(20_000, index)).payload }
        }.awaitAll()
        answers.forEachIndexed { index, answer -> assertContentEquals(body(20_000, index), answer) }
        setup.assertIdle()
    }

    /**
     * RFC 9175 §3.5.2 names the proxy that "forwards operations with the same cache-key options but possibly different
     * payloads". To the server they come from one client, so without a Request-Tag somebody who puts a body in a GET
     * would choose the rest of what others get.
     */
    @Test
    fun nobodyChoosesTheRestOfTheBodyOfOthers() = runTest {
        val setup = proxied()
        setup.origin {
            val answer: suspend RequestContext.() -> CoapResponse = {
                val letter = payload.firstOrNull() ?: 'G'.code.toByte()
                // The same entity tag, as from a server that takes no notice of the body when it makes one.
                CoapResponse.content(ByteArray(3000) { letter }).withOptions { etag(byteArrayOf(1)) }
            }
            resource("r") {
                get(answer)
                fetch(answer)
            }
        }
        setup.stack.network.conditions = LinkConditions(latency = 20.milliseconds, jitter = 5.milliseconds)
        for (method in listOf(CoapCode.GET, CoapCode.FETCH)) {
            val answers = listOf("", "A", "B", "").map { body ->
                val client = setup.client()
                async {
                    client.request(method, CoapUri.parse("coap://10.20.0.7/r")) {
                        payload = body.encodeToByteArray()
                        if (method == CoapCode.FETCH) contentFormat(ContentFormat.TEXT_PLAIN)
                    }
                }
            }.awaitAll()
            val seen = answers.map { it.payload.decodeToString().toSet().joinToString("") to it.payloadSize }
            assertEquals(listOf("G" to 3000, "A" to 3000, "B" to 3000, "G" to 3000), seen, "$method")
        }
        setup.assertIdle()
    }

    /** Between a reliable transport, which sends the body in one message, and UDP, which cannot. */
    @Test
    fun aBodyInOneMessageGoesOnInBlocks() = runTest {
        val udp = StackFixture(this)
        val setup = ProxyFixture(udp, CoapEndpoint(udp.network.attach(INSIDE), backgroundScope, udp.endpointConfig()))
        setup.origin { resource("echo") { put { CoapResponse.content(payload) } } }
        val web = ReliableFixture(this)
        val address = CoapUri.parse("coap+tcp://127.0.0.1")
        val proxy = ForwardProxy(listOf(address), ProxyTargets { network("10.20.0.0/16") }, setup.upstream)
        web.server(config = CoapServerConfig(proxy = proxy)) {}
        val client = web.client(CoapClientConfig { this.proxy = address })
        assertContentEquals(body(30_000), client.put("coap://10.20.0.7/echo", body(30_000)).payload)
        assertEquals(setOf(1024), setup.blockSizes(INSIDE) { it.block1 })
    }

    /**
     * The server's limit for request bodies holds before anything is forwarded; a 4.13 of the origin passes with its
     * Size1.
     */
    @Test
    fun aBodyThatIsTooLargeIsRefused() = runTest {
        val setup = proxied(serverConfig = { CoapServerConfig(maxRequestBodySize = 4096, proxy = it) })
        setup.origin(config = CoapServerConfig(maxRequestBodySize = 2048)) {
            resource("r") { put { CoapResponse.changed() } }
        }
        val client = setup.client()
        val atProxy = client.put("coap://10.20.0.7/r", body(5000))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, atProxy.code)
        assertEquals(4096, atProxy.options.size1)
        assertTrue(setup.reached.isEmpty())

        val atOrigin = client.put("coap://10.20.0.7/r", body(3000))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, atOrigin.code)
        assertEquals(2048, atOrigin.options.size1)
        assertEquals(CoapCode.CHANGED, client.put("coap://10.20.0.7/r", body(2000)).code)
        setup.assertIdle()
    }

    /** RFC 7252 §5.9.2.9: a body in one message is measured too, before it goes anywhere. */
    @Test
    fun aBodyInOneMessageThatIsTooLargeIsRefused() = runTest {
        val setup = proxied(serverConfig = { CoapServerConfig(maxRequestBodySize = 100, proxy = it) })
        setup.origin { resource("r") { put { CoapResponse.changed() } } }
        val client = setup.client()
        val refused = client.put("coap://10.20.0.7/r", body(101))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, refused.code)
        assertEquals(100, refused.options.size1)
        assertTrue(setup.reached.isEmpty())
        assertEquals(CoapCode.CHANGED, client.put("coap://10.20.0.7/r", body(100)).code)
        setup.assertIdle()
    }

    @Test
    fun aResponseBodyThatIsTooLargeIsNotPassedOn() = runTest {
        val setup = proxied {
            verifiesClientAddresses = false
            maxResponseBodySize = 4096
        }
        setup.origin { resource("big") { get { CoapResponse.content(ByteArray(query.single().toInt())) } } }
        assertEquals(4096, setup.client().get("coap://10.20.0.7/big?4096").payloadSize)
        val refused = setup.client().get("coap://10.20.0.7/big?4097")
        assertEquals(CoapCode.BAD_GATEWAY, refused.code)
        setup.assertIdle()
    }

    /**
     * RFC 7959 §2.4: a client may ask for the rest of a body that the proxy no longer has. A GET runs again for that;
     * a POST would act twice, so it is a 4.08.
     */
    @Test
    fun theRestOfAForgottenBodyIsAskedForAgainWhereThatIsSafe() = runTest {
        val setup = proxied()
        setup.origin {
            resource("r") {
                get { CoapResponse.content(body(300)) }
                post { CoapResponse.content(body(300)) }
            }
        }
        val raw = setup.raw()
        suspend fun block(code: CoapCode, number: Int, type: Boolean = false) = raw.ask(code) {
            options {
                proxyUri("coap://10.20.0.7/r")
                block2(BlockOption(number.toLong(), type, 2))
            }
        }
        assertContentEquals(body(300).copyOfRange(0, 64), block(CoapCode.GET, 0).payload)
        val before = setup.forwarded.size
        assertContentEquals(body(300).copyOfRange(64, 128), block(CoapCode.GET, 1).payload)
        assertEquals(before, setup.forwarded.size, "from what the proxy kept")
        delay(30.minutes)
        assertContentEquals(body(300).copyOfRange(128, 192), block(CoapCode.GET, 2).payload)
        assertTrue(setup.forwarded.size > before)
        val forwarded = setup.forwarded.size
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, block(CoapCode.POST, 1).code)
        assertEquals(forwarded, setup.forwarded.size)
        setup.assertIdle()
    }

    /** RFC 7959 §2.2: over UDP the size exponent 7 is reserved, so such a request ends at the proxy. */
    @Test
    fun rfc7959Section2_2TheReservedBlockSizeIsRefused() = runTest {
        val setup = proxied()
        setup.origin { resource("r") { put { CoapResponse.content(body(3000)) } } }
        val raw = setup.raw()
        val blocks = listOf<OptionSet.Builder.() -> Unit>(
            { block1(BlockOption(0, false, 7)) },
            { block2(BlockOption(0, false, 7)) },
        )
        for (block in blocks) {
            val answer = raw.ask(CoapCode.PUT) {
                options {
                    proxyUri("coap://10.20.0.7/r")
                    block()
                }
                payload = body(1024)
            }
            assertEquals(CoapCode.BAD_REQUEST, answer.code)
        }
        assertTrue(setup.reached.isEmpty())
        setup.assertIdle()
    }

    /**
     * RFC 8613 §7.4: the server takes a protected message once. When the outer blocks of its answer do not belong
     * together, the proxy cannot ask for all of them again, as it does for a GET or FETCH that nothing protects.
     */
    @Test
    fun rfc8613Section7_4AProtectedRequestIsNotSentAgainForItsBody() = runTest {
        for (isProtected in listOf(true, false)) {
            val setup = proxied()
            setup.scriptedOrigin { request ->
                val number = request.options.block2?.number ?: 0
                CoapMessage.response(request, CoapCode.CONTENT) {
                    options {
                        if (isProtected) oscore(byteArrayOf())
                        // Another one each time.
                        etag(byteArrayOf(setup.forwarded.size.toByte())).block2(BlockOption(number, true, 2))
                    }
                    payload = body(64)
                }
            }
            val answer = setup.raw().ask(CoapCode.FETCH) {
                options {
                    proxyUri("coap://10.20.0.7/")
                    if (isProtected) oscore(byteArrayOf(9, 0, 1))
                }
                payload = body(20)
            }
            assertEquals(CoapCode.BAD_GATEWAY, answer.code)
            val starts = setup.forwarded.count { (it.options.block2?.number ?: 0) == 0L }
            if (isProtected) assertEquals(1, starts) else assertTrue(starts > 1, "$starts")
            setup.assertIdle()
        }
    }

    /** Another client, or the same with another target, gets nothing of a body that is not its own. */
    @Test
    fun theBlocksOfOneRequestAreNotThoseOfAnother() = runTest {
        val setup = proxied()
        setup.origin { resource("r") { get { CoapResponse.content(body(300, query.single().length)) } } }
        val raw = setup.raw()
        suspend fun block(query: String, number: Long) = raw.ask {
            options {
                proxyUri("coap://10.20.0.7/r?$query")
                block2(BlockOption(number, false, 2))
            }
        }
        assertContentEquals(body(300, 1).copyOfRange(0, 64), block("a", 0).payload)
        assertContentEquals(body(300, 2).copyOfRange(64, 128), block("ab", 1).payload)
        assertContentEquals(body(300, 1).copyOfRange(64, 128), block("a", 1).payload)
    }

    /** RFC 8613 §4.1.3.4: the proxy puts the outer blocks of a protected message together, without a key. */
    @Test
    fun rfc8613Section4_1_3_4OuterBlocksOnBothSides() = runTest {
        val setup = proxied()
        val security = ServerSide()
        setup.origin(config = CoapServerConfig(security = security, maxBlockSize = 1024)) {
            resource("echo") { put { CoapResponse.content(payload) } }
        }
        val raw = setup.raw()
        val inner = CoapMessage.request(CoapCode.PUT) {
            options { uriPath("echo") }
            payload = body(900)
        }
        val outer = Toy.seal(inner, CoapCode.POST, byteArrayOf(1))
        // The client's own blocks are smaller than those of the proxy.
        val blocks = outer.payload.toList().chunked(256)
        var last: CoapMessage? = null
        blocks.forEachIndexed { index, block ->
            last = raw.ask(CoapCode.POST) {
                options {
                    proxyUri("coap://10.20.0.7/")
                    addAll(outer.options)
                    block1(BlockOption(index.toLong(), index < blocks.lastIndex, 4))
                }
                payload = block.toByteArray()
            }
        }
        val first = assertNotNull(last)
        val parts = mutableListOf(first)
        while (parts.last().options.block2?.more == true) {
            val next = parts.last().options.block2!!.number + 1
            parts += raw.ask(CoapCode.POST) {
                options {
                    proxyUri("coap://10.20.0.7/")
                    addAll(outer.options)
                    block2(BlockOption(next, false, first.options.block2!!.sizeExponent))
                }
            }
        }
        val whole =
            first.toBuilder().apply { payload = parts.fold(ByteArray(0)) { all, part -> all + part.payload } }.build()
        assertContentEquals(body(900), Toy.open(whole).payload)
        assertEquals(1, security.protects, "the server saw the message once")
        setup.assertIdle()

        // What the proxy no longer has cannot be asked for again: the server would take it for a replay.
        delay(30.minutes)
        val forwarded = setup.forwarded.size
        for (code in listOf(CoapCode.POST, CoapCode.FETCH)) {
            val late = raw.ask(code) {
                options {
                    proxyUri("coap://10.20.0.7/")
                    addAll(outer.options)
                    block2(BlockOption(1, false, 4))
                }
                payload = outer.payload.copyOf(256)
            }
            assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, late.code, "$code")
        }
        assertEquals(forwarded, setup.forwarded.size)
        assertEquals(1, security.protects)
    }
}
