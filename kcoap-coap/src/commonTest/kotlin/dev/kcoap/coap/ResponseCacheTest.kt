package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** A client with a response cache against a server: what it answers itself and what it asks for (RFC 7252 §5.6). */
class ResponseCacheTest {
    private val large = Random(3).nextBytes(3000)

    /** [client] has a cache; [uri] is the resource "r" of [server], whose handlers count [runs]. */
    private class Setup(val fixture: StackFixture, val server: CoapServer, val client: CoapClient) {
        val uri = fixture.uri(server, "/r")

        /** The requests [client] put on the wire so far. */
        val asked: Int get() = fixture.sentBy(client.endpoint).count { it.isRequest }

        /** How many requests [block] put on the wire. */
        suspend fun asking(block: suspend () -> Unit): Int {
            val before = asked
            block()
            return asked - before
        }
    }

    private suspend fun TestScope.setup(
        serverConfig: CoapServerConfig = CoapServerConfig(amplification = AmplificationPolicy.OFF),
        cache: ResponseCacheConfig? = ResponseCacheConfig(),
        configure: CoapClientConfig.Builder.() -> Unit = {},
        routes: ResourceBuilder.() -> Unit,
    ): Setup {
        val fixture = StackFixture(this)
        val server = fixture.server(serverConfig, routes = routes)
        val config = CoapClientConfig {
            responseCache = cache
            configure()
        }
        return Setup(fixture, server, fixture.client(config))
    }

    /** A resource "r" that answers each request with the number of times it ran. */
    private fun ResourceBuilder.counter(maxAge: Long? = null, runs: MutableList<CoapMessage> = mutableListOf()) = resource("r") {
        fun answer(): CoapResponse = CoapResponse.content("${runs.size}").withOptions { maxAge?.let { maxAge(it) } }
        get {
            runs += message
            answer()
        }
        fetch {
            runs += message
            answer()
        }
    }

    @Test
    fun rfc7252Section5_6_1AFreshResponseNeedsNoMessage() = runTest {
        val setup = setup { counter(maxAge = 30) }

        val first = setup.client.get(setup.uri)
        delay(30.seconds - 10.milliseconds)
        val again = setup.client.get(setup.uri)
        assertEquals("1" to "1", first.payloadAsText() to again.payloadAsText())
        assertEquals(1, setup.asked)

        delay(1.seconds)
        assertEquals("2", setup.client.get(setup.uri).payloadAsText())
        assertEquals(2, setup.asked)
    }

    @Test
    fun offByDefault() = runTest {
        val setup = setup(cache = null) { counter() }

        assertEquals("1", setup.client.get(setup.uri).payloadAsText())
        assertEquals("2", setup.client.get(setup.uri).payloadAsText())
        assertNull(CoapClientConfig.Default.responseCache)
        assertNull(setup.client.caching)
    }

    @Test
    fun rfc7252Section5_7_1MaxAgeShrinksWithTheAge() = runTest {
        val setup = setup { counter(maxAge = 30) }

        assertEquals(30, setup.client.get(setup.uri).options.maxAge, "a response of the server comes as it is")
        delay(12.5.seconds)
        assertEquals(17, setup.client.get(setup.uri).options.maxAge)
    }

    @Test
    fun rfc7252Section5_7_1AResponseAgesOnItsWayToo() = runTest {
        val setup = setup {
            resource("r") {
                get {
                    delay(4.seconds)
                    CoapResponse.content("x").withOptions { maxAge(5) }
                }
            }
        }
        setup.client.get(setup.uri)

        assertEquals(0, setup.asking { setup.client.get(setup.uri) })
        delay(2.seconds)
        assertEquals(1, setup.asking { setup.client.get(setup.uri) }, "it may have been 6 seconds old by then")
    }

    @Test
    fun rfc7252Section5_6OptionsOfTheKeySeparateResponses() = runTest {
        val setup = setup { counter() }
        val variants = listOf<CoapRequest.Builder.() -> Unit>(
            {},
            { options { uriQuery("a=1") } },
            { options { uriQuery("a=2") } },
            { accept(ContentFormat.TEXT_PLAIN) },
            { options { add(65000, byteArrayOf(1)) } },
        )

        repeat(2) {
            val bodies = variants.map { setup.client.get(setup.uri, it).payloadAsText() }
            assertEquals(listOf("1", "2", "3", "4", "5"), bodies)
        }

        assertEquals(5, setup.asked)
    }

    @Test
    fun rfc7252Section5_4_2SizeAndEchoAreNotInTheKey() = runTest {
        val setup = setup { counter() }
        setup.client.get(setup.uri)

        assertEquals(0, setup.asking { setup.client.get(setup.uri) { options { size1(0).echo(byteArrayOf(1)) } } })
        assertEquals(0, setup.asking { setup.client.get(setup.uri) { nonConfirmable() } }, "nor is the message type")
    }

    @Test
    fun rfc8132Section2AFetchBodyIsPartOfTheKey() = runTest {
        val setup = setup { counter() }
        suspend fun fetch(query: String) = setup.client.fetch(setup.uri, query.encodeToByteArray(), ContentFormat.TEXT_PLAIN).payloadAsText()

        assertEquals(listOf("1", "2", "1", "2"), listOf(fetch("a"), fetch("b"), fetch("a"), fetch("b")))
        assertEquals("3", setup.client.get(setup.uri).payloadAsText(), "and a GET is no FETCH")
        assertEquals(3, setup.asked)
    }

    @Test
    fun errorsAreNotKept() = runTest {
        val codes = listOf(CoapCode.NOT_FOUND, CoapCode.SERVICE_UNAVAILABLE, CoapCode.CONTENT, CoapCode.CONTENT)
        var runs = 0
        val setup = setup { resource("r") { get { CoapResponse(codes[runs++]) } } }

        assertEquals(codes, List(4) { setup.client.get(setup.uri).code }.also { assertEquals(3, runs, "the last came from the cache") })
    }

    @Test
    fun onlyA205IsKept() = runTest {
        var runs = 0
        val setup = setup {
            resource("r") {
                get {
                    runs++
                    CoapResponse(if (runs < 3) CoapCode.CHANGED else CoapCode.CONTENT)
                }
            }
        }

        repeat(4) { setup.client.get(setup.uri) }

        assertEquals(3, runs, "RFC 7252 §5.9.1.4: a 2.04 is not cacheable")
    }

    @Test
    fun conditionalAndSlicedRequestsGoAround() = runTest {
        val setup = setup {
            resource("r") {
                recognize(CoapOptions.IF_MATCH.number, CoapOptions.IF_NONE_MATCH.number)
                get { CoapResponse.content("x") }
            }
        }
        val variants = listOf<OptionSet.Builder.() -> Unit>(
            { ifMatch(byteArrayOf(1)) },
            { ifNoneMatch() },
            { block2(BlockOption(0, false, 2)) },
            { observe(1) },
        )
        for (variant in variants) {
            assertEquals(1, setup.asking { setup.client.get(setup.uri) { options(variant) } })
            assertEquals(1, setup.asking { setup.client.get(setup.uri) { options(variant) } }, "neither served nor kept")
        }
        assertEquals(1, setup.asking { setup.client.get(setup.uri) { payload("body") } })
        assertEquals(1, setup.asking { setup.client.get(setup.uri) { payload("body") } }, "GET gives a body no meaning")

        assertEquals(1, setup.asking { setup.client.get(setup.uri) })
        assertEquals(0, setup.asking { setup.client.get(setup.uri) }, "while a plain one is kept")
        assertEquals(1, setup.asking { setup.client.get(setup.uri) { options { block2(BlockOption(0, false, 2)) } } })
    }

    @Test
    fun aRequestToAProxyGoesAround() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        var asked = 0
        fixture.scripted(transport) { CoapResponse.content("${++asked}").toMessage(it.token) }
        val client = fixture.client(CoapClientConfig { responseCache = ResponseCacheConfig() })
        suspend fun get(options: OptionSet.Builder.() -> Unit) = client.get(transport.uri()) { options(options) }.payloadAsText()

        assertEquals(listOf("1", "2"), List(2) { get { proxyScheme("coap") } }, "a write to the resource behind it would go unnoticed")
        assertEquals(listOf("3", "4"), List(2) { get { proxyUri("coap://192.0.2.9/r") } })
        assertEquals(listOf("5", "5"), List(2) { get {} })
    }

    @Test
    fun rfc7959Section2_10ALargeBodyIsServedWhole() = runTest {
        val setup = setup { resource("r") { get { CoapResponse.content(large, ContentFormat.OCTET_STREAM) } } }

        assertEquals(3, setup.asking { assertContentEquals(large, setup.client.get(setup.uri).payload) })
        assertEquals(
            0,
            setup.asking {
                val again = setup.client.get(setup.uri)
                assertContentEquals(large, again.payload)
                assertEquals(ContentFormat.OCTET_STREAM, again.contentFormat)
                assertNull(again.options.block2)
            },
        )
    }

    @Test
    fun aQBlockBodyIsServedWhole() = runTest {
        val setup = setup(
            CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true)),
            configure = { qBlock = QBlockClientConfig(QBlockMode.PROBE) },
        ) { resource("r") { get { CoapResponse.content(large) } } }

        assertContentEquals(large, setup.client.get(setup.uri) { nonConfirmable() }.payload)
        assertEquals(true, setup.fixture.traffic.any { it.message?.options?.qBlock2 != null })
        assertEquals(0, setup.asking { assertContentEquals(large, setup.client.get(setup.uri).payload) }, "the probe had the same scope")
    }

    /**
     * The request that validates a body names its ETag, and those for the rest of the new body leave it out (RFC 9177 §4.4).
     * They must not get the rest of the old one, which the server still has.
     */
    @Test
    fun rfc9177Section4_4AQBlockBodyThatChangedComesOnceAndUnmixed() = runTest {
        for (isConfirmable in listOf(false, true)) {
            var body = Random(4).nextBytes(30_000)
            var runs = 0
            val setup = setup(
                CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true)),
                configure = { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) },
            ) {
                resource("r") {
                    get {
                        runs++
                        CoapResponse.content(body).withOptions { maxAge(10) }
                    }
                }
            }
            suspend fun get() = setup.client.get(setup.uri) { this.isConfirmable = isConfirmable }.payload
            assertContentEquals(body, get())

            body = Random(5).nextBytes(30_000)
            delay(11.seconds)
            val before = setup.fixture.traffic.size
            // One block is lost, so that the client asks for it, besides the Continues of a Non-confirmable body.
            var isLost = false
            setup.fixture.network.filter = { datagram ->
                val isIt = !isLost && UdpMessageCodec.decode(datagram.bytes).options.qBlock2?.number == 5L
                if (isIt) isLost = true
                !isIt
            }

            assertContentEquals(body, get(), "Confirmable: $isConfirmable")

            assertEquals(2, runs, "one body for each request, Confirmable: $isConfirmable")
            val blocks = setup.fixture.traffic.drop(before).mapNotNull { it.message }.filter { it.isResponse }
            assertEquals(1, blocks.map { it.options.etags.single().toList() }.toSet().size, "blocks of one body, Confirmable: $isConfirmable")
            assertEquals(30 + 1, blocks.size, "and only the lost one twice, Confirmable: $isConfirmable")
        }
    }

    @Test
    fun anApplicationsOwnETagGetsIts203() = runTest {
        var version = 1
        val setup = setup {
            resource("r") { get { CoapResponse.content("v$version").withOptions { etag(byteArrayOf(version.toByte())).maxAge(10) } } }
        }
        suspend fun validate(tag: Int) = setup.client.get(setup.uri) { options { etag(byteArrayOf(tag.toByte())) } }
        assertEquals("v1", setup.client.get(setup.uri).payloadAsText())

        delay(8.seconds)
        assertEquals(1, setup.asking { assertEquals(CoapCode.VALID, validate(1).code) }, "it has a copy of its own")
        delay(8.seconds)
        assertEquals(0, setup.asking { assertEquals("v1", setup.client.get(setup.uri).payloadAsText()) }, "the 2.03 made the kept one fresh too")

        version = 2
        assertEquals(CoapCode.VALID, validate(2).code)
        assertEquals("v2", setup.client.get(setup.uri).payloadAsText(), "and another one says that the kept one is not current")
    }

    @Test
    fun aRequestThatBypassesTheCacheAsksAndReplaces() = runTest {
        val setup = setup { counter(maxAge = 30) }
        assertEquals(listOf("1", "1"), List(2) { setup.client.get(setup.uri).payloadAsText() })
        delay(20.seconds)

        assertEquals("2", setup.client.get(setup.uri) { bypassesCache = true }.payloadAsText())
        delay(20.seconds)

        assertEquals("2", setup.client.get(setup.uri).payloadAsText(), "kept since the bypass, whose 30 seconds count")
        assertEquals(2, setup.asked)
    }

    @Test
    fun aRequestThatBypassesTheCacheNamesNoETag() = runTest {
        val setup = setup { resource("r") { get { CoapResponse.content("x").withOptions { etag(byteArrayOf(1)) } } } }
        setup.client.get(setup.uri)

        assertEquals("x", setup.client.get(setup.uri) { bypassesCache = true }.payloadAsText())

        val requests = setup.fixture.sentBy(setup.client.endpoint).filter { it.isRequest }
        assertEquals(listOf(emptyList(), emptyList()), requests.map { it.options.etags }, "or a server whose ETag is wrong could not be asked")
    }

    @Test
    fun withoutACacheThereIsNothingToBypassOrClear() = runTest {
        val setup = setup(cache = null) { counter() }

        assertEquals("1", setup.client.get(setup.uri) { bypassesCache = true }.payloadAsText())
        setup.client.clearCache()
    }

    @Test
    fun clearCacheForgetsEverythingAlsoWhatIsUnderWay() = runTest {
        val setup = setup {
            counter()
            resource("slow") {
                get {
                    delay(5.seconds)
                    CoapResponse.content("before")
                }
            }
        }
        setup.client.get(setup.uri)
        assertEquals(0, setup.asking { setup.client.get(setup.uri) })
        val slow = async { setup.client.get(setup.fixture.uri(setup.server, "/slow")) }
        delay(2.seconds)

        setup.client.clearCache()

        assertEquals("2", setup.client.get(setup.uri).payloadAsText())
        assertEquals("before", slow.await().payloadAsText())
        assertEquals(1, checkNotNull(setup.client.caching).store.sizes().entries, "the slow one was asked for before")
    }

    @Test
    fun discoveryIsKeptToo() = runTest {
        val setup = setup { counter() }

        val first = setup.client.discover(setup.uri)

        assertEquals(0, setup.asking { assertEquals(first, setup.client.discover(setup.uri)) })
    }

    @Test
    fun requestsAtTheSameTimeEachAsk() = runTest {
        val setup = setup { counter() }

        assertEquals(3, setup.asking { List(3) { async { setup.client.get(setup.uri) } }.awaitAll() })
        assertEquals(0, setup.asking { setup.client.get(setup.uri) })
        assertEquals(0, checkNotNull(setup.client.caching).store.sizes().fills)
    }

    @Test
    fun aClosedEndpointAnswersNothing() = runTest {
        val setup = setup { counter() }
        setup.client.get(setup.uri)
        assertEquals(0, setup.asking { setup.client.get(setup.uri) })

        setup.client.endpoint.close()

        val error = assertFailsWith<CoapException> { setup.client.get(setup.uri) }
        assertEquals(CoapException.Reason.CLOSED, error.reason)
    }
}
