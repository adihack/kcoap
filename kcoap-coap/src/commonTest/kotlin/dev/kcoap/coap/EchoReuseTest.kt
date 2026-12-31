package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EchoMemory
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.stack.BoundEcho
import dev.kcoap.coap.stack.EndpointEvent.SecurityRejected
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * Echo values that a client returns with more than the request they were asked for (RFC 9175 §2.3): "Upon receiving any
 * other response with the Echo option, the client SHOULD echo the Echo option value in the next request to the server."
 * But "A client MUST only send Echo option values to endpoints it received them from (where, as defined in Section 1.2
 * of [RFC7252], the security association is part of the endpoint)."
 */
class EchoReuseTest {
    private val secured = CoapServerConfig(security = ServerSide(), maxBlockSize = 64)
    private var handled = 0

    /** `/lock` asks for fresh POST requests, `/open` for none. */
    private suspend fun StackFixture.lock(): CoapServer = server(secured) {
        resource("lock") {
            freshness = RequestFreshness(within = 30.seconds)
            get { CoapResponse.content("locked") }
            post {
                handled++
                if (payloadSize == 1) CoapResponse(CoapCode.CONFLICT) else CoapResponse.changed()
            }
        }
        resource("open") { get { CoapResponse.content("open") } }
    }

    private fun StackFixture.challenges(): Int = events.count { it is SecurityRejected }

    private suspend fun StackFixture.client(
        security: ClientSide,
        block: CoapClientConfig.Builder.() -> Unit = {},
    ): CoapClient = client(
        CoapClientConfig {
            this.security = security
            block()
        },
    )

    /**
     * RFC 9175 §2.3: "An Echo option MAY be sent with a successful response, i.e., even though the request satisfied
     * any freshness requirements on the operation. This is called a "preemptive" Echo option value".
     */
    @Test
    fun rfc9175Section2_3TheNextRequestNeedsNoRoundTripMore() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val security = ClientSide()
        val client = fixture.client(security)

        repeat(5) { assertEquals(CoapCode.CHANGED, client.post(uri).code) }

        assertEquals(5, handled)
        assertEquals(1, fixture.challenges(), "only the first request was asked for a value")
        assertEquals(6, security.protects)
    }

    @Test
    fun onlyASuccessOfACoveredRequestBringsAValue() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.lock()
        val client = fixture.client(ClientSide())

        assertNull(client.get(fixture.uri(server, "/lock")).options.echo, "GET needs no fresh request here")
        assertNull(client.get(fixture.uri(server, "/open")).options.echo)
        assertEquals(9, client.post(fixture.uri(server, "/lock")).options.echo?.size)
        assertNull(client.post(fixture.uri(server, "/lock"), ByteArray(1)).options.echo, "4.09 Conflict")
    }

    @Test
    fun rfc9175Section2_3NoValueGoesToAContextEstablishedAnew() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val security = ClientSide()
        val client = fixture.client(security)
        client.post(uri)

        security.scope = CacheScope()
        assertEquals(CoapCode.CHANGED, client.post(uri).code)

        assertEquals(2, fixture.challenges(), "the new context has no value yet")
        client.post(uri)
        assertEquals(2, fixture.challenges())
    }

    @Test
    fun rfc9175Section2_3NorWhenItIsReplacedWhileTheRequestIsProtected() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val security = ClientSide()
        val client = fixture.client(security)
        client.post(uri)
        val before = security.protects

        security.onAsked = {
            security.scope = CacheScope()
            security.onAsked = {}
        }
        assertEquals(CoapCode.CHANGED, client.post(uri).code)

        assertEquals(2, fixture.challenges())
        assertEquals(3, security.protects - before, "with the value, which is not sent, then without, then the repeat")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /** The server's context stays the same here, so that the upload can go on. */
    @Test
    fun rfc9175Section2_3NorInTheMiddleOfAnUpload() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val security = ClientSide()
        val client = fixture.client(security) { preferredBlockSize = 64 }
        var asked = 0
        // Asked with every block that has a value to carry: the repeat of the first, the second and so on.
        security.onAsked = { if (++asked == 3) security.scope = CacheScope() }

        assertEquals(CoapCode.CHANGED, client.post(uri, ByteArray(4 * 64)).code)

        assertEquals(1, handled)
        assertEquals(2, fixture.challenges(), "the first block, and the first one of the new context")
    }

    @Test
    fun aLayerThatNamesNoContextKeepsTheValueWithItsRequest() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val client = fixture.client(ClientSide().apply { scope = null }) { preferredBlockSize = 64 }

        assertEquals(CoapCode.CHANGED, client.post(uri, ByteArray(4 * 64)).code)
        assertEquals(1, fixture.challenges(), "carried through the upload")
        assertEquals(CoapCode.CHANGED, client.post(uri, ByteArray(4 * 64)).code)
        assertEquals(2, fixture.challenges(), "and not beyond it")
    }

    /** Only what a request was protected with counts; the question before that saves work. */
    @Test
    fun aLayerThatCannotSayBeforehandNamesItsContextAfterwards() = runTest {
        val fixture = StackFixture(this)
        val uri = fixture.uri(fixture.lock(), "/lock")
        val security = ClientSide().apply { answersBeforehand = false }
        val client = fixture.client(security)

        repeat(2) { assertEquals(CoapCode.CHANGED, client.post(uri).code) }
        assertEquals(1, fixture.challenges())

        security.scope = CacheScope()
        assertEquals(CoapCode.CHANGED, client.post(uri).code)
        assertEquals(2, fixture.challenges())
    }

    @Test
    fun rfc9175Section2_3NoValueGoesToAnotherConnection() = runTest {
        val fixture = ReliableFixture(this)
        val limited = fixture.endpointConfig(ReliableTransportConfig(idleTimeout = 10.seconds))
        fixture.server(port = 5684, scheme = CoapScheme.COAPS_TCP) {
            resource("lock") {
                freshness = RequestFreshness(within = 3600.seconds)
                post { CoapResponse.changed() }
            }
        }
        val client = fixture.client(endpointConfig = limited)
        val uri = fixture.uri("/lock", port = 5684, scheme = CoapScheme.COAPS_TCP)
        fun challenges() = fixture.sent(CoapCode.UNAUTHORIZED).size

        repeat(2) { client.post(uri) }
        assertEquals(1, challenges())

        testScheduler.advanceTimeBy(60.seconds)
        testScheduler.runCurrent()
        assertEquals(CoapCode.CHANGED, client.post(uri).code)
        assertEquals(2, challenges(), "a new TLS connection is another security association")
    }

    // ---------------------------------------------------------------- what the client does with a value

    /** A server without message security that notes the Echo value of each request and answers with [values]. */
    private fun StackFixture.echoing(transport: InMemoryTransport, values: List<String?>): List<String?> {
        val seen = mutableListOf<String?>()
        scripted(transport) { request ->
            seen += request.options.echo?.decodeToString()
            CoapMessage.response(request, CoapCode.CONTENT) {
                options { values.getOrNull(seen.size - 1)?.let { echo(it.encodeToByteArray()) } }
            }
        }
        return seen
    }

    @Test
    fun rfc9175Section2_3AValueGoesOutOnceWithTheNextRequest() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val seen = fixture.echoing(transport, listOf("a", null, "b", "c"))
        val client = fixture.client()

        repeat(5) { client.get(transport.uri()) }

        assertEquals(listOf(null, "a", null, "b", "c"), seen)
    }

    @Test
    fun rfc9175Section2_3EveryServerGetsItsOwn() = runTest {
        val fixture = StackFixture(this)
        val one = fixture.transport()
        val two = fixture.transport()
        val seenByOne = fixture.echoing(one, listOf("one"))
        val seenByTwo = fixture.echoing(two, listOf("two"))
        val client = fixture.client()

        for (server in listOf(one, two, one, two)) client.get(server.uri())

        assertEquals(listOf(null, "one"), seenByOne)
        assertEquals(listOf(null, "two"), seenByTwo)
    }

    @Test
    fun anObservationReturnsAndKeepsValuesToo() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val seen = fixture.echoing(transport, listOf("a", "b"))
        val client = fixture.client()

        client.get(transport.uri())
        // Answered without Observe, so the observation ends with its first response.
        val collecting = launch { client.observe(transport.uri()).collect {} }
        collecting.join()
        client.get(transport.uri())

        assertEquals(listOf(null, "a", "b"), seen)
    }

    @Test
    fun theApplicationsOwnValueGoesFirst() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val seen = fixture.echoing(transport, listOf("a"))
        val client = fixture.client()

        client.get(transport.uri())
        client.get(transport.uri()) { options { echo("mine".encodeToByteArray()) } }

        assertEquals(listOf(null, "mine"), seen)
    }

    @Test
    fun withoutEchoRetryEchoIsTheApplicationsBusiness() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val seen = fixture.echoing(transport, listOf("a"))
        val client = fixture.client(CoapClientConfig { echoRetry = false })

        assertEquals("a", client.get(transport.uri()).options.echo?.decodeToString())
        client.get(transport.uri())

        assertEquals(listOf<String?>(null, null), seen)
    }

    @Test
    fun aValueNobodyAskedForNeverMakesARequestFail() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val seen = fixture.echoing(transport, List(2) { "e".repeat(40) })
        val client = fixture.client(maxDatagramSize = 200)

        client.get(transport.uri())
        assertEquals(CoapCode.CONTENT, client.get(transport.uri("/" + "p".repeat(150))).code)

        assertEquals(listOf<String?>(null, null), seen, "the second request had no room for it")
    }

    // ---------------------------------------------------------------- the memory

    @Test
    fun theMemoryIsBoundedAndHoldsTheNewestOfEachPeer() = runTest {
        val fixture = StackFixture(this)
        val endpoint = fixture.endpoint()
        val memory = EchoMemory()
        val request = CoapMessage.request(CoapCode.GET)
        fun peer(number: Int) = Endpoint.Udp("192.0.2.${number + 1}", 5683)
        suspend fun keep(number: Int, value: Int, scope: CacheScope? = CacheScope.Unprotected) =
            memory.keep(BoundEcho(byteArrayOf(value.toByte()), endpoint.datagramLinkTo(peer(number)), scope))

        keep(0, 1)
        keep(0, 2)
        assertEquals(1, memory.size)
        assertEquals(2, memory.take(peer(0), request)?.value?.single())
        assertNull(memory.take(peer(0), request), "taken once")
        keep(0, 3, scope = null)
        assertEquals(0, memory.size, "nothing would tell that its context was replaced")

        repeat(EchoMemory.MAX_PEERS + 2) { keep(it, it) }
        assertEquals(EchoMemory.MAX_PEERS, memory.size)
        assertNull(memory.take(peer(1), request), "the oldest are dropped")
        assertEquals(2, memory.take(peer(2), request)?.value?.single())
    }
}
