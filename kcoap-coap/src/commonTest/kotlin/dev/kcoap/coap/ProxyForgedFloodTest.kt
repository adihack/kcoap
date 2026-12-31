package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Whoever writes an OSCORE option into a request is not asked for its address (RFC 8613 §8.2), so such requests may
 * come from any number of forged ones. Whatever they make the proxy keep, they take none of it from a client that has
 * shown its address: `ProxyLimitsTest` says so of requests in progress and of the proxy's observations, and this of
 * the rest.
 */
class ProxyForgedFloodTest {
    private suspend fun TestScope.setup(
        serverConfig: (ForwardProxy) -> CoapServerConfig = { CoapServerConfig(proxy = it) },
        stack: StackFixture = StackFixture(this),
        maxDeduplicationEntries: Int? = null,
        configure: ForwardProxyConfig.Builder.() -> Unit = {},
    ): ProxyFixture {
        val endpointConfig = stack.endpointConfig().toBuilder().apply {
            maxDeduplicationEntries?.let { this.maxDeduplicationEntries = it }
        }.build()
        return proxied(
            serverConfig = serverConfig, stack = stack, endpointConfig = endpointConfig, configure = configure,
        )
    }

    /** A client that the proxy asked for its address, and that answered. */
    private suspend fun ProxyFixture.verifiedClient(address: Endpoint.Udp? = null): CoapClient =
        client(address).also { assertEquals(CoapCode.CONTENT, it.get("coap://10.20.0.7/hello").code) }

    private val ProxyFixture.limits: Set<Limit>
        get() = stack.events.filterIsInstance<EndpointEvent.LimitReached>().map { it.limit }.toSet()

    private var nextId = 0

    /** Sends a request with an OSCORE option in the name of [from], who knows nothing of it. */
    private suspend fun ProxyFixture.forge(
        from: Endpoint.Udp,
        code: CoapCode = CoapCode.POST,
        host: String = PROTECTED.host,
        payload: ByteArray = ByteArray(20),
        type: CoapMessageType = CoapMessageType.NON,
        token: Int = nextId,
        options: OptionSet.Builder.() -> Unit = {},
    ) {
        val message = CoapMessage.request(code) {
            this.type = type
            messageId = nextId++ and 0xFFFF
            this.token = byteArrayOf((token shr 8).toByte(), token.toByte())
            options {
                proxyUri("coap://$host").oscore(byteArrayOf(9, 0, 1))
                options()
            }
            this.payload = payload
        }
        stack.network.spoof(from, ProxyFixture.PROXY, UdpMessageCodec.encode(message))
    }

    private fun forged(index: Int) = Endpoint.Udp("203.0.${113 + index / 250}.${index % 250 + 1}", 5000)

    /** A server that answers whatever has an OSCORE option, with [size] bytes and so that it may be observed. */
    private suspend fun ProxyFixture.protectedOrigin(address: Endpoint.Udp = PROTECTED, size: Int = 20) =
        scriptedOrigin(address) { request ->
            val number = request.options.block2?.number ?: 0
            val from = number.toInt() * 1024
            CoapMessage.response(request, CoapCode.CONTENT) {
                options {
                    oscore(byteArrayOf())
                    if (request.options.observe == 0L) observe(1)
                    if (size > 1024) etag(byteArrayOf(1)).block2(BlockOption(number, from + 1024 < size, 6))
                }
                payload = ByteArray(size).copyOfRange(from, minOf(size, from + 1024))
            }
        }

    /**
     * Does [transfer] while two blocks of [forgedBlock] come from as many addresses as there are places. All of them
     * come between two blocks of the transfer, so that a few of those are enough.
     */
    private suspend fun TestScope.during(
        setup: ProxyFixture,
        forgedBlock: suspend (Int, Int) -> Unit,
        transfer: suspend () -> Unit,
    ) {
        setup.stack.network.conditions = LinkConditions(latency = 40.milliseconds)
        val flood = launch {
            while (true) {
                for (index in 0 until 70) {
                    for (number in 0..1) forgedBlock(index, number)
                    delay(1.milliseconds)
                }
            }
        }
        delay(200.milliseconds)
        transfer()
        flood.cancel()
    }

    @Test
    fun uploadsEndNoUploadOfAVerifiedClient() = runTest {
        for (security in listOf(null, ServerSide())) {
            for (unverified in listOf(0, 8)) {
                val setup = setup({ CoapServerConfig(security = security, proxy = it) }) {
                    maxUnverifiedExchanges = unverified
                }
                var stored = ByteArray(0)
                setup.origin {
                    resource("hello") { get { CoapResponse.content("hello") } }
                    resource("store") {
                        put {
                            stored = payload
                            CoapResponse.changed()
                        }
                    }
                }
                val client = setup.verifiedClient()
                val body = ByteArray(5_000) { it.toByte() }
                during(setup, { index, number ->
                    setup.forge(forged(index), payload = ByteArray(16), token = index) {
                        block1(BlockOption(number.toLong(), true, 0))
                    }
                }) {
                    assertEquals(CoapCode.CHANGED, client.put("coap://10.20.0.7/store", body).code)
                }
                assertContentEquals(body, stored)
            }
        }
    }

    /** With no place for unverified clients nothing of theirs is kept, not even the first block of a body. */
    @Test
    fun withoutPlacesForThemNothingOfThemIsKept() = runTest {
        val setup = setup { maxUnverifiedExchanges = 0 }
        val raw = setup.raw()
        val answer = raw.ask(CoapCode.POST) {
            options { proxyUri("coap://10.20.0.8").oscore(byteArrayOf(9)).block1(BlockOption(0, true, 0)) }
            payload = ByteArray(16)
        }
        assertEquals(CoapCode.SERVICE_UNAVAILABLE to 5L, answer.code to answer.options.maxAge)
        assertEquals(0, setup.proxy.stats().block1Transfers)
        assertEquals(setOf(Limit.PROXIED_EXCHANGES), setup.limits)
    }

    @Test
    fun answersEndNoDownloadOfAVerifiedClient() = runTest {
        val setup = setup()
        val answer = ByteArray(20_000) { it.toByte() }
        // Not to be asked again for the rest of its answer: it would run twice.
        setup.origin { resource("log") { post { CoapResponse.content(answer) } } }
        setup.protectedOrigin(size = 3000)
        val raw = setup.raw()
        val echo = assertNotNull(raw.ask { options { proxyUri("coap://10.20.0.7") } }.options.echo)
        suspend fun block(number: Int) = raw.ask(CoapCode.POST) {
            options { proxyUri("coap://10.20.0.7/log").echo(echo).block2(BlockOption(number.toLong(), false, 6)) }
        }.payload
        assertContentEquals(answer.copyOf(1024), block(0))
        assertContentEquals(answer.copyOfRange(1024, 2048), block(1))
        for (index in 0 until 70) {
            for (number in 0..1) {
                setup.forge(forged(index), CoapCode.FETCH, token = index) {
                    block2(BlockOption(number.toLong(), false, 6))
                }
                delay(1.milliseconds)
            }
        }
        assertTrue(setup.proxy.stats().block2Transfers >= 64)
        assertContentEquals(answer.copyOfRange(2048, 3072), block(2))
    }

    /** Their places are apart, but a client may show its address, for another request, in the middle of a transfer. */
    @Test
    fun aTransferGoesOnWhenItsClientShowsItsAddressMeanwhile() = runTest {
        val setup = setup()
        setup.origin { }
        var received = 0
        setup.scriptedOrigin(PROTECTED) { request ->
            received = request.payloadSize
            CoapMessage.response(request, CoapCode.CHANGED) {
                options { oscore(byteArrayOf()) }
                payload = ByteArray(1000)
            }
        }
        val raw = setup.raw()
        suspend fun send(size: Int, options: OptionSet.Builder.() -> Unit) = raw.ask(CoapCode.POST) {
            options {
                proxyUri("coap://10.20.0.8").oscore(byteArrayOf(9))
                options()
            }
            payload = ByteArray(size)
        }
        assertEquals(CoapCode.CONTINUE, send(512) { block1(BlockOption(0, true, 5)) }.code)
        assertEquals(512, send(0) { block2(BlockOption(0, false, 5)) }.payloadSize)
        val echo = assertNotNull(raw.ask { options { proxyUri("coap://10.20.0.7") } }.options.echo)
        assertEquals(CoapCode.NOT_FOUND, raw.ask { options { proxyUri("coap://10.20.0.7").echo(echo) } }.code)
        assertEquals(488, send(0) { block2(BlockOption(1, false, 5)) }.payloadSize)
        assertEquals(CoapCode.CHANGED, send(10) { block1(BlockOption(1, false, 5)) }.code)
        assertEquals(522, received)
    }

    /**
     * RFC 7252 §4.5: a POST that ran has to be remembered for four minutes, and once three quarters of the entries are
     * such ones nobody gets another POST in. A copy of an OSCORE message is refused by its server.
     */
    @Test
    fun requestsKeepNoRequestOfAVerifiedClientOut() = runTest {
        for (isSilent in listOf(false, true)) {
            for (type in listOf(CoapMessageType.CON, CoapMessageType.NON)) {
                val setup = setup(maxDeduplicationEntries = 100)
                setup.origin {
                    resource("hello") { get { CoapResponse.content("hello") } }
                    resource("orders") { post { CoapResponse.changed() } }
                }
                setup.protectedOrigin()
                val client = setup.verifiedClient()
                repeat(200) { index ->
                    // To one that answers, to one that does not until the places run out, or with more to follow.
                    val host = if (index % 3 == 0) "10.20.0.9" else PROTECTED.host
                    setup.forge(forged(index), type = type, payload = ByteArray(16), host = host) {
                        if (isSilent) noResponse(26)
                        if (index % 3 == 1) block1(BlockOption(0, true, 0))
                    }
                    delay(5.milliseconds)
                }
                val answer = client.post("coap://10.20.0.7/orders", ByteArray(1))
                assertEquals(CoapCode.CHANGED, answer.code, "$type $isSilent")
                assertTrue(Limit.DEDUPLICATION_ENTRIES !in setup.limits, "$type $isSilent ${setup.limits}")
            }
        }
    }

    /** Neither in all nor in the name of the client itself. */
    @Test
    fun registrationsKeepNoVerifiedClientFromObserving() = runTest {
        for (isPerPeer in listOf(false, true)) {
            val inAll = if (isPerPeer) 100 else 4
            val setup = setup({ CoapServerConfig(maxObservers = inAll, maxObserversPerPeer = 4, proxy = it) })
            val state = State("state")
            setup.origin {
                resource("hello") { get { CoapResponse.content("hello") } }
                add(state)
            }
            setup.protectedOrigin()
            val address = Endpoint.Udp("198.51.100.4", 4000)
            repeat(8) { index ->
                setup.forge(if (isPerPeer) address else forged(index), CoapCode.FETCH) { observe(0) }
                delay(10.milliseconds)
            }
            val client = setup.verifiedClient(address)
            assertTrue(setup.proxy.stats().observers >= 4)
            val received = mutableListOf<String>()
            val observation = launch {
                client.observe("coap://10.20.0.7/state").collect { received += it.payloadAsText() }
            }
            delay(1.seconds)
            state.change()
            delay(1.seconds)
            assertEquals(listOf("0", "1"), received, "per peer: $isPerPeer")
            observation.cancel()
        }
    }

    private class State(name: String) : ObservableResource(name) {
        private var value = 0
        override suspend fun handle(context: RequestContext) = CoapResponse.content("$value")

        fun change() {
            value++
            notifyObservers()
        }
    }

    private companion object {
        val PROTECTED = Endpoint.Udp("10.20.0.8", 5683)
    }
}
