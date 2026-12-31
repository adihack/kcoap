package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * The limits for requests in progress (`ProxySlots`): what is refused, who gives way, and that every place comes back.
 */
class ProxyLimitsTest {
    private suspend fun TestScope.setup(configure: ForwardProxyConfig.Builder.() -> Unit): ProxyFixture {
        val setup = proxied {
            verifiesClientAddresses = false
            exchangeTimeout = 1.minutes
            configure()
        }
        for (host in 1..9) {
            setup.origin(Endpoint.Udp("10.20.1.$host", 5683)) {
                resource("never") { get { awaitCancellation() } }
                resource("now") { get { CoapResponse.content("now") } }
            }
        }
        return setup
    }

    private val ProxyFixture.limits: List<Limit>
        get() = stack.events.filterIsInstance<EndpointEvent.LimitReached>().map { it.limit }

    /** Starts a request that no server ends, and lets it take its place. */
    private suspend fun TestScope.hold(client: CoapClient, origin: Int): Deferred<CoapResponse> =
        async { client.get("coap://10.20.1.$origin/never") }.also { delay(2.seconds) }

    private suspend fun ProxyFixture.clientAt(host: Int, port: Int = 4000) =
        client(Endpoint.Udp("198.51.100.$host", port))

    @Test
    fun aClientHasALimitWhateverItsPort() = runTest {
        val setup = setup { maxExchangesPerClient = 2 }
        val held = List(2) { hold(setup.clientAt(1, 4000 + it), origin = it + 1) }
        val refused = setup.clientAt(1, 4002).get("coap://10.20.1.3/now")
        assertEquals(CoapCode.TOO_MANY_REQUESTS, refused.code)
        assertEquals(5, refused.options.maxAge)
        assertEquals(listOf(Limit.PROXIED_EXCHANGES_PER_CLIENT), setup.limits)
        assertEquals("now", setup.clientAt(2).get("coap://10.20.1.3/now").payloadAsText(), "another client")

        assertEquals(List(2) { CoapCode.GATEWAY_TIMEOUT }, held.map { it.await().code })
        assertEquals("now", setup.clientAt(1, 4003).get("coap://10.20.1.3/now").payloadAsText())
        setup.assertIdle()
    }

    @Test
    fun aServerHasALimitForAllClients() = runTest {
        val setup = setup { maxExchangesPerOrigin = 2 }
        val held = List(2) { hold(setup.clientAt(it + 1), origin = 1) }
        val third = setup.clientAt(3)
        val refused = third.get("coap://10.20.1.1/now")
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, refused.code)
        assertEquals(5, refused.options.maxAge)
        assertEquals(listOf(Limit.PROXIED_EXCHANGES_PER_ORIGIN), setup.limits)
        assertEquals("now", third.get("coap://10.20.1.2/now").payloadAsText(), "another server")
        held.forEach { it.await() }
        setup.assertIdle()
    }

    @Test
    fun thereIsALimitInAll() = runTest {
        val setup = setup { maxExchanges = 3 }
        val held = List(3) { hold(setup.clientAt(it + 1), origin = it + 1) }
        assertEquals(3, setup.proxy.stats().proxiedExchanges)
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, setup.clientAt(4).get("coap://10.20.1.4/now").code)
        assertEquals(listOf(Limit.PROXIED_EXCHANGES), setup.limits)
        held.forEach { it.await() }
        setup.assertIdle()
    }

    /** One client cannot take all places for good: whoever has the most gives one to a client that has fewer. */
    @Test
    fun theClientWithTheMostGivesItsOldestPlace() = runTest {
        for (isPerOrigin in listOf(true, false)) {
            val setup = setup { if (isPerOrigin) maxExchangesPerOrigin = 4 else maxExchanges = 4 }
            val greedy = setup.clientAt(1)
            val held = List(4) { hold(greedy, origin = if (isPerOrigin) 1 else it + 1) }
            assertEquals("now", setup.clientAt(2).get("coap://10.20.1.1/now").payloadAsText())
            runCurrent()
            assertEquals(listOf(true, false, false, false), held.map { it.isCompleted })
            assertEquals(CoapCode.SERVICE_UNAVAILABLE, held[0].await().code)
            held.forEach { it.await() }
            setup.assertIdle()
        }
    }

    /** Sends a protected request for the server at [origin] in the name of a client that knows nothing of it. */
    private suspend fun ProxyFixture.forge(host: Int, origin: String) = stack.network.spoof(
        Endpoint.Udp("203.0.113.$host", 5000), ProxyFixture.PROXY,
        UdpMessageCodec.encode(
            CoapMessage.request(CoapCode.POST) {
                type = CoapMessageType.CON
                messageId = host
                token = byteArrayOf(host.toByte())
                options { proxyUri("coap://$origin").oscore(byteArrayOf(9, 0, 1)) }
                payload = ByteArray(20)
            },
        ),
    )

    /** Who has shown its address gets a place from those who have not, which one attacker can be in any number. */
    @Test
    fun unverifiedClientsGiveWay() = runTest {
        val setup = setup {
            verifiesClientAddresses = true
            maxExchanges = 4
            maxUnverifiedExchanges = 3
        }
        for (host in 1..3) {
            setup.origin(Endpoint.Udp("10.20.2.$host", 5683)) { resource("never") { get { awaitCancellation() } } }
        }
        // Servers that never answer an OSCORE message, so that the places stay taken.
        setup.stack.network.filter =
            { it.from != ProxyFixture.INSIDE || it.to !in (1..4).map { host -> Endpoint.Udp("10.20.1.$host", 5683) } }
        for (host in 1..20) setup.forge(host, "10.20.1.${host % 4 + 1}")
        delay(1.seconds)
        assertEquals(3, setup.proxy.stats().proxiedExchanges, "forged addresses have a share of their own")
        assertTrue(Limit.PROXIED_EXCHANGES in setup.limits)

        val held = List(3) { hold(setup.clientAt(it + 1), origin = 5 + it) }
        assertEquals(4, setup.proxy.stats().proxiedExchanges)
        assertTrue(held.none { it.isCompleted }, "verified clients took the places of forged ones")
        assertEquals("now", setup.clientAt(4).get("coap://10.20.1.9/now").payloadAsText())
        held.forEach { it.await() }
        delay(5.minutes)
        setup.assertIdle()
    }

    /**
     * And not the other way round: each forged address is a client without a single place, but that gives it no claim to
     * one of a client that has shown its address, neither in all nor at one server.
     */
    @Test
    fun unverifiedClientsTakeNoPlaceOfAVerifiedOne() = runTest {
        for (isPerOrigin in listOf(true, false)) {
            val setup = setup {
                verifiesClientAddresses = true
                if (isPerOrigin) maxExchangesPerOrigin = 4 else maxExchanges = 4
            }
            val client = setup.clientAt(1)
            val held = List(4) { hold(client, origin = if (isPerOrigin) 1 else it + 1) }
            for (host in 1..20) setup.forge(host, "10.20.1.1")
            delay(1.seconds)
            assertTrue(held.none { it.isCompleted }, "$isPerOrigin")
            assertEquals(4, setup.proxy.stats().proxiedExchanges)
            assertEquals(List(4) { CoapCode.GATEWAY_TIMEOUT }, held.map { it.await().code })
            setup.assertIdle()
        }
    }

    /** What somebody sends in the name of a client takes nothing of what that client may have in progress. */
    @Test
    fun aForgedAddressDoesNotCountForItsOwner() = runTest {
        val setup = setup {
            verifiesClientAddresses = true
            maxExchangesPerClient = 1
        }
        setup.scriptedOrigin { null }
        setup.forge(1, "10.20.0.7")
        delay(1.seconds)
        assertEquals(1, setup.proxy.stats().proxiedExchanges)
        val owner = setup.client(Endpoint.Udp("203.0.113.1", 4000))
        assertEquals("now", owner.get("coap://10.20.1.1/now").payloadAsText())
        delay(5.minutes)
        setup.assertIdle()
    }

    /**
     * RFC 7252 §4.5: nothing acted on a request that the proxy refuses, so remembering it takes no room from others,
     * whatever its method.
     */
    @Test
    fun refusedRequestsLeaveRoomForOthers() = runTest {
        val stack = StackFixture(this)
        val bounded = stack.endpointConfig().toBuilder().apply { maxDeduplicationEntries = 40 }.build()
        val setup = proxied(stack = stack, endpointConfig = bounded)
        setup.origin { resource("r") { post { CoapResponse.changed() } } }
        val raw = setup.raw()
        withTimeout(1.minutes) {
            repeat(200) {
                val refused = raw.ask(CoapCode.POST) { options { proxyUri("coap://192.0.2.99/r") } }
                assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, refused.code)
            }
        }
        assertEquals(CoapCode.CHANGED, setup.client().post("coap://10.20.0.7/r", ByteArray(1)).code)
        assertEquals(emptyList(), setup.limits)
    }

    /** A flood of requests that nobody answers leaves nothing behind. */
    @Test
    fun aFloodIsBoundedAndPasses() = runTest {
        val setup = setup {
            maxExchanges = 20
            maxUnverifiedExchanges = 20
        }
        setup.scriptedOrigin { null }
        for (index in 1..2_000) {
            val message = CoapMessage.request(CoapCode.GET) {
                type = CoapMessageType.CON
                messageId = index
                token = byteArrayOf(index.toByte(), (index shr 8).toByte())
                options { proxyUri("coap://10.20.${100 + index % 50}.7/$index") }
            }
            setup.stack.network.spoof(
                Endpoint.Udp("203.0.${index / 250}.${index % 250 + 1}", 5000), ProxyFixture.PROXY,
                UdpMessageCodec.encode(message),
            )
            assertTrue(setup.proxy.stats().proxiedExchanges <= 20)
        }
        runCurrent()
        assertEquals(20, setup.proxy.stats().proxiedExchanges)
        assertTrue(setup.upstream.stats().exchanges <= 20, "${setup.upstream.stats()}")
        delay(10.minutes)
        setup.assertIdle()
        assertEquals(0, setup.upstream.stats().exchanges)
    }
}
