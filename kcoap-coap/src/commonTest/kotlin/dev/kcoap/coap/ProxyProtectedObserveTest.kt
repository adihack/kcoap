package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.INSIDE
import dev.kcoap.coap.ProxyFixture.Companion.ORIGIN
import dev.kcoap.coap.ProxyFixture.Companion.PROXY
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.ProxyPolicy
import dev.kcoap.coap.server.ProxyRequest
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * Observing through the proxy under OSCORE (RFC 8613 §4.1.3.5, §10): only the two ends know what is said, so the proxy
 * can neither share an observation, nor end one at the server, nor turn a registration into a request.
 */
class ProxyProtectedObserveTest {
    /** A server that takes OSCORE messages, which nobody on the way can read, and answers each on its own. */
    private suspend fun ProxyFixture.protectingOrigin(address: Endpoint.Udp = ORIGIN) =
        scriptedOrigin(address) { request ->
            CoapMessage.response(request, if (request.isObservation) CoapCode.CONTENT else CoapCode.CHANGED) {
                options {
                    oscore(byteArrayOf())
                    if (request.isObservation) observe(1)
                }
                payload = "answer to ${request.payload.decodeToString()}".encodeToByteArray()
            }
        }

    private val CoapMessage.isObservation: Boolean get() = options.observe == 0L

    /** Asks the server at [host] on token 05, with what looks like OSCORE to everybody but its server. */
    private suspend fun ProxyFixture.Raw.askProtected(
        observe: Long?,
        text: String,
        host: String = ORIGIN.host,
        method: CoapCode = CoapCode.FETCH,
        configure: OptionSet.Builder.() -> Unit = {},
    ): CoapMessage = ask(method) {
        token = byteArrayOf(5)
        options {
            proxyUri("coap://$host").oscore(byteArrayOf(9, 1, 1))
            observe?.let { observe(it) }
            configure()
        }
        payload = text.encodeToByteArray()
    }

    /** What the server at [host] got, in order. */
    private fun ProxyFixture.bodiesAt(host: String): List<String> =
        stack.traffic.filter { it.from == INSIDE && it.to == Endpoint.Udp(host, 5683) }.mapNotNull { it.message }
            .filter { it.isRequest }.distinctBy { it.messageId }.map { it.payload.decodeToString() }

    /** How many observers the proxy has, and how many observations of its own. */
    private val ProxyFixture.held: Pair<Int, Int>
        get() = proxy.stats().run { observers to proxiedObservations }

    /**
     * RFC 8613 §4.1.3.5.1: a proxy cannot make a deregistration that the server takes, so the one of the client goes
     * on, on the token that the server knows. Its answer is protected too and goes back.
     */
    @Test
    fun rfc8613Section4_1_3_5_1AProtectedDeregistrationReachesTheServer() = runTest {
        val setup = proxied()
        setup.protectingOrigin()
        val raw = setup.raw()
        val registered = raw.askProtected(observe = 0, "first")
        assertEquals("answer to first", registered.payload.decodeToString())
        assertNotNull(registered.options.observe)
        assertEquals(1, setup.proxy.stats().proxiedObservations)

        val end = raw.askProtected(observe = 1, "second")
        assertEquals("answer to second", end.payload.decodeToString())
        assertNull(end.options.observe)
        val (registration, deregistration) = setup.forwarded
        assertEquals(1, deregistration.options.observe)
        assertEquals("second", deregistration.payload.decodeToString())
        assertEquals(registration.tokenHex, deregistration.tokenHex)
        delay(1.seconds)
        setup.assertIdle()
    }

    /**
     * RFC 8613 §4.1.3.1: the Max-Age outside a protected message says nothing of the state in it, so it goes on as
     * the server wrote it, however long the notification waited. For others it counts down
     * (`ProxyObserveTest`).
     */
    @Test
    fun rfc8613Section4_1_3_1TheOuterMaxAgeStays() = runTest {
        val setup = proxied()
        lateinit var registration: CoapMessage
        fun protectedState(number: Long) = CoapMessage.response(registration, CoapCode.CONTENT) {
            options { oscore(byteArrayOf()).observe(number).maxAge(100) }
            payload = "$number".encodeToByteArray()
        }
        val origin = setup.scriptedOrigin {
            registration = it
            protectedState(1)
        }
        val raw = setup.raw()
        assertEquals(100, raw.askProtected(observe = 0, "first").options.maxAge)
        for (number in 2..3) {
            val notification = protectedState(number.toLong()).toBuilder().apply {
                type = CoapMessageType.NON
                messageId = number
            }.build()
            origin.send(INSIDE, UdpMessageCodec.encode(notification))
            delay(1.milliseconds)
        }
        val first = raw.receive()
        assertEquals("2" to 100L, first.payload.decodeToString() to first.options.maxAge)
        assertEquals(CoapMessageType.CON, first.type)
        delay(1500.milliseconds)
        val ack = CoapMessage.empty(CoapMessageType.ACK, first.messageId)
        raw.transport.send(PROXY, UdpMessageCodec.encode(ack))
        val second = raw.receive()
        assertEquals("3" to 100L, second.payload.decodeToString() to second.options.maxAge)
    }

    /**
     * RFC 8613 §10: the proxy "SHALL bypass caching". Somebody who recorded a registration sends it from another
     * address: the server has to see it, and refuse it as a replay, and nothing the client was told goes there.
     */
    @Test
    fun aCopiedRegistrationSharesNothingWithTheOneItCopies() = runTest {
        val setup = proxied()
        var registrations = 0
        setup.scriptedOrigin { request ->
            if (request.isObservation && registrations++ > 0) {
                CoapMessage.response(request, CoapCode.UNAUTHORIZED) { payload = "Replay detected".encodeToByteArray() }
            } else {
                CoapMessage.response(request, CoapCode.CONTENT) {
                    options { oscore(byteArrayOf()).observe(1) }
                    payload = "for the client".encodeToByteArray()
                }
            }
        }
        val client = setup.raw()
        assertEquals("for the client", client.askProtected(observe = 0, "registration").payload.decodeToString())
        val copy = setup.raw().askProtected(observe = 0, "registration")
        assertEquals("Replay detected", copy.payload.decodeToString())
        assertEquals(2, registrations)
        assertEquals(1, setup.proxy.stats().proxiedObservations)
    }

    /** RFC 8613 §4.1.3.5.1: whoever does not protect it ends the observation here and not at the server. */
    @Test
    fun aPlainDeregistrationDoesNotGoToAServerThatWouldRefuseIt() = runTest {
        val setup = proxied()
        setup.protectingOrigin()
        val raw = setup.raw()
        raw.askProtected(observe = 0, "first")
        raw.ask {
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7").observe(1) }
        }
        delay(1.seconds)
        assertEquals(emptyList(), setup.forwarded.filter { it.options.observe == 1L })
        setup.assertIdle()
    }

    /** What a request asks for is decided for the server that it names, whatever its token belongs to. */
    @Test
    fun aDeregistrationForAnotherServerGoesToThatOne() = runTest {
        val setup = proxied()
        setup.protectingOrigin()
        setup.protectingOrigin(OTHER)
        val raw = setup.raw()
        raw.askProtected(observe = 0, "for 7")
        val answer = raw.askProtected(observe = 1, "for 8", OTHER.host)
        assertEquals("answer to for 8", answer.payload.decodeToString())
        assertEquals(listOf("for 7"), setup.bodiesAt(ORIGIN.host))
        assertEquals(listOf("for 8"), setup.bodiesAt(OTHER.host))
        assertEquals(1 to 1, setup.held, "it ends nothing that another server has")
        raw.askProtected(observe = 1, "the end")
        assertEquals(listOf("for 7", "the end"), setup.bodiesAt(ORIGIN.host))
        delay(1.seconds)
        setup.assertIdle()
    }

    /**
     * The policy says who may ask which server for what. A deregistration goes to the server of the observation, so it
     * is no way to one with a request that the policy refuses there.
     */
    @Test
    fun aDeregistrationIsNoWayRoundThePolicy() = runTest {
        for (isWithdrawn in listOf(false, true)) {
            var isPermitted = true
            val network = ProxyTargets { network("10.20.0.0/16") }
            val setup = proxied(
                object : ProxyPolicy by network {
                    override suspend fun permitsTarget(request: ProxyRequest) =
                        request.target.host != ORIGIN.host || (isPermitted && request.method == CoapCode.FETCH)
                },
            )
            setup.protectingOrigin()
            setup.protectingOrigin(OTHER)
            val raw = setup.raw()
            raw.askProtected(observe = 0, "permitted")
            isPermitted = !isWithdrawn
            assertEquals(
                CoapCode.PROXYING_NOT_SUPPORTED,
                raw.askProtected(observe = null, "refused", method = CoapCode.DELETE).code,
            )
            for (method in listOf(CoapCode.DELETE, CoapCode.POST, CoapCode.FETCH)) {
                raw.askProtected(observe = 1, "around $method", OTHER.host, method)
            }
            assertEquals(listOf("permitted"), setup.bodiesAt(ORIGIN.host))
            assertEquals(3, setup.bodiesAt(OTHER.host).size)
        }
    }

    /** Observe is defined for GET and FETCH (RFC 8132 §2.4), and for the whole of one. */
    @Test
    fun whatIsNoWholeDeregistrationLeavesTheObservationAsItIs() = runTest {
        val setup = proxied()
        val origin = setup.protectingOrigin()
        val raw = setup.raw()
        raw.askProtected(observe = 0, "registration")
        raw.askProtected(observe = 1, "a POST", method = CoapCode.POST)
        val block = raw.askProtected(observe = 1, "x".repeat(64)) { block1(BlockOption(0, true, 2)) }
        assertEquals(CoapCode.CONTINUE, block.code)
        val later = raw.askProtected(observe = 1, "later") { block2(BlockOption(1, false, 2)) }
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, later.code)
        delay(48.hours)
        assertEquals(1 to 1, setup.held)

        val registration = setup.forwarded.first()
        val notification = CoapMessage.response(registration, CoapCode.CONTENT) {
            type = CoapMessageType.NON
            messageId = 7
            options { oscore(byteArrayOf()).observe(2) }
            payload = "still observed".encodeToByteArray()
        }
        origin.send(INSIDE, UdpMessageCodec.encode(notification))
        assertEquals("still observed", raw.receive().payload.decodeToString())
        raw.askProtected(observe = 1, "the end")
        delay(1.seconds)
        setup.assertIdle()
    }

    /**
     * RFC 8613 §4.1.3.5.1: only the client can end the observation. The proxy cannot tell a deregistration of somebody
     * else's, but the server can, and its answer to one that it does not take is not protected.
     */
    @Test
    fun aForgedDeregistrationEndsNothing() = runTest {
        val setup = proxied()
        lateinit var registration: CoapMessage
        fun state(number: Long) = CoapMessage.response(registration, CoapCode.CONTENT) {
            options { oscore(byteArrayOf()).observe(number) }
            payload = "state $number".encodeToByteArray()
        }

        fun notification(number: Long) = UdpMessageCodec.encode(
            state(number).toBuilder().apply {
                type = CoapMessageType.NON
                messageId = number.toInt()
            }.build(),
        )
        lateinit var origin: InMemoryTransport
        origin = setup.scriptedOrigin { request ->
            if (request.options.observe == 0L) registration = request
            when (request.payload.decodeToString()) {
                "registration" -> state(1)
                "forged" -> {
                    // On its way before the answer, on the same token: it is no answer to the deregistration.
                    origin.send(INSIDE, notification(2))
                    CoapMessage.response(request, CoapCode.BAD_REQUEST) {
                        payload = "Decryption failed".encodeToByteArray()
                    }
                }
                else -> CoapMessage.response(request, CoapCode.CHANGED) { options { oscore(byteArrayOf()) } }
            }
        }
        val address = Endpoint.Udp("198.51.100.4", 4000)
        val raw = setup.raw(address)
        assertEquals("state 1", raw.askProtected(observe = 0, "registration").payload.decodeToString())
        val forged = CoapMessage.request(CoapCode.FETCH) {
            type = CoapMessageType.NON
            messageId = 900
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7").observe(1).oscore(byteArrayOf(9, 0, 7)) }
            payload = "forged".encodeToByteArray()
        }
        setup.stack.network.spoof(address, PROXY, UdpMessageCodec.encode(forged))
        delay(1.seconds)
        assertEquals(1 to 1, setup.held)
        origin.send(INSIDE, notification(3))
        val received = List(3) {
            val message = raw.receive()
            if (message.type == CoapMessageType.CON) {
                val ack = CoapMessage.empty(CoapMessageType.ACK, message.messageId)
                raw.transport.send(PROXY, UdpMessageCodec.encode(ack))
            }
            message.payload.decodeToString()
        }
        assertEquals(setOf("state 2", "Decryption failed", "state 3"), received.toSet())

        val end = raw.askProtected(observe = 1, "the client's")
        assertEquals(CoapCode.CHANGED, end.code)
        delay(1.seconds)
        setup.assertIdle()
    }

    /** A server that does not answer says nothing about the observation either. */
    @Test
    fun aDeregistrationWithoutAnAnswerIsATimeout() = runTest {
        val setup = proxied()
        lateinit var origin: InMemoryTransport
        origin = setup.scriptedOrigin { request ->
            if (request.options.observe == 0L) {
                CoapMessage.response(request, CoapCode.CONTENT) { options { oscore(byteArrayOf()).observe(1) } }
            } else {
                origin.send(INSIDE, UdpMessageCodec.encode(CoapMessage.empty(CoapMessageType.ACK, request.messageId)))
                null
            }
        }
        val raw = setup.raw()
        raw.askProtected(observe = 0, "registration")
        assertEquals(CoapCode.GATEWAY_TIMEOUT, raw.askProtected(observe = 1, "the end").code)
        assertEquals(1 to 1, setup.held)
        setup.proxy.close()
        delay(1.seconds)
        setup.assertIdle()
    }

    /**
     * RFC 8613 §4.1.3.5.1: "An intermediary node removing the Outer Observe 0 option does not change the registration
     * request to a request without the Observe option". So the client would believe that it observes. It is refused
     * instead, before the server hears of it, and by the proxy itself, whoever has no place for it.
     */
    @Test
    fun aRegistrationWithoutAPlaceIsRefused() = runTest {
        val limits = listOf<Pair<(ForwardProxy) -> CoapServerConfig, ForwardProxyConfig.Builder.() -> Unit>>(
            Pair({ CoapServerConfig(proxy = it) }, { maxObservations = 1 }),
            Pair({ CoapServerConfig(proxy = it) }, { maxObservationsPerOrigin = 1 }),
            Pair({ CoapServerConfig(maxObserversPerPeer = 1, proxy = it) }, { }),
            Pair({ CoapServerConfig(maxObservers = 1, proxy = it) }, { }),
        )
        for ((serverConfig, configure) in limits) {
            val setup = proxied(serverConfig = serverConfig) {
                verifiesClientAddresses = false
                configure()
            }
            val counters = List(2) { StateResource("c$it") }
            setup.origin(config = CoapServerConfig(security = ServerSide())) { counters.forEach { add(it) } }
            val client = setup.client { security = ClientSide() }
            val received = mutableListOf<String>()
            val job = launch { client.observe("coap://10.20.0.7/c0").collect { received += it.payloadAsText() } }
            delay(1.seconds)
            val forwarded = setup.forwarded.size
            val refusal = assertFailsWith<CoapException> { client.observe("coap://10.20.0.7/c1").toList() }.response
            assertEquals(CoapCode.SERVICE_UNAVAILABLE, refusal?.code)
            assertEquals(5, refusal?.options?.maxAge)
            assertEquals(forwarded, setup.forwarded.size)
            assertEquals(listOf(1, 0), counters.map { it.observerCount })
            assertEquals("state 0", client.get("coap://10.20.0.7/c1").payloadAsText(), "without Observe it goes on")

            counters[0].change(1)
            delay(1.seconds)
            assertEquals(listOf("state 0", "state 1"), received)
            job.cancel()
            delay(1.seconds)
            setup.assertIdle()
            assertEquals("state 0", client.observe("coap://10.20.0.7/c1").first().payloadAsText())
            delay(1.seconds)
        }
    }

    /** The places may go while the server is being asked. Then its answer is not one to pass on. */
    @Test
    fun aRegistrationThatLosesItsPlaceIsRefusedToo() = runTest {
        val setup = proxied(serverConfig = { CoapServerConfig(maxObservers = 1, proxy = it) })
        setup.scriptedOrigin { request ->
            delay(1.seconds)
            CoapMessage.response(request, CoapCode.CONTENT) {
                options { oscore(byteArrayOf()).observe(1) }
                payload = "registered".encodeToByteArray()
            }
        }
        val answers = List(2) { setup.raw() }.map { async { it.askProtected(observe = 0, "registration") } }.awaitAll()
        assertEquals(setOf(CoapCode.CONTENT, CoapCode.SERVICE_UNAVAILABLE), answers.map { it.code }.toSet())
        val refusal = answers.single { it.code != CoapCode.CONTENT }
        assertEquals(null to 5L, refusal.options.oscore to refusal.options.maxAge)
        delay(1.seconds)
        assertEquals(1 to 1, setup.held)
    }

    /** What the proxy cannot send in one message, or not keep, cannot be observed through it. */
    @Test
    fun aRegistrationOrStateThatIsTooLargeIsRefused() = runTest {
        val setup = proxied(upstreamDatagramSize = 300)
        val body = ByteArray(70_000)
        setup.scriptedOrigin { request ->
            val number = request.options.block2?.number ?: 0
            val from = (number * 128).toInt()
            CoapMessage.response(request, CoapCode.CONTENT) {
                options {
                    oscore(byteArrayOf())
                    if (number == 0L) observe(1)
                    block2(BlockOption(number, from + 128 < body.size, 3))
                }
                payload = body.copyOfRange(from, minOf(from + 128, body.size))
            }
        }
        val raw = setup.raw()
        val tooLarge = raw.askProtected(observe = 0, "x".repeat(600))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, tooLarge.code)
        assertEquals(emptyList(), setup.forwarded)

        val state = raw.askProtected(observe = 0, "a large state")
        assertEquals(CoapCode.BAD_GATEWAY, state.code)
        delay(1.seconds)
        setup.assertIdle()
    }

    /** A resource with a state that a test changes. */
    private class StateResource(name: String) : ObservableResource(name) {
        private var state = 0
        override suspend fun handle(context: RequestContext) = CoapResponse.content("state $state")

        fun change(newState: Int) {
            state = newState
            notifyObservers()
        }
    }

    private companion object {
        val OTHER = Endpoint.Udp("10.20.0.8", 5683)
    }
}
