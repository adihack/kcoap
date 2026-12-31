package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.Gateway
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.proxiedOrigin
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * OSCORE from end to end through kcoap's own forward proxy, which has no key (RFC 8613 §10), with real cryptography.
 * EDHOC on the same way is in kcoap-edhoc-oscore (`EdhocThroughProxyTest`).
 */
class OscoreThroughProxyTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()

    private class Counter : ObservableResource("counter") {
        var value = 0

        override suspend fun handle(context: RequestContext) = CoapResponse.content("secret-$value")

        fun change() {
            value++
            notifyObservers()
        }
    }

    private class Setup(
        val network: InMemoryNetwork,
        val origin: CoapServer,
        val uri: String,
        val proxy: Gateway,
        val clients: List<CoapClient>,
        val counter: Counter,
        val stored: List<ByteArray>,
    ) {
        /** The requests that reached the server, each once. */
        val toServer: List<CoapMessage> get() = proxy.serverSide.filter { it.isRequest }.distinctBy { it.messageId }

        fun assertIdle() {
            val stats = proxy.server.stats()
            assertEquals(0, stats.proxiedExchanges, "requests being forwarded")
            assertEquals(0, stats.proxiedObservations, "observations of the proxy")
            assertEquals(0, stats.observers, "observers of the proxy")
        }
    }

    /**
     * A server with `/big`, which keeps what is PUT to it, and `/counter`; the proxy; and [clients] with a context
     * each, which the server has from before a restart if it [isRestored].
     */
    private suspend fun TestScope.setup(
        clients: Int = 1,
        isRestored: Boolean = false,
        configure: ForwardProxyConfig.Builder.() -> Unit = {},
    ): Setup {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        fun config(seed: Int) = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(seed)
        }
        val contexts = InMemoryContextRepository()
        val stored = mutableListOf<ByteArray>()
        val counter = Counter()
        val transport = network.attach()
        val origin = CoapServer(
            CoapEndpoint(backgroundScope, config(1), transport),
            CoapServerConfig(security = OscoreServer(contexts)),
        ) {
            add(counter)
            resource("big") {
                get { CoapResponse.content(stored.last()) }
                put {
                    stored += payload
                    CoapResponse.changed()
                }
            }
        }
        val uri = transport.localEndpoint.let { "coap://${it.host}:${it.port}" }
        val proxy = Gateway.start(backgroundScope, network, testScheduler.timeSource, uri, configure = configure)
        val protected = List(clients) { index ->
            val client = byteArrayOf(0x0a, index.toByte())
            val server = byteArrayOf(0x0b)
            val atServer = SecurityContextParameters(secret, server, client)
            contexts.add(if (isRestored) restoredContext(atServer, crypto) else ephemeralContext(atServer, crypto))
            val context = ephemeralContext(SecurityContextParameters(secret, client, server), crypto)
            val clientConfig = CoapClientConfig {
                security = OscoreClient(context)
                this.proxy = proxy.uri
            }
            CoapClient(CoapEndpoint(backgroundScope, config(20 + index), network.attach()), clientConfig)
        }
        return Setup(network, origin, uri, proxy, protected, counter, stored)
    }

    /**
     * RFC 8613 §10: "The proxy ... forwards the message without processing the OSCORE option". Bodies of several blocks
     * go both ways, with the blocks inside the protection.
     */
    @Test
    fun theProxySeesNothingButTheServersAddress() = runTest {
        val setup = setup()
        val client = setup.clients.single()
        val body = "confidential".repeat(400).encodeToByteArray()

        assertEquals(CoapCode.CHANGED, client.put("${setup.uri}/big?part=1", body).code)
        assertContentEquals(body, client.get("${setup.uri}/big").payload)

        assertContentEquals(body, setup.stored.single())
        val outside = setOf(
            CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.PROXY_SCHEME, CoapOptions.OSCORE,
            CoapOptions.HOP_LIMIT,
        ).map { it.number }
        for (message in setup.proxy.clientSide + setup.proxy.serverSide) {
            assertEquals(emptyList(), message.options.map { it.number } - outside.toSet(), "$message")
            assertTrue("confidential" !in message.payload.decodeToString(), "$message")
        }
        assertTrue(setup.toServer.all { it.options.oscore != null && it.options.proxyScheme == null })
        assertTrue(setup.toServer.all { it.options.hopLimit == 16 })
        setup.assertIdle()
    }

    /** RFC 8613 §4.1.3.5: the server and the client check the notifications, and the proxy only passes them on. */
    @Test
    fun rfc8613Section4_1_3_5NotificationsComeThroughAndTheClientsOwnDeregistrationEndsThem() = runTest {
        val setup = setup(clients = 2)
        val received = List(2) { mutableListOf<String>() }
        val jobs = setup.clients.mapIndexed { index, client ->
            backgroundScope.launch {
                client.observe("${setup.uri}/counter").collect { received[index] += it.payloadAsText() }
            }
        }
        delay(1.seconds)
        repeat(3) {
            setup.counter.change()
            delay(1.seconds)
        }

        val all = listOf("secret-0", "secret-1", "secret-2", "secret-3")
        assertEquals(listOf(all, all), received)
        // Nobody else can read what is for one client, so each has a registration of its own.
        assertEquals(2, setup.proxy.server.stats().proxiedObservations)
        assertEquals(2, setup.counter.observerCount)

        jobs.first().cancel()
        delay(1.seconds)
        assertEquals(1, setup.counter.observerCount)
        setup.counter.change()
        delay(1.seconds)
        assertEquals("secret-4", received[1].last())
        assertEquals(all, received[0])

        jobs.last().cancel()
        delay(1.seconds)
        assertEquals(0, setup.counter.observerCount)
        val ends = setup.toServer.filter { it.options.observe == 1L }
        assertEquals(2, ends.size, "one deregistration of each client")
        assertTrue(ends.all { it.options.oscore != null }, "which the server can verify")
        setup.assertIdle()
    }

    /**
     * RFC 8613 §4.1.3.2: "Different servers SHALL have different security contexts". Behind a proxy they all have its
     * address, and these two have one Uri-Host as well, so the context is the one for [proxiedOrigin], as the KDoc of
     * [ClientRederivation] shows it.
     */
    @Test
    fun rfc8613Section4_1_3_2EachServerBehindOneProxyHasAContextOfItsOwn() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        fun config(seed: Int) = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(seed)
        }
        val uris = listOf(5683, 5684).map { port -> "coap://192.0.2.7:$port" }
        val servers = uris.mapIndexed { index, uri ->
            val secretOfServer = ByteArray(16) { index.toByte() }
            val port = CoapUri.parse(uri).port
            val clients = ServerRederivation(
                listOf(SecurityContextParameters(secretOfServer, byteArrayOf(1), byteArrayOf(0))), crypto,
            )
            CoapServer(
                CoapEndpoint(backgroundScope, config(index), network.attach(Endpoint.Udp("192.0.2.7", port))),
                CoapServerConfig(security = OscoreServer(clients)),
            ) { resource("port") { get { CoapResponse.content("$port") } } }
            val parameters = SecurityContextParameters(secretOfServer, byteArrayOf(0), byteArrayOf(1))
            CoapUri.parse(uri) to ClientRederivation(parameters, crypto)
        }.toMap()
        val gateway = Gateway.start(
            backgroundScope, network, testScheduler.timeSource, uris.first(), others = uris.drop(1),
        )
        val asked = mutableSetOf<Pair<Endpoint, String?>>()
        val resolver = ClientContextResolver { proxy, request ->
            asked += proxy to request.options.uriHost
            servers[request.proxiedOrigin(proxy)]?.contextFor(proxy, request)
        }
        val client = CoapClient(
            CoapEndpoint(backgroundScope, config(20), network.attach()),
            CoapClientConfig {
                security = OscoreClient(resolver)
                proxy = gateway.uri
            },
        )

        for (uri in uris + uris) assertEquals(uri.substringAfterLast(':'), client.get("$uri/port").payloadAsText())

        assertEquals("192.0.2.7", asked.single().second, "nothing else tells the two apart")
        val unknown = assertFailsWith<CoapException> { client.get("coap://192.0.2.7:5685/port") }
        assertEquals(CoapException.Reason.SECURITY, unknown.reason)
    }

    /**
     * RFC 8613 §4.1.3.5.1: the proxy cannot make a deregistration that the server takes. When a client is gone without
     * a word, the proxy forgets the token, and the server learns it from the Reset to its next notification (RFC 7641
     * §3.6).
     */
    @Test
    fun aClientThatIsGoneEndsItsObservationAtTheServer() = runTest {
        val setup = setup(clients = 2)
        val received = List(2) { mutableListOf<String>() }
        val jobs = setup.clients.mapIndexed { index, client ->
            backgroundScope.launch {
                // The one that goes ends its own collector with it.
                runCatching { client.observe("${setup.uri}/counter").collect { received[index] += it.payloadAsText() } }
            }
        }
        delay(1.seconds)
        setup.clients.first().endpoint.close()
        repeat(2) {
            setup.counter.change()
            delay(5.minutes)
        }

        assertEquals(1, setup.counter.observerCount)
        assertEquals(1, setup.proxy.server.stats().proxiedObservations)
        assertEquals(emptyList(), setup.toServer.filter { it.options.observe == 1L }, "the proxy made none up")
        assertEquals("secret-2", received[1].last(), "the other client has its own")
        jobs.forEach { it.cancel() }
        delay(1.seconds)
        assertEquals(0, setup.counter.observerCount)
        setup.assertIdle()
    }

    /**
     * On both sides of the proxy messages get lost, come twice and overtake each other. The proxy repeats what it lost
     * itself, and never sends a protected request twice as a new one, which the server would take for a replay.
     */
    @Test
    fun survivesLossOnBothSides() = runTest {
        val setup = setup(clients = 2)
        setup.network.conditions =
            LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = 10.milliseconds, jitter = 40.milliseconds)
        val seen = List(2) { mutableListOf<Int>() }
        val jobs = setup.clients.mapIndexed { index, client ->
            backgroundScope.launch {
                client.observe("${setup.uri}/counter").collect {
                    seen[index] += it.payloadAsText().removePrefix("secret-").toInt()
                }
            }
        }
        delay(2.minutes)
        val bodies = List(2) { index -> ByteArray(5_000) { (it * 7 + index).toByte() } }
        setup.clients.mapIndexed { index, client ->
            launch {
                repeat(3) {
                    assertEquals(CoapCode.CHANGED, client.put("${setup.uri}/big", bodies[index]).code)
                    val stored = client.get("${setup.uri}/big").payload
                    assertTrue(bodies.any { it.contentEquals(stored) }, "one of the two bodies, whole")
                }
            }
        }
        repeat(10) {
            setup.counter.change()
            delay(5.seconds)
        }
        delay(5.minutes)

        assertEquals(6, setup.stored.size, "each upload ran once")
        for (values in seen) {
            assertEquals(10, values.last())
            assertEquals(values.sorted(), values, "never an older state after a newer one")
        }
        jobs.forEach { it.cancel() }
        delay(5.minutes)
        setup.network.conditions = LinkConditions()
        setup.counter.change()
        delay(5.minutes)
        assertEquals(0, setup.counter.observerCount)
        setup.assertIdle()
    }

    /** RFC 8613 Appendix B.1.2: the challenge of a server that was restarted is for the client, which answers it. */
    @Test
    fun rfc8613AppendixB_1_2ARestartedServerChallengesTheClientThroughTheProxy() = runTest {
        val setup = setup(isRestored = true)

        assertEquals(CoapCode.CHANGED, setup.clients.single().put("${setup.uri}/big", byteArrayOf(1)).code)

        assertEquals(2, setup.toServer.size, "the request, and again with Echo inside")
        assertEquals(1, setup.stored.size)
        assertTrue(setup.toServer.all { it.options.echo == null })
        setup.assertIdle()
    }

    private fun measurement(setup: Setup): CoapRequest =
        CoapRequest.Builder(CoapCode.PUT, CoapUri.parse("${setup.uri}/big")).payload("21.5").build()

    /**
     * RFC 8613 §4.1.3.6: "The client MAY set the Outer No-Response value to 26 ... if the Inner value is set to 26".
     * So the proxy does not wait two minutes for an answer that never comes, for every measurement of a sensor.
     */
    @Test
    fun rfc8613Section4_1_3_6TheProxyIsToldThatNoResponseIsWanted() = runTest {
        val setup = setup()
        val request = measurement(setup)

        assertNull(setup.clients.single().send(request))
        delay(1.seconds)

        assertContentEquals("21.5".encodeToByteArray(), setup.stored.single())
        assertEquals(26, setup.toServer.single().options.noResponse)
        setup.assertIdle()
    }

    /** Without an answer the client would never prove that it is there, and no measurement would arrive. */
    @Test
    fun aChallengeComesThroughToAClientThatWantsNoResponse() = runTest {
        val setup = setup(isRestored = true)
        val request = measurement(setup)

        assertNull(setup.clients.single().send(request))
        delay(1.seconds)

        assertContentEquals("21.5".encodeToByteArray(), setup.stored.single())
        setup.assertIdle()
    }

    /** RFC 8613 §7.4: the replay window is the server's, so a request that somebody recorded only gets that far. */
    @Test
    fun rfc8613Section7_4AReplayThroughTheProxyIsRefusedByTheServer() = runTest {
        val setup = setup { verifiesClientAddresses = false }
        setup.clients.single().put("${setup.uri}/big", byteArrayOf(1))
        val recorded = setup.proxy.clientSide.first { it.options.oscore != null && it.isRequest }

        val thief = setup.network.attach()
        val proxy = Endpoint.Udp(setup.proxy.uri.host, setup.proxy.uri.port)
        thief.send(proxy, UdpMessageCodec.encode(recorded.toBuilder().apply { messageId = 9 }.build()))
        val answer = UdpMessageCodec.decode((thief.receive() as DatagramEvent.Received).datagram)

        assertEquals(CoapCode.UNAUTHORIZED, answer.code)
        assertEquals(1, setup.stored.size)
        setup.assertIdle()
    }

    /** What the proxy says itself is not protected, so the client believes nothing in it but does not wait longer. */
    @Test
    fun anErrorOfTheProxyItselfEndsTheRequestUnverified() = runTest {
        val setup = setup { requestTimeout = 1.minutes }
        val client = setup.clients.single()
        val refused = assertFailsWith<CoapException> { client.get("coap://192.0.2.99/counter") }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, refused.reason)
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, refused.response?.code)

        setup.origin.endpoint.close()
        val silent = assertFailsWith<CoapException> { client.get("${setup.uri}/counter") }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, silent.reason)
        assertEquals(CoapCode.GATEWAY_TIMEOUT, silent.response?.code)
        setup.assertIdle()
    }
}
