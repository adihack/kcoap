package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.Gateway
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ServerMessageSecurity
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
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.CoapScheme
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
        val contexts: List<SecurityContext>,
        /** Where the clients are, if on datagrams. */
        val addresses: List<Endpoint.Udp>,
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
     * each, which the server has from before a restart if it [isRestored]. The clients are on datagrams, or on the
     * connections of [front]. With [namesProxy] every request goes to the proxy by itself.
     */
    private suspend fun TestScope.setup(
        clients: Int = 1,
        isRestored: Boolean = false,
        front: InMemoryLink.Connections? = null,
        namesProxy: Boolean = true,
        renewObservations: Boolean = true,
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
        val proxy = Gateway.start(backgroundScope, network, testScheduler.timeSource, uri, front, configure = configure)
        val own = mutableListOf<SecurityContext>()
        val addresses = mutableListOf<Endpoint.Udp>()
        val protected = List(clients) { index ->
            val client = byteArrayOf(0x0a, index.toByte())
            val server = byteArrayOf(0x0b)
            val atServer = SecurityContextParameters(secret, server, client)
            contexts.add(if (isRestored) restoredContext(atServer, crypto) else ephemeralContext(atServer, crypto))
            val context = ephemeralContext(SecurityContextParameters(secret, client, server), crypto).also { own += it }
            val clientConfig = CoapClientConfig {
                security = OscoreClient(context)
                if (namesProxy) this.proxy = proxy.uri
                this.renewObservations = renewObservations
            }
            val side = front?.client()
            val datagrams = if (side == null) network.attach().also { addresses += it.localEndpoint } else null
            CoapClient(
                CoapEndpoint(backgroundScope, config(20 + index), datagrams, side?.connectors.orEmpty()), clientConfig,
            )
        }
        return Setup(network, origin, uri, proxy, protected, own, addresses, counter, stored)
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

    /**
     * RFC 8323 §6: BERT is between two neighbours. A block inside the protection goes on to the server, which is on UDP
     * and must refuse it (RFC 7959 §2.2), so a client on a connection uses none for a server behind a proxy.
     */
    @Test
    fun rfc8323Section6AClientOnAConnectionSendsNoBertBlocksToAServerOnDatagrams() = runTest {
        for (scheme in listOf(CoapScheme.COAP_TCP, CoapScheme.COAP_WS)) {
            for (namesProxy in listOf(true, false)) {
                val front = InMemoryLink.Connections(InMemoryConnections(), scheme)
                val setup = setup(front = front, namesProxy = namesProxy)
                val client = setup.clients.single()
                val target = CoapUri.parse(setup.uri)
                // Or the application does what CoapClientConfig.proxy does.
                val base = if (namesProxy) setup.uri else setup.proxy.uri.toString().removeSuffix("/")
                val route: CoapRequest.Builder.() -> Unit = {
                    if (!namesProxy) options { proxyScheme("coap").uriHost(target.host).uriPort(target.port) }
                }
                for (size in listOf(8_300, 9_000, 20_000)) {
                    val body = ByteArray(size) { (it % 251).toByte() }
                    val answer = client.put("$base/big", body, configure = route)
                    assertEquals(CoapCode.CHANGED, answer.code, "$scheme $namesProxy $size ${answer.payloadAsText()}")
                    assertContentEquals(body, setup.stored.last())
                    assertContentEquals(body, client.get("$base/big", route).payload)
                }
                setup.assertIdle()
            }
        }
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
        val setup = setup(clients = 2, renewObservations = false)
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
     * RFC 7641 §3.3.1: the proxy cannot tell that a protected registration is an older one sent again, and neither can the
     * server. So the client ends that, and no observers pile up at the server of a resource that never changes.
     */
    @Test
    fun anObservationThatRegistersAgainLeavesNothingBehind() = runTest {
        val setup = setup()
        val received = mutableListOf<String>()
        val job = backgroundScope.launch {
            setup.clients.single().observe("${setup.uri}/counter").collect { received += it.payloadAsText() }
        }
        delay(1.seconds)
        repeat(60) {
            delay(1.minutes)
            assertTrue(setup.counter.observerCount <= 2, "${setup.counter.observerCount} after $it minutes")
        }
        val registrations = setup.toServer.filter { it.options.observe == 0L }
        assertTrue(registrations.size in 48..56, "${registrations.size}")
        assertEquals(registrations.size - 1, setup.toServer.count { it.options.observe == 1L })
        assertEquals(listOf("secret-0"), received)
        setup.counter.change()
        delay(1.minutes)
        assertEquals(listOf("secret-0", "secret-1"), received)
        assertEquals(1, setup.counter.observerCount)
        assertEquals(1, setup.proxy.server.stats().proxiedObservations)

        job.cancel()
        delay(5.minutes)
        assertEquals(0, setup.counter.observerCount)
        setup.assertIdle()
    }

    /**
     * That the server protects its answer to a deregistration does not say that it came from the client. Here somebody
     * sends a request of another client of the server, with the address and the token of the one that observes.
     */
    @Test
    fun aRequestOfSomebodyElseEndsNoObservation() = runTest {
        val setup = setup(clients = 2)
        val received = mutableListOf<String>()
        val job = launch {
            setup.clients.first().observe("${setup.uri}/counter").collect { received += it.payloadAsText() }
        }
        delay(1.seconds)
        val registration = setup.proxy.clientSide.first { it.options.observe == 0L }
        val target = CoapUri.parse(setup.uri)
        val other = CoapMessage.request(CoapCode.GET) {
            options { proxyScheme("coap").uriHost(target.host).uriPort(target.port).uriPath("counter") }
        }
        val origin = Endpoint.Udp(target.host, target.port)
        val sealed = OscoreClient(setup.contexts.last()).protectRequest(other, origin, 1152)
        val forged = checkNotNull(sealed).message.toBuilder().apply {
            type = CoapMessageType.NON
            code = CoapCode.FETCH
            messageId = 900
            token = registration.token
            options { observe(1) }
        }.build()
        val proxy = Endpoint.Udp(setup.proxy.uri.host, setup.proxy.uri.port)
        setup.network.spoof(setup.addresses.first(), proxy, UdpMessageCodec.encode(forged))
        delay(1.seconds)
        val answer = setup.proxy.serverSide.last { it.isResponse && it.tokenHex == setup.toServer.first().tokenHex }
        assertTrue(answer.options.oscore != null && answer.options.observe == null, "protected, and no notification")

        repeat(3) {
            setup.counter.change()
            delay(1.minutes)
        }
        assertEquals(listOf("secret-0", "secret-1", "secret-2", "secret-3"), received)
        assertEquals(1, setup.proxy.server.stats().proxiedObservations)
        assertEquals(1, setup.counter.observerCount)
        job.cancel()
        delay(1.seconds)
        assertEquals(0, setup.counter.observerCount)
        setup.assertIdle()
    }

    /**
     * An application that ends ends all it observes at once, more than the proxy has places for in one server. What it
     * refuses to pass on is over for the client all the same.
     */
    @Test
    fun observationsThatEndAtOnceAllEndAtTheProxy() = runTest {
        for (scheme in listOf(null, CoapScheme.COAP_TCP)) {
            val setup = setup(front = scheme?.let { InMemoryLink.Connections(InMemoryConnections(), it) })
            val client = setup.clients.single()
            val jobs = List(20) {
                delay(1.seconds)
                launch { client.observe("${setup.uri}/counter?$it").collect {} }
            }
            delay(1.seconds)
            assertEquals(20, setup.proxy.server.stats().proxiedObservations)
            setup.network.conditions = LinkConditions(latency = 100.milliseconds)
            jobs.forEach { it.cancel() }
            // Soon enough for the connection to be open still, which would end them too. Over UDP they go one by one.
            delay(30.seconds)
            val refused = setup.proxy.clientSide.count { it.code == CoapCode.SERVICE_UNAVAILABLE }
            assertEquals(if (scheme == null) 0 else 12, refused)
            setup.assertIdle()
        }
    }

    /**
     * A Confirmable request that wants no response is over for the client with its ACK (RFC 7967). That one is from the
     * proxy, which waits a second for the server: what comes later, such as that the server lost the context
     * (Appendix B.2), nobody hears. The next request with a response does.
     */
    @Test
    fun silentRequestsHearOfALostContextOnlyIfTheServerIsQuick() = runTest {
        for (latency in listOf(200.milliseconds, 600.milliseconds)) {
            val network = InMemoryNetwork(backgroundScope, Random(1))
            fun config(seed: Int) = CoapEndpointConfig {
                timeSource = testScheduler.timeSource
                random = Random(seed)
            }
            val parameters = SecurityContextParameters(secret, byteArrayOf(10), byteArrayOf(11))
            fun started() = OscoreServer(
                ServerRederivation(
                    listOf(SecurityContextParameters(secret, byteArrayOf(11), byteArrayOf(10))), crypto,
                    testScheduler.timeSource,
                ),
            )
            var security = started()
            val current = object : ServerMessageSecurity {
                override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint) =
                    security.unprotectRequest(request, peer)
            }
            val stored = mutableListOf<String>()
            val transport = network.attach()
            val endpoint = CoapEndpoint(backgroundScope, config(1), transport)
            CoapServer(endpoint, CoapServerConfig(security = current)) {
                resource("log") {
                    get { CoapResponse.content("${stored.size}") }
                    put {
                        stored += payloadAsText()
                        CoapResponse.changed()
                    }
                }
            }
            val uri = transport.localEndpoint.let { "coap://${it.host}:${it.port}" }
            val gateway = Gateway.start(backgroundScope, network, testScheduler.timeSource, uri)
            val clientConfig = CoapClientConfig {
                this.security = OscoreClient(ClientRederivation(parameters, crypto, testScheduler.timeSource))
                proxy = gateway.uri
            }
            val client = CoapClient(CoapEndpoint(backgroundScope, config(2), network.attach()), clientConfig)
            suspend fun store(text: String) {
                val request = CoapRequest.Builder(CoapCode.PUT, CoapUri.parse("$uri/log"))
                assertNull(client.send(request.apply { payload = text.encodeToByteArray() }.build()))
                delay(1.minutes)
            }
            assertEquals("0", client.get("$uri/log").payloadAsText())
            network.conditions = LinkConditions(latency = latency)
            store("before")
            security = started()
            store("after")
            assertEquals(if (latency < 500.milliseconds) listOf("before", "after") else listOf("before"), stored)

            assertEquals(CoapCode.CONTENT, client.get("$uri/log").code)
            store("later")
            assertEquals("later", stored.last())
        }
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
