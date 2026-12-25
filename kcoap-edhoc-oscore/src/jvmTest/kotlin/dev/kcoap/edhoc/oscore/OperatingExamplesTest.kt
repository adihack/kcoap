package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.oscore.ClientContextResolver
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import io.micrometer.core.instrument.Gauge
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toJavaDuration
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/** The examples of `docs/operating.md`, compiled and run on virtual time. */
@OptIn(ExperimentalCoroutinesApi::class)
class OperatingExamplesTest {
    // ---------------------------------------------------------------- as in the document

    class CoapMetrics(private val registry: MeterRegistry) : EndpointEventListener {
        /** Called on the endpoint's coroutines, so it only counts. */
        override fun onEvent(event: EndpointEvent) {
            when (event) {
                is EndpointEvent.RequestCompleted -> registry.timer(
                    "coap.server.requests",
                    "method", event.method.toString().substringAfter(' '), // GET of "0.01 GET"
                    "resource", event.resourcePath ?: "none",
                    "code", event.responseCode?.toString()?.substringBefore(' ') ?: "none", // 5.00
                ).record(event.duration.toJavaDuration())
                is EndpointEvent.LimitReached -> count("coap.limits", "limit", event.limit)
                is EndpointEvent.SecurityRejected -> count("coap.security.rejected", "reason", event.reason)
                is EndpointEvent.MalformedMessage -> count("coap.messages.malformed", "reason", event.reason)
                is EndpointEvent.MessageRejected -> count("coap.messages.rejected", "reason", event.reason)
                is EndpointEvent.ObserverRemoved -> count("coap.observers.removed", "reason", event.reason)
                is EndpointEvent.TransmissionTimedOut -> registry.counter("coap.transmissions.timedout").increment()
                else -> Unit // new events may come
            }
        }

        /** What [server] holds now, read whenever the registry asks. */
        fun bind(server: CoapServer) {
            gauge("coap.handlers", server) { it.endpoint.stats().runningHandlers }
            gauge("coap.exchanges", server) { it.endpoint.stats().exchanges }
            gauge("coap.deduplication.entries", server) { it.endpoint.stats().deduplicationEntries }
            gauge("coap.message.ids", server) { it.endpoint.stats().reservedMessageIds }
            gauge("coap.connections", server) { it.endpoint.stats().connections }
            gauge("coap.observers", server) { it.stats().observers }
        }

        private fun count(name: String, label: String, value: Enum<*>) =
            registry.counter(name, label, value.name).increment()

        private fun gauge(name: String, server: CoapServer, value: (CoapServer) -> Int) {
            Gauge.builder(name, server) { value(it).toDouble() }.register(registry)
        }
    }

    /** Runs until the process is told to stop, and returns true then; false when the endpoint failed. */
    suspend fun run(server: CoapServer): Boolean {
        Runtime.getRuntime().addShutdownHook(Thread { runBlocking { stop(server) } }) // SIGTERM
        return server.endpoint.awaitClosed().reason == CoapException.Reason.CLOSED
    }

    /** Lets the handlers that run finish, for [patience] at most, and closes [server]. */
    suspend fun stop(server: CoapServer, patience: Duration = 10.seconds) {
        withTimeoutOrNull(patience) {
            while (server.endpoint.stats().runningHandlers > 0) delay(50.milliseconds)
        }
        server.close()
    }

    suspend fun observingClient(
        transport: DatagramTransport,
        scope: CoroutineScope,
        keys: MutableStateFlow<SecurityContext>,
        uri: String,
        config: CoapEndpointConfig,
        show: (CoapResponse) -> Unit,
    ): CoapClient {
        val client = CoapClient(
            transport,
            scope,
            CoapClientConfig { security = OscoreClient(ClientContextResolver { _, _ -> keys.value }) },
            config,
        )
        scope.launch {
            keys.collectLatest { client.observe(uri).collect { show(it) } } // registers again under each new key
        }
        return client
    }

    // ---------------------------------------------------------------- run

    private val crypto = DefaultCryptoBackend()

    private suspend fun context(senderId: Byte, recipientId: Byte) = SecurityContext.derive(
        SecurityContextParameters(
            masterSecret = ByteArray(16) { 7 },
            senderId = byteArrayOf(senderId),
            recipientId = byteArrayOf(recipientId),
        ),
        crypto,
        EphemeralSequenceNumberStore(),
    )

    private fun uriOf(transport: InMemoryTransport) =
        "coap://${transport.localEndpoint.host}:${transport.localEndpoint.port}"

    private fun TestScope.endpointConfig(configure: CoapEndpointConfig.Builder.() -> Unit = {}) = CoapEndpointConfig {
        timeSource = testScheduler.timeSource
        configure()
    }

    @Test
    fun theMetricsCountRequestsRefusalsAndWhatTheServerHolds() = runTest {
        val registry = SimpleMeterRegistry()
        val metrics = CoapMetrics(registry)
        val network = InMemoryNetwork()
        val transport = network.attach()
        val uri = uriOf(transport)
        val contexts = InMemoryContextRepository().apply { add(context(senderId = 1, recipientId = 0)) }
        val config = endpointConfig {
            eventListener = metrics
            maxConcurrentRequests = 1
        }
        val finish = CompletableDeferred<Unit>()
        val serverConfig = CoapServerConfig(security = OscoreServer(contexts))
        val server = CoapServer(transport, backgroundScope, serverConfig, config) {
            resource("lights") { get { CoapResponse.content("on") } }
            resource("slow") {
                get {
                    finish.await()
                    CoapResponse.content("done")
                }
            }
        }
        metrics.bind(server)
        suspend fun client(context: SecurityContext): CoapClient {
            val clientConfig = CoapClientConfig { security = OscoreClient(context) }
            return CoapClient(network.attach(), backgroundScope, clientConfig, endpointConfig())
        }
        val known = client(context(senderId = 0, recipientId = 1))
        val stranger = client(context(senderId = 9, recipientId = 1))

        assertEquals("on", known.get("$uri/lights").payloadAsText())
        assertEquals(CoapCode.NOT_FOUND, known.get("$uri/a-path-the-client-made-up").code)
        assertFailsWith<CoapException> { stranger.get("$uri/lights") }
        val slow = async { known.get("$uri/slow") }
        delay(100.milliseconds)
        assertEquals(1.0, registry.get("coap.handlers").gauge().value())
        val refused = assertFailsWith<CoapException> { known.get("$uri/lights") }
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, refused.response?.code)
        finish.complete(Unit)
        slow.await()

        fun requests(resource: String, code: String) =
            registry.get("coap.server.requests").tags("method", "GET", "resource", resource, "code", code)
                .timer().count()
        assertEquals(1, requests("/lights", "2.05"))
        assertEquals(1, requests("none", "4.04"), "the client's path is no label")
        assertEquals(1.0, registry.get("coap.security.rejected").tag("reason", "VERIFICATION_FAILED").counter().count())
        assertEquals(1.0, registry.get("coap.limits").tag("limit", "CONCURRENT_REQUESTS").counter().count())
        assertTrue(registry.get("coap.deduplication.entries").gauge().value() >= 4.0)
        assertEquals(0.0, registry.get("coap.observers").gauge().value())
        server.close()
    }

    /** "Duplicates decide how many requests a second a UDP server takes": the arithmetic of the document. */
    @Test
    fun requestsUnderOscoreTakeThreeQuartersOfTheEntriesFor247Seconds() = runTest {
        val registry = SimpleMeterRegistry()
        val network = InMemoryNetwork()
        val transport = network.attach()
        val contexts = InMemoryContextRepository().apply { add(context(senderId = 1, recipientId = 0)) }
        val config = endpointConfig {
            eventListener = CoapMetrics(registry)
            maxDeduplicationEntries = 40
        }
        val serverConfig = CoapServerConfig(security = OscoreServer(contexts))
        val server = CoapServer(transport, backgroundScope, serverConfig, config) {
            resource("lights") { get { CoapResponse.content("on") } }
            resource("status") {
                access = AccessPolicy.Public
                get { CoapResponse.content("up") }
            }
        }
        val clientContext = context(senderId = 0, recipientId = 1)
        val clientConfig = CoapClientConfig { security = OscoreClient(clientContext) }
        val known = CoapClient(network.attach(), backgroundScope, clientConfig, endpointConfig())
        val anybody = CoapClient(network.attach(), backgroundScope, endpointConfig = endpointConfig())
        val uri = uriOf(transport)

        repeat(30) { assertEquals("on", known.get("$uri/lights").payloadAsText()) }
        assertNull(withTimeoutOrNull(10.seconds) { known.get("$uri/lights") }, "the 31st is dropped")
        assertTrue(registry.get("coap.limits").tag("limit", "DEDUPLICATION_ENTRIES").counter().count() >= 1.0)
        repeat(100) { assertEquals("up", anybody.get("$uri/status").payloadAsText()) }
        delay(247.seconds)
        assertEquals("on", known.get("$uri/lights").payloadAsText())
        server.close()
    }

    @Test
    fun aClientMovesToANewKeyWithItsObservations() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val transport = network.attach()
        val old = context(senderId = 1, recipientId = 0)
        val contexts = InMemoryContextRepository().apply { add(old) }
        val observers = mutableListOf<EndpointEvent>()
        val config = endpointConfig {
            eventListener = EndpointEventListener { event ->
                if (event is EndpointEvent.ObserverAdded || event is EndpointEvent.ObserverRemoved) observers += event
            }
        }
        var state = "first"
        val lights = object : ObservableResource("lights") {
            override suspend fun handleGet(context: RequestContext) = CoapResponse.content(state)
        }
        val serverConfig = CoapServerConfig(security = OscoreServer(contexts))
        val server = CoapServer(transport, backgroundScope, serverConfig, config) { add(lights) }
        val keys = MutableStateFlow(context(senderId = 0, recipientId = 1))
        val shown = mutableListOf<String>()
        val client = observingClient(
            network.attach(), backgroundScope, keys, "${uriOf(transport)}/lights", endpointConfig(),
        ) { shown += it.payloadAsText() }
        delay(1.seconds)
        assertEquals(listOf("first"), shown)

        contexts.add(context(senderId = 1, recipientId = 2)) // with a Recipient ID of its own
        keys.value = context(senderId = 2, recipientId = 1)
        delay(1.seconds)
        contexts.remove(old)
        state = "second"
        lights.notifyObservers()
        delay(1.seconds)
        assertEquals(listOf("first", "first", "second"), shown)
        assertEquals(1, lights.observerCount, "the registration under the old key is gone: $observers")
        client.close()
        server.close()
    }

    @Test
    fun aHandlerThatRunsWhenTheProcessIsToldToStopStillAnswers() = runTest {
        val network = InMemoryNetwork()
        val transport = network.attach()
        val server = CoapServer(transport, backgroundScope, endpointConfig = endpointConfig()) {
            resource("slow") {
                get {
                    delay(3.seconds)
                    CoapResponse.content("done")
                }
            }
        }
        val uri = uriOf(transport)
        val client = CoapClient(network.attach(), backgroundScope, endpointConfig = endpointConfig())
        val running = async { run(server) }
        val slow = async { client.get("$uri/slow").payloadAsText() }
        delay(1.seconds)
        stop(server)
        assertEquals("done", slow.await())
        assertTrue(running.await(), "stopped on purpose")
        assertTrue(currentTime < 10_000, "it did not wait longer than the handler: $currentTime ms")
    }

    @Test
    fun aHandlerThatDoesNotEndIsWaitedForAsLongAsAskedAndNoLonger() = runTest {
        val network = InMemoryNetwork()
        val transport = network.attach()
        val server = CoapServer(transport, backgroundScope, endpointConfig = endpointConfig()) {
            resource("endless") {
                get {
                    delay(5.minutes)
                    CoapResponse.content("never")
                }
            }
        }
        val client = CoapClient(network.attach(), backgroundScope, endpointConfig = endpointConfig())
        val endless = async { runCatching { client.get("${uriOf(transport)}/endless") } }
        delay(1.seconds)
        stop(server, patience = 4.seconds)
        assertEquals(5_000, currentTime)
        client.close()
        endless.await()
    }

    @Test
    fun aTransportThatFailsIsNoOrderlyEnd() = runTest {
        val transport = InMemoryNetwork().attach()
        val broken = object : DatagramTransport by transport {
            override suspend fun receive(): DatagramEvent {
                delay(1.seconds)
                throw IllegalStateException("the interface went away")
            }
        }
        val server = CoapServer(broken, backgroundScope, endpointConfig = endpointConfig())
        assertFalse(run(server))
    }
}
