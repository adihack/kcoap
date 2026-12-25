package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.EchoValues
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.Signal
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The endpoint under real concurrency: [Stress] runs every test on Dispatchers.Default, a thread pool on
 * the JVM and Kotlin/Native, the event loop on the web. Each iteration builds its own endpoints in the
 * iteration's background scope, on the real clock, and checks invariants that a race would break: every
 * call completes or fails the documented way, nothing is left registered, and the bounds hold.
 */
@OptIn(ExperimentalAtomicApi::class)
class ConcurrencyStressTest {
    /** Collects events from any thread. */
    private class EventLog : EndpointEventListener {
        private val events = AtomicReference<List<EndpointEvent>>(emptyList())

        override fun onEvent(event: EndpointEvent) {
            while (true) {
                val current = events.load()
                if (events.compareAndSet(current, current + event)) return
            }
        }

        fun all(): List<EndpointEvent> = events.load()
    }

    private class Gauge : ObservableResource("gauge") {
        private val value = AtomicInt(0)

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("${value.load()}")

        fun change() {
            value.addAndFetch(1)
            notifyObservers()
        }
    }

    /** Logs only what went wrong; the endpoints here start and stop hundreds of times. */
    private val quietLogs = LoggerFactory(LogConfig.build { level = LogLevel.WARN })
    private val quiet = CoapEndpointConfig { loggerFactory = quietLogs }

    private fun uriOf(server: CoapServer, path: String): String =
        "coap://127.0.0.1:${(server.endpoint.transport as InMemoryTransport).localEndpoint.port}$path"

    private fun assertClosedOr(result: Result<Any?>, success: (Any?) -> Unit) {
        result.fold(success) { error ->
            val coap = assertIs<CoapException>(error, "only the endpoint's own failure: $error")
            assertEquals(CoapException.Reason.CLOSED, coap.reason, coap.message)
        }
    }

    @Test
    fun closeRacingRequestsNeverHangsAndLeavesNothingRegistered() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 40) {
            val network = InMemoryNetwork()
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) { resource("r") { get { CoapResponse.content("ok") } } }
            val endpoint = CoapEndpoint(network.attach(), background, quiet)
            val client = CoapClient(endpoint)
            val uri = uriOf(server, "/r")
            val requests = List(6) { suspend { client.get(uri).payloadAsText() } }

            val results = Stress.race<Any>(*requests.toTypedArray(), { endpoint.close() })
            results.dropLast(1).forEach { result -> assertClosedOr(result) { assertEquals("ok", it) } }
            assertTrue(endpoint.isClosed)
            assertEquals(0, endpoint.exchangeCount(), "no exchange registered after the drain")
            assertClosedOr(runCatching { client.get(uri) }) { fail("a request after close() succeeded") }
        }
    }

    @Test
    fun closeRacingObserveCollectorsEndsEveryOneOfThem() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 30) {
            val network = InMemoryNetwork()
            val gauge = Gauge()
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) { add(gauge) }
            val client = CoapClient(network.attach(), background, endpointConfig = quiet)
            val uri = uriOf(server, "/gauge")
            val collectors = List(4) { suspend { client.observe(uri).toList() } }

            val results = Stress.race<Any>(*collectors.toTypedArray(), {
                delay(1)
                client.endpoint.close()
            })
            results.dropLast(1).forEach { result -> assertClosedOr(result) { } }
            assertEquals(0, client.observationCount())
        }
    }

    /** A writer per resource, readers of all and clearCache() at once, on one client whose cache has room for four of the six. */
    @Test
    fun aResponseCacheServesNothingOlderThanAWriteAndStaysWithinItsBounds() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 15) {
            val network = InMemoryNetwork()
            val writes = List(6) { AtomicInt(0) }
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) {
                writes.forEachIndexed { index, count ->
                    resource("r$index") {
                        get { CoapResponse.content("${count.load()}") }
                        put {
                            count.addAndFetch(1)
                            CoapResponse.changed()
                        }
                    }
                }
            }
            val config = CoapClientConfig { responseCache = ResponseCacheConfig(maxEntries = 4) }
            val client = CoapClient(network.attach(), background, config, quiet)
            val store = checkNotNull(client.caching).store
            val writers = writes.indices.map { index ->
                async {
                    repeat(20) { round ->
                        client.put(uriOf(server, "/r$index"))
                        val seen = client.get(uriOf(server, "/r$index")).payloadAsText().toInt()
                        assertEquals(round + 1, seen, "the one writer of r$index reads what it wrote")
                    }
                }
            }
            val others = List(4) { reader ->
                async {
                    repeat(40) { round ->
                        client.get(uriOf(server, "/r${(reader + round) % writes.size}"))
                        if (round % 10 == reader) client.clearCache()
                        assertTrue(store.sizes().entries <= 4)
                    }
                }
            }
            (writers + others).awaitAll()

            assertEquals(0, store.sizes().fills, "every request that is over left the list of those under way")
            client.clearCache()
            assertEquals(0 to 0L, store.sizes().let { it.entries to it.bytes })
            client.close()
        }
    }

    @Test
    fun observationRegistryStaysWithinItsBoundsUnderConcurrentChurn() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 15) {
            val network = InMemoryNetwork()
            val gauge = Gauge()
            val bound = 5
            val server = CoapServer(network.attach(), background, CoapServerConfig(maxObservers = bound, maxObserversPerResource = bound), quiet) {
                add(gauge)
            }
            val uri = uriOf(server, "/gauge")
            val clients = List(8) { CoapClient(network.attach(), background, endpointConfig = quiet) }
            val highest = AtomicInt(0)
            val changer = launch {
                while (isActive) {
                    gauge.change()
                    val count = gauge.observerCount
                    if (count > highest.load()) highest.store(count)
                    delay(1)
                }
            }

            val received = clients.map { client -> async { client.observe(uri).take(3).toList() } }.awaitAll()
            changer.cancel()
            // Registered clients got three states; refused ones a single plain response (RFC 7641 §4.1).
            assertTrue(received.all { it.size == 3 || (it.size == 1 && it.single().options.observe == null) }, "$received")
            assertTrue(highest.load() <= bound, "at most $bound observers, saw ${highest.load()}")
            withTimeoutOrNull(10.seconds) { while (gauge.observerCount > 0) delay(5) }
                ?: fail("${gauge.observerCount} observers still registered after their clients stopped")
        }
    }

    /** A registration and the removal of its resource, without a lock between them: one of the two sees the other. */
    @Test
    fun removingAResourceRacingItsRegistrationsLeavesNoObserver() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 60) {
            val network = InMemoryNetwork()
            val gauge = Gauge()
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) { add(gauge) }
            val uri = uriOf(server, "/gauge")
            val clients = List(6) { CoapClient(network.attach(), background, endpointConfig = quiet) }

            val observers = clients.map { client -> suspend { client.observe(uri).toList().last().code } }
            val results = Stress.race<Any>(*observers.toTypedArray(), { checkNotNull(server.root.remove("gauge")) })

            // Every observe ends: with the 4.04 of the removal or of a missing path, or with a plain first response.
            results.dropLast(1).forEach { assertTrue(it.getOrThrow() in setOf(CoapCode.NOT_FOUND, CoapCode.CONTENT), "$it") }
            assertEquals(0, server.stats().observers)
            assertEquals(0, gauge.observerCount)
        }
    }

    @Test
    fun theConnectionPoolOpensOneConnectionPerPeerForConcurrentRequests() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 20) {
            val connections = InMemoryConnections(chunkSize = 7)
            val ports = listOf(5683, 5684, 5685)
            for (port in ports) {
                CoapServer(listOf(connections.listen(port)), background, endpointConfig = quiet) { resource("r") { get { CoapResponse.content("$port") } } }
            }
            val events = EventLog()
            val config = CoapEndpointConfig {
                eventListener = events
                loggerFactory = quietLogs
                reliable = ReliableTransportConfig(idleTimeout = null)
            }
            val client = CoapClient(listOf(connections.connector), background, endpointConfig = config)

            val answers = List(24) { i -> async { ports[i % 3] to client.get("coap+tcp://127.0.0.1:${ports[i % 3]}/r").payloadAsText() } }.awaitAll()
            answers.forEach { (port, answer) -> assertEquals("$port", answer) }
            val opened = events.all().filterIsInstance<EndpointEvent.ConnectionOpened>().filter { it.isInitiator }
            assertEquals(ports.size, opened.size, "one connection per peer: $opened")
            client.close()
        }
    }

    @Test
    fun reliableConnectionsServeRequestsThatRaceTheirIdleRelease() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 20) {
            val connections = InMemoryConnections(chunkSize = 7)
            CoapServer(listOf(connections.listen(5683)), background, endpointConfig = quiet) { resource("r") { get { CoapResponse.content("ok") } } }
            val config = CoapEndpointConfig {
                loggerFactory = quietLogs
                reliable = ReliableTransportConfig(idleTimeout = 2.milliseconds, releaseTimeout = 50.milliseconds)
            }
            val client = CoapClient(listOf(connections.connector), background, endpointConfig = config)

            repeat(4) {
                val answers = List(6) { async { client.get("coap+tcp://127.0.0.1:5683/r").payloadAsText() } }.awaitAll()
                assertEquals(List(6) { "ok" }, answers)
                delay((it % 3).toLong())
            }
            client.close()
        }
    }

    @Test
    fun closeRacingConnectionSetupFailsTheWaitingRequestsAndClosesEveryConnection() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 30) {
            val connections = InMemoryConnections()
            CoapServer(listOf(connections.listen(5683)), background, endpointConfig = quiet) { resource("r") { get { CoapResponse.content("ok") } } }
            val client = CoapClient(listOf(connections.connector), background, endpointConfig = quiet)
            val requests = List(4) { suspend { client.get("coap+tcp://127.0.0.1:5683/r").payloadAsText() } }

            val results = Stress.race<Any>(*requests.toTypedArray(), { client.endpoint.close() })
            results.dropLast(1).forEach { result ->
                result.onFailure { error ->
                    val reason = assertIs<CoapException>(error, "only the endpoint's own failure: $error").reason
                    assertTrue(reason == CoapException.Reason.CLOSED || reason == CoapException.Reason.CONNECTION_CLOSED, "$reason")
                }
            }
            assertEquals(0, client.endpoint.exchangeCount())
            withTimeoutOrNull(5.seconds) {
                while (!connections.connections().filter { !it.isAccepted }.all { it.isClosed }) delay(5)
            } ?: fail("a connection stayed open after close() raced its setup")
        }
    }

    @Test
    fun requestsAtTheSameTimeGetEchoValuesThatAreAllFresh() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 200) {
            val values = EchoValues()

            val handedOut = Stress.race(*Array(8) { suspend { values.current(1.minutes, TimeSource.Monotonic) } }).map { it.getOrThrow() }

            assertTrue(handedOut.all { values.isFresh(it, 1.minutes) }, "none is lost to another drawn at the same time")
            assertEquals(1, values.size)
        }
    }

    /** A registration and the end of its connection at the same time: one of the two sees the other. */
    @Test
    fun aConnectionThatClosesRacingItsRegistrationLeavesNoObserver() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 100) {
            val connections = InMemoryConnections()
            val gauge = Gauge()
            val server = CoapServer(listOf(connections.listen(5683)), background, endpointConfig = quiet) { add(gauge) }
            val registration = CoapMessage.request(CoapCode.GET) {
                token = byteArrayOf(1)
                options {
                    observe(0)
                    uriPath("gauge")
                }
            }
            val clients = List(4) { connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)) as InMemoryByteStream }
            for (client in clients) client.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, true).toMessage()))

            clients.map { client ->
                async {
                    Stress.race<Any>({ client.write(ReliableMessageCodec.Tcp.encode(registration)) }, { client.close() })
                }
            }.awaitAll()
            withTimeoutOrNull(5.seconds) {
                while (server.stats().observers > 0 || server.endpoint.stats().let { it.connections + it.runningHandlers } > 0) delay(1)
            } ?: fail("${server.stats().observers} observers are left of connections that closed")
        }
    }
}
