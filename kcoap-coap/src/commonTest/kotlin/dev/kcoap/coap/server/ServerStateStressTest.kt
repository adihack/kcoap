package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** What a server keeps about its clients, changed for many of them at once on real threads. */
@OptIn(ExperimentalAtomicApi::class)
class ServerStateStressTest {
    private val quiet = CoapEndpointConfig { loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.WARN }) }

    private val strict = CoapServerConfig(amplification = AmplificationPolicy.ALL_RESPONSES)
    private fun verification() = AddressVerification(strict, challengeLifetime = 247.seconds, report = {})

    /** RFC 7641 §4.1: every registration is listed and counted once, and every cancelled one leaves nothing. */
    @Test
    fun observersThatComeAndGoAtOnceAreCountedExactly() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 15, parallelism = 2, timeout = 60.seconds) {
            val network = InMemoryNetwork()
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) {
                resource("gauge") {
                    observable()
                    get { CoapResponse.content("1") }
                }
            }
            val port = (server.endpoint.transport as InMemoryTransport).localEndpoint.port
            val clients = List(THREADS) { CoapClient(network.attach(), background, endpointConfig = quiet) }
            val peers = clients.map { (it.endpoint.transport as InMemoryTransport).localEndpoint }

            val collectors = Stress.race(
                *Array(THREADS * EACH) {
                    suspend {
                        val first = CompletableDeferred<CoapResponse>()
                        val values = clients[it % THREADS].observe("coap://127.0.0.1:$port/gauge?${it / THREADS}")
                        val collector = background.launch { values.collect { value -> first.complete(value) } }
                        first.await()
                        collector
                    }
                },
            ).map { it.getOrThrow() }
            assertEquals(THREADS * EACH, server.observations.size)
            assertEquals(peers.map { EACH }, peers.map { server.observations.count(it) })

            collectors.forEach { it.cancel() }
            while (server.observations.size > 0) delay(1)
            assertEquals(peers.map { 0 }, peers.map { server.observations.count(it) })
        }
    }

    /**
     * RFC 7641 §1.3: an observer sees the state move forward only and ends at the latest one, however many threads
     * change it while the handler that reads it takes its time.
     */
    @Test
    fun rfc7641Section1_3ChangesAtOnceNeverTakeAnObserverBack() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 25, timeout = 60.seconds) {
            val network = InMemoryNetwork()
            val state = AtomicInt(0)
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) {
                resource("state") {
                    observable()
                    get {
                        val value = state.load()
                        if (value % 2 == 1) delay(1)
                        CoapResponse.content("$value")
                    }
                }
            }
            val port = (server.endpoint.transport as InMemoryTransport).localEndpoint.port
            val client = CoapClient(network.attach(), background, endpointConfig = quiet)
            val resource = server.root.child("state") as ObservableResource
            val seen = ArrayList<Int>()
            Stress.race<Any>(
                {
                    client.observe("coap://127.0.0.1:$port/state")
                        .map { it.payloadAsText().toInt() }
                        .onEach { seen += it }
                        .first { it == THREADS * EACH }
                },
                *Array(THREADS) {
                    suspend {
                        repeat(EACH) {
                            state.addAndFetch(1)
                            resource.notifyObservers()
                            delay(1)
                        }
                    }
                },
            ).forEach { it.getOrThrow() }
            assertEquals(seen.sorted(), seen)
        }
    }

    /** RFC 7641 §3.6: a client that takes back a registration still being answered is heard, whoever else registers. */
    @Test
    fun rfc7641Section3_6RegistrationsTakenBackAtOnceAreAllNoticed() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 40, parallelism = 1) {
            val registry = CoapServer(InMemoryNetwork().attach(), background, endpointConfig = quiet).observations
            Stress.race(
                *Array(THREADS) { part ->
                    suspend {
                        val peer = Endpoint.Udp("192.0.2.$part", 5683)
                        repeat(100) {
                            val token = byteArrayOf(it.toByte())
                            val registration = registry.begin(peer, token, identity = null)
                            registry.remove(peer, token, identity = null, ObserverRemoved.Reason.DEREGISTERED)
                            assertTrue(registration.isDeregistered, "$peer, $it")
                            registry.end(registration)
                        }
                    }
                },
            ).forEach { it.getOrThrow() }
        }
    }

    /** RFC 9175 §2.4 item 3: requests of a client at once get one Echo value, each kept response goes out once. */
    @Test
    fun rfc9175Section2_4ConcurrentChallengesOfOneAddressShareOneValue() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 1_000) {
            val verification = verification()
            val peer = Endpoint.Udp("192.0.2.1", 5683)
            val request = CoapMessage.request(CoapCode.POST) { options { uriPath("r") } }
            val kept = List(THREADS) { AddressVerification.Withheld(request, CoapResponse.content("done $it")) }

            val values = Stress.race(
                *Array(THREADS) { suspend { verification.challenge(peer, Duration.ZERO, kept[it]) } },
            ).map { it.getOrThrow() }
            for (value in values) assertContentEquals(values.first(), value)

            val taken = Stress.race(
                *Array(THREADS) { suspend { verification.takeWithheld(peer, request, Duration.ZERO) } },
            ).map { it.getOrThrow()?.payloadAsText() }
            assertEquals(kept.map { it.response.payloadAsText() }.toSet(), taken.toSet())
            assertNull(verification.takeWithheld(peer, request, Duration.ZERO))
        }
    }

    /** Every address that returns its own value is verified, whoever else is challenged at the same moment. */
    @Test
    fun addressesVerifiedAtOnceAreAllKept() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 40, parallelism = 1) {
            val verification = verification()
            val peers = List(THREADS) { part -> List(100) { Endpoint.Udp("192.0.2.$part", 1024 + it) } }
            Stress.race(
                *Array(THREADS) {
                    suspend {
                        for (peer in peers[it]) {
                            val echo = verification.challenge(peer, Duration.ZERO)
                            assertTrue(verification.verify(peer, echo, Duration.ZERO), "$peer returned its value")
                        }
                    }
                },
            ).forEach { it.getOrThrow() }
            assertEquals(THREADS * 100 to 0, verification.sizes())
            for (peer in peers.flatten()) assertTrue(verification.verify(peer, null, Duration.ZERO), "$peer stays")
        }
    }

    private companion object {
        const val THREADS = 4
        const val EACH = 6
    }
}
