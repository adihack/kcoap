package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.QBlockCapabilities
import dev.kcoap.coap.stack.QBlockCapabilities.Capability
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
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest

/** Block-wise transfers (RFC 7959) at the same time, on real threads: no body takes a block of another. */
@OptIn(ExperimentalAtomicApi::class)
class BlockwiseStressTest {
    private val quiet = CoapEndpointConfig { loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.WARN }) }
    private val smallBlocks = CoapClientConfig { preferredBlockSize = BLOCK }

    /** Every byte says whose body it is and which block. */
    private fun body(owner: Int) = ByteArray(BLOCKS * BLOCK) { (owner * BLOCKS + it / BLOCK).toByte() }

    /**
     * Two uploads at once from each of several clients to one resource, which answers each with its body turned around:
     * the client keeps its own two apart by Request-Tag (RFC 9175 §3), and the server keeps all of them apart.
     */
    @Test
    fun rfc9175Section3BodiesToOneResourceAtOnceStayWhole() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 25, parallelism = 2, timeout = 60.seconds) {
            val network = InMemoryNetwork()
            val server = CoapServer(network.attach(), background, endpointConfig = quiet) {
                resource("turn") { post { CoapResponse(CoapCode.CHANGED, payload = payload.reversedArray()) } }
            }
            val port = (server.endpoint.transport as InMemoryTransport).localEndpoint.port
            val clients = List(CLIENTS) { CoapClient(network.attach(), background, smallBlocks, quiet) }

            val answers = Stress.race(
                *Array(2 * CLIENTS) { suspend { clients[it / 2].post("coap://127.0.0.1:$port/turn", body(it)) } },
            ).map { it.getOrThrow() }

            for ((owner, answer) in answers.withIndex()) {
                assertEquals(CoapCode.CHANGED, answer.code, "body $owner")
                assertContentEquals(body(owner).reversedArray(), answer.payload, "body $owner")
            }
        }
    }

    /** What the clients of one endpoint learn about many servers at once is all kept, and nothing beyond the bound. */
    @Test
    fun whatIsLearntAboutManyServersAtOnceIsKept() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 60, parallelism = 1) {
            val roomy = QBlockCapabilities()
            val tight = QBlockCapabilities(maxEntries = 16)
            val servers = List(CLIENTS) { part -> List(150) { Endpoint.Udp("192.0.2.$part", 1024 + it) } }
            Stress.race(
                *Array(CLIENTS) {
                    suspend {
                        for (server in servers[it]) {
                            roomy.put(server, isProtected = false, Capability.SUPPORTED, until = 1.hours, Duration.ZERO)
                            tight.put(server, isProtected = false, Capability.SUPPORTED, until = 1.hours, Duration.ZERO)
                        }
                    }
                },
            ).forEach { it.getOrThrow() }
            val kept = servers.flatten().filter { roomy.get(it, isProtected = false, Duration.ZERO) != null }
            assertEquals(servers.flatten(), kept)
            assertEquals(16, tight.size())
        }
    }

    /** RFC 9177 §4.1: requests to a server at once share the one probe that asks whether it takes Q-Block. */
    @Test
    fun rfc9177Section4_1RequestsAtOnceShareOneProbe() = runTest(timeout = 2.minutes) {
        val probes = AtomicInt(0)
        Stress.run(iterations = ROUNDS, timeout = 60.seconds) {
            val network = InMemoryNetwork()
            val withQBlock = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true))
            val server = CoapServer(network.attach(), background, withQBlock, quiet) {
                resource("r") { get { CoapResponse.content("ok") } }
                resource("probe") {
                    get {
                        probes.addAndFetch(1)
                        // Long enough for every request to find the probe under way.
                        delay(100)
                        CoapResponse.content("")
                    }
                }
            }
            val port = (server.endpoint.transport as InMemoryTransport).localEndpoint.port
            val probing = CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.PROBE, probePath = "/probe") }
            val client = CoapClient(network.attach(), background, probing, quiet)
            Stress.race(*Array(2 * CLIENTS) { suspend { client.get("coap://127.0.0.1:$port/r") } })
                .forEach { assertEquals("ok", it.getOrThrow().payloadAsText()) }
        }
        // One more is allowed: a thread may stand still between its two looks for longer than the probe takes.
        assertTrue(probes.load() in ROUNDS..ROUNDS + 1, "${probes.load()} probes of $ROUNDS servers")
    }

    private companion object {
        const val ROUNDS = 60
        const val BLOCK = 64
        const val BLOCKS = 24
        const val CLIENTS = 4
    }
}
