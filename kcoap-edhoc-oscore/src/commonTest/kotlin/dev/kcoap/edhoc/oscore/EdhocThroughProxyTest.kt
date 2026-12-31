package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.Gateway
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.ClientRederivation
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.oscore.ServerRederivation
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * EDHOC with a server behind kcoap's own forward proxy, and OSCORE with what comes of it (RFC 9528 Appendix A.2, RFC
 * 9668): the proxy has no key and gets none.
 */
class EdhocThroughProxyTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())

    private class Behind(val network: InMemoryNetwork, val stack: EdhocStack, val proxy: Gateway) {
        /** The requests that reached the server, each once. */
        val toServer: List<CoapMessage> get() = proxy.serverSide.filter { it.isRequest }.distinctBy { it.messageId }
    }

    /** The server is on datagrams, and so is the client, unless it is on the connections of [front]. */
    private suspend fun TestScope.behindAProxy(
        front: InMemoryLink.Connections? = null,
        others: List<String> = emptyList(),
    ): Behind {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        lateinit var gateway: Gateway
        val stack = edhocStack(
            crypto, udp = network, front = front,
            proxy = { server ->
                gateway = Gateway.start(backgroundScope, network, testScheduler.timeSource, server, front, others)
                gateway.uri
            },
        )
        return Behind(network, stack, gateway)
    }

    private fun assertSeesNoResource(messages: List<CoapMessage>) {
        val paths = messages.map { it.options.path }.toSet()
        assertEquals(setOf("/", "/.well-known/edhoc"), paths, "all the proxy sees of the resources")
    }

    @Test
    fun theSequentialWorkflowGoesThrough() = runTest {
        val behind = behindAProxy()
        val stack = behind.stack

        val session = stack.handshake().run()
        stack.security.install(stack.client, stack.base, OscoreClient(session.oscore))

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertEquals(1, stack.contexts.added)
        assertEquals(2, behind.toServer.count { it.options.path == "/.well-known/edhoc" }, "message_1 and message_3")
        assertSeesNoResource(behind.toServer)
        stack.close()
    }

    /** RFC 9668 §3: EDHOC is Safe-to-Forward, so message_3 and the first request go through as one. */
    @Test
    fun rfc9668Section3TheCombinedRequestGoesThrough() = runTest {
        val behind = behindAProxy()
        val stack = behind.stack
        val protection = stack.startCombined()
        val body = ByteArray(3_000) { (it % 251).toByte() }

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body).code)
        assertContentEquals(body, stack.stored.single())
        assertContentEquals(body, stack.client.get(stack.uri("/firmware")).payload)
        assertEquals(1, stack.contexts.added, "one session")
        assertEquals(0, stack.continuations().size, "message_3 did not go alone")
        assertFalse(protection.isMessage3Pending())
        assertEquals(1, behind.toServer.count { it.options.edhoc })
        assertTrue(behind.toServer.drop(1).all { it.options.oscore != null }, "only message_1 went without OSCORE")
        assertSeesNoResource(behind.toServer)
        stack.close()
    }

    /** What the proxy is for: a browser, which has connections only, and a device on UDP. */
    @Test
    fun aClientOnAWebSocketRunsBothWorkflowsWithAServerOnDatagrams() = runTest {
        val body = ByteArray(3_000) { (it % 251).toByte() }
        for (isCombined in listOf(false, true)) {
            val behind = behindAProxy(InMemoryLink.Connections(InMemoryConnections(), CoapScheme.COAP_WS))
            val stack = behind.stack
            assertEquals(CoapScheme.COAP_WS, behind.proxy.uri.scheme)
            if (isCombined) {
                stack.startCombined()
            } else {
                stack.security.install(stack.client, stack.base, OscoreClient(stack.handshake().run().oscore))
            }
            assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
            assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body).code)
            assertContentEquals(body, stack.client.get(stack.uri("/firmware")).payload)
            assertEquals(1, stack.contexts.added)
            assertEquals(if (isCombined) 1 else 0, behind.toServer.count { it.options.edhoc })
            assertSeesNoResource(behind.toServer)
            stack.close()
        }
    }

    @Test
    fun bothWorkflowsSurviveLossOnBothSides() = runTest {
        val behind = behindAProxy()
        val stack = behind.stack
        behind.network.conditions =
            LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = 10.milliseconds, jitter = 40.milliseconds)
        val body = ByteArray(3_000) { (it % 251).toByte() }
        repeat(4) { round ->
            if (round % 2 == 0) {
                stack.security.install(stack.client, stack.base, OscoreClient(stack.handshake().run().oscore))
            } else {
                stack.startCombined()
            }
            assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
            assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body).code)
        }
        assertEquals(4, stack.contexts.added, "one session for each handshake")
        assertEquals(4, stack.stored.size)
        assertEquals(0, behind.proxy.server.stats().proxiedExchanges)
        stack.close()
    }

    /** One `PeerSecurity` has both kinds of servers, and nothing is sent to one in the context of the other. */
    @Test
    fun aServerWithAPreSharedKeyMayBeBehindTheSameProxy() = runTest {
        val other = CoapUri.parse("coap://192.0.2.77")
        val behind = behindAProxy(others = listOf("$other"))
        val stack = behind.stack
        val secret = ByteArray(16) { 7 }
        val clients = ServerRederivation(
            listOf(SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(0))), crypto,
        )
        CoapServer(
            CoapEndpoint(
                behind.network.attach(Endpoint.Udp(other.host, other.port)), backgroundScope,
                CoapEndpointConfig { timeSource = testScheduler.timeSource },
            ),
            CoapServerConfig(security = OscoreServer(clients)),
        ) { resource("lights") { get { CoapResponse.content("off") } } }
        val association = ClientRederivation(SecurityContextParameters(secret, byteArrayOf(0), byteArrayOf(1)), crypto)

        stack.security.install(stack.client, stack.base, OscoreClient(stack.handshake().run().oscore))
        stack.security.install(stack.client, other, OscoreClient(association))

        repeat(2) {
            assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
            assertEquals("off", stack.client.get("coap://192.0.2.77/lights").payloadAsText())
        }
        stack.close()
    }

    /** To the server they all come from one address, the proxy's. */
    @Test
    fun severalClientsBehindOneProxyHaveAContextEach() = runTest {
        val behind = behindAProxy()
        val stack = behind.stack

        val answers = List(4) { index ->
            async {
                val security = PeerSecurity()
                val config = CoapClientConfig {
                    this.security = security
                    proxy = behind.proxy.uri
                }
                val limits = CoapEndpointConfig {
                    timeSource = testScheduler.timeSource
                    random = Random(30 + index)
                }
                val client = CoapClient(behind.network.attach(), backgroundScope, config, limits)
                val handshake = EdhocClientHandshake.over(client, stack.base, stack.peers.initiatorConfig(), crypto)
                security.install(client, stack.base, handshake.runCombined().security)
                List(3) { client.get(stack.uri("/lights")).payloadAsText() }
            }
        }.awaitAll()

        assertEquals(List(4) { List(3) { "on" } }, answers)
        assertEquals(4, stack.contexts.added)
        assertEquals(0, behind.proxy.server.stats().proxiedExchanges)
        stack.close()
    }
}
