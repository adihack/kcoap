package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.Gateway
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.testkit.InMemoryNetwork
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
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

    private suspend fun TestScope.behindAProxy(): Behind {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        lateinit var gateway: Gateway
        val stack = edhocStack(
            crypto, udp = network,
            proxy = { server ->
                gateway = Gateway.start(backgroundScope, network, testScheduler.timeSource, server)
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
