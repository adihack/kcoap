package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.UnawareProxy
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * OSCORE through a proxy without a security context that cuts the messages into Outer Blocks (RFC 8613 §4.1.3.4.2, §8.2.1,
 * §8.4.1; ADR 0022), with real cryptography: the server and the client put each message together before they decrypt it.
 * The rules of the reassembly itself are tested in kcoap-coap (OuterBlocksTest, OuterBlockResponseTest).
 */
class OscoreOuterBlockTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()

    private fun body(size: Int, seed: Int = 0): ByteArray = ByteArray(size) { (it * 7 + it / 253 + seed).toByte() }

    private class Setup(
        val network: InMemoryNetwork,
        val server: CoapServer,
        val address: Endpoint.Udp,
        val proxy: UnawareProxy,
        val clients: List<CoapClient>,
        val stored: List<ByteArray>,
    ) {
        /** What went between proxy and server, retransmissions left out. */
        val toServer: List<CoapMessage> get() = proxy.serverSide.filter { it.isRequest }.distinctBy { it.messageId }
        val fromServer: List<CoapMessage> get() = proxy.serverSide.filter { it.isResponse }
    }

    /** A server that keeps what is PUT to `/big` and serves [bodySize] bytes there, the proxy, and [clients] with a context each. */
    private suspend fun TestScope.setup(
        bodySize: Int = 900,
        clients: Int = 1,
        clientMaxSize: Int = CoapEndpointConfig.DEFAULT_MAX_UNFRAGMENTED_SIZE,
        serverMaxSize: Int = CoapEndpointConfig.DEFAULT_MAX_UNFRAGMENTED_SIZE,
    ): Setup {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        fun config(seed: Int, maxSize: Int) = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(seed)
            maxUnfragmentedSize = maxSize
        }
        val contexts = InMemoryContextRepository()
        val stored = mutableListOf<ByteArray>()
        val transport = network.attach()
        val server = CoapServer(
            CoapEndpoint(backgroundScope, config(1, serverMaxSize), transport),
            CoapServerConfig(security = OscoreServer(contexts)),
        ) {
            resource("big") {
                get { CoapResponse.content(body(bodySize)) }
                put {
                    stored += payload
                    CoapResponse.changed()
                }
            }
        }
        val address = transport.localEndpoint
        val target = "coap://${address.host}:${address.port}"
        val proxy = UnawareProxy.start(backgroundScope, network, testScheduler.timeSource, target)
        val protected = List(clients) { index ->
            val client = byteArrayOf(0x0a, index.toByte())
            val server = byteArrayOf(0x0b)
            contexts.add(ephemeralContext(SecurityContextParameters(secret, server, client), crypto))
            val context = ephemeralContext(SecurityContextParameters(secret, client, server), crypto)
            CoapClient(
                CoapEndpoint(backgroundScope, config(20 + index, clientMaxSize), network.attach()),
                CoapClientConfig { security = OscoreClient(context) },
            )
        }
        return Setup(network, server, address, proxy, protected, stored)
    }

    /** The bytes of the OSCORE messages, put together from their outer blocks: one entry per message, in order of their start. */
    private fun Setup.protectedSizes(): List<Int> =
        toServer.groupBy { it.options.oscore?.toList() }.values.map { blocks -> blocks.sumOf { it.payloadSize } }

    /**
     * RFC 8613 §8.2.1, before any other step: "If Block-wise is present in the request, then process the Outer Block
     * options according to [RFC7959], until all blocks of the request have been received (see Section 4.1.3.4)."
     */
    @Test
    fun rfc8613Section8_2_1AServerPutsAnOscoreRequestTogetherBeforeItDecryptsIt() = runTest {
        val setup = setup()

        val response = setup.clients.single().put("${setup.proxy.uri}/big", body(900))

        assertEquals(CoapCode.CHANGED, response.code)
        assertContentEquals(body(900), setup.stored.single())
        assertEquals(1, setup.toServer.map { it.options.oscore?.toList() }.toSet().size, "one OSCORE message")
        assertTrue(setup.toServer.size > 10, "in blocks of 64 bytes: ${setup.toServer.size}")
        assertTrue(setup.toServer.all { it.options.block1 != null && it.options.uriPath.isEmpty() }, "Outer Block1")
        assertEquals(0, setup.server.stats().block1Transfers)
    }

    /**
     * RFC 8613 §8.4.1, before any other step: "If Block-wise is present in the response, then process the Outer Block
     * options according to [RFC7959], until all blocks of the response have been received (see Section 4.1.3.4)." The proxy
     * asks the server for blocks of 128 bytes, and gives the client blocks of 256.
     */
    @Test
    fun rfc8613Section8_4_1AClientPutsAnOscoreResponseTogetherBeforeItVerifiesIt() = runTest {
        val setup = setup()

        val response = setup.clients.single().get("${setup.proxy.uri}/big")

        assertEquals(CoapCode.CONTENT, response.code)
        assertContentEquals(body(900), response.payload)
        assertNull(response.options.block2, "the Outer Block option is gone with the proxy's hop")
        // Cut by the server.
        assertTrue(setup.fromServer.size > 7 && setup.fromServer.all { it.options.block2?.size == 128 })
        val toClient = setup.proxy.clientSide.filter { it.isResponse }
        assertEquals(listOf(0L, 1L, 2L, 3L), toClient.map { it.options.block2?.number }, "cut by the proxy")
        assertEquals(1, setup.toServer.map { it.options.oscore?.toList() }.toSet().size, "one request for all of them")
    }

    /** Inner and Outer Block options of one message are independent (RFC 8613 §4.1.3.4): 5000 bytes in Inner Blocks, each cut again. */
    @Test
    fun rfc8613Section4_1_3_4InnerBlocksInsideOuterBlocks() = runTest {
        val setup = setup(bodySize = 5_000)
        val client = setup.clients.single()

        assertEquals(CoapCode.CHANGED, client.put("${setup.proxy.uri}/big", body(5_000)).code)
        assertContentEquals(body(5_000), client.get("${setup.proxy.uri}/big").payload)

        assertContentEquals(body(5_000), setup.stored.single())
        val messages = setup.toServer.map { it.options.oscore?.toList() }.toSet()
        assertTrue(messages.size >= 10, "one OSCORE message per Inner Block")
    }

    /**
     * RFC 8613 §4.1.3.4.2: "Messages exceeding this size SHOULD be fragmented by the sending endpoint using Inner Block
     * options". Both sides have 400 bytes as MAX_UNFRAGMENTED_SIZE, so what each sends the other takes.
     */
    @Test
    fun rfc8613Section4_1_3_4_2ASenderKeepsToMaxUnfragmentedSize() = runTest {
        val setup = setup(clientMaxSize = 400, serverMaxSize = 400)
        val client = setup.clients.single()

        assertEquals(CoapCode.CHANGED, client.put("${setup.proxy.uri}/big", body(900)).code)
        assertContentEquals(body(900), client.get("${setup.proxy.uri}/big").payload)

        assertContentEquals(body(900), setup.stored.single())
        val sizes = setup.protectedSizes()
        assertTrue(sizes.size >= 8 && sizes.all { it <= 400 }, "$sizes")
    }

    /**
     * RFC 8613 §4.1.3.4.2: "In the latter case, the message SHALL be discarded." The client learns nothing it could
     * trust: the 4.13 is not protected, so its request fails (ADR 0008).
     */
    @Test
    fun rfc8613Section4_1_3_4_2AMessageOverTheServersLimitIsDiscarded() = runTest {
        val setup = setup(serverMaxSize = 400)

        val failure = assertFailsWith<CoapException> { setup.clients.single().put("${setup.proxy.uri}/big", body(900)) }

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, assertNotNull(failure.response).code)
        assertTrue(setup.stored.isEmpty())
        assertEquals(0, setup.server.stats().block1Transfers, "nothing is left of it")
    }

    /**
     * RFC 8613 §4.1.3.4.2: "messages to the same server may, from the point of view of a proxy, look like they also target
     * the same resource", so a careless proxy may mix up blocks. The server tells them apart by their OSCORE options.
     */
    @Test
    fun rfc8613Section4_1_3_4_2RequestsAtTheSameTimeAreNotMixedUp() = runTest {
        val setup = setup(clients = 3)

        val codes = setup.clients.flatMapIndexed { index, client ->
            List(2) { async { client.put("${setup.proxy.uri}/big", body(700, seed = 10 * index + it)).code } }
        }.awaitAll()

        assertEquals(List(6) { CoapCode.CHANGED }, codes)
        val expected = listOf(0, 1, 10, 11, 20, 21).map { body(700, seed = it).toList() }.toSet()
        assertEquals(expected, setup.stored.map { it.toList() }.toSet())
        assertEquals(6, setup.stored.size)
    }

    /**
     * Somebody who saw the blocks sends them again, from an address of their own: they are put together, and the replay
     * window refuses the whole (RFC 8613 §7.4). A block changed on the way makes a message that does not decrypt (§8.2).
     */
    @Test
    fun rfc8613Section7_4ReplayedAndChangedBlocksEndAtTheContext() = runTest {
        val setup = setup()
        assertEquals(CoapCode.CHANGED, setup.clients.single().put("${setup.proxy.uri}/big", body(300)).code)
        val blocks = setup.toServer
        val attacker = setup.network.attach()
        var nextId = 1
        suspend fun send(blocks: List<CoapMessage>): List<CoapMessage> = blocks.mapIndexed { index, block ->
            val message = block.toBuilder().apply { messageId = nextId++ }.build()
            attacker.send(setup.address, UdpMessageCodec.encode(message))
            UdpMessageCodec.decode(assertIs<DatagramEvent.Received>(attacker.receive()).datagram).also {
                if (index < blocks.lastIndex) assertEquals(CoapCode.CONTINUE, it.code)
            }
        }
        val replayed = send(blocks).last()
        assertEquals(CoapCode.UNAUTHORIZED, replayed.code)
        assertNull(replayed.options.oscore)
        assertEquals(0L, replayed.options.maxAge)

        val changed = blocks.mapIndexed { index, block ->
            if (index != 1) block else block.toBuilder().apply { payload = ByteArray(block.payloadSize) }.build()
        }
        assertTrue(send(changed).last().code in setOf(CoapCode.BAD_REQUEST, CoapCode.UNAUTHORIZED))

        assertEquals(1, setup.stored.size, "neither reached the resource")
        // The context is as it was.
        assertEquals(CoapCode.CHANGED, setup.clients.single().put("${setup.proxy.uri}/big", body(300)).code)
    }
}
