package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.toHex
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.oscore.CombinedRequestServer
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.EdhocResource
import dev.kcoap.edhoc.oscore.EdhocServer
import dev.kcoap.edhoc.oscore.Peers
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.io.File
import java.nio.file.Files
import java.util.Collections
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * Outer Block-wise (RFC 8613 §4.1.3.4.2, ADR 0022) with libcoap v4.3.5b as the one that cuts OSCORE messages it cannot
 * read, by its own RFC 7959 code:
 *
 * - **Requests:** `coap-client -b 64`, without an OSCORE configuration, sends the ciphertext of a request that kcoap
 *   protected, with its OSCORE option given as a plain one. That is what a proxy would do with it. libcoap's own proxy
 *   cannot be used: it reads the later blocks of a request body from memory it has freed (ADR 0009, item 8).
 * - **Responses:** its forward-proxy ([LibcoapProxy]), which gets a protected response of one datagram and gives it to
 *   the client in two.
 *
 * Skipped when docker or the image is missing.
 */
class OuterBlockInteropTest {
    private val crypto = DefaultCryptoBackend()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val conf: File = Files.createTempDirectory("kcoap-outer-blocks").toFile()
    private val cleanUps = mutableListOf<suspend () -> Unit>()
    private val stored = Collections.synchronizedList(mutableListOf<ByteArray>())

    @AfterTest
    fun cleanUp() = runBlocking {
        cleanUps.asReversed().forEach { runCatching { it() } }
        scope.cancel()
        conf.deleteRecursively()
        Unit
    }

    private fun body(size: Int) = ByteArray(size) { (it % 251).toByte() }

    /** RFC 8613 §8.2.1: libcoap sends 700 protected bytes in blocks of 64, and the server decrypts the whole. */
    @Test
    fun rfc8613Section8_2_1AnOscoreRequestThatLibcoapCutIntoBlocksIsDecrypted() = runBlocking {
        assumeLibcoap()
        val contexts = InMemoryContextRepository().apply { add(context(sender = 2, recipient = 1)) }
        val port = server(contexts).port

        val log = sendInBlocks(put(700), OscoreClient(context(sender = 1, recipient = 2)), port)

        assertContentEquals(body(700), stored.singleOrNull(), log)
        assertBlocks(log, atLeast = 11)
    }

    /**
     * RFC 9668 §3.3.2 step 0: the same with an EDHOC + OSCORE request, whose first two blocks hold message_3. libcoap sends
     * it from the port that sent message_1, since the server binds a session to its peer (RFC 9528 §9.7).
     */
    @Test
    fun rfc9668Section3_3_2ACombinedRequestThatLibcoapCutIntoBlocksCompletesTheHandshake() = runBlocking {
        assumeLibcoap()
        val peers = Peers.create(crypto)
        val contexts = InMemoryContextRepository()
        val server = server(contexts, peers)
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val from = transport.localEndpoint.port
        val client = CoapClient(transport, scope)
        val origin = CoapUri(CoapScheme.COAP, "127.0.0.1", server.port)
        val (session, protection) = withTimeout(20.seconds) {
            EdhocClientHandshake.over(client, origin, peers.initiatorConfig(), crypto).runCombined()
        }
        client.close()

        val log = sendInBlocks(put(700), protection, server.port, from)

        assertContentEquals(body(700), stored.singleOrNull(), log)
        assertBlocks(log, atLeast = 13)
        assertNotNull(contexts.find(session.edhoc.peerConnectionIdentifier.bytes, null), "the server has the context")
        session.edhoc.destroy()
    }

    /** RFC 8613 §8.4.1: libcoap's proxy cuts a protected response of 1134 bytes, and the client verifies the whole. */
    @Test
    fun rfc8613Section8_4_1AnOscoreResponseThatLibcoapsProxyCutIntoBlocksIsVerified() = runBlocking {
        assumeLibcoap()
        val loopback = UdpDevice.loopbackAlias()
        val contexts = InMemoryContextRepository().apply { add(context(sender = 2, recipient = 1)) }
        // Protected it takes 1151 bytes on the way to the proxy, which can read 1152. On the way to the client the token is
        // longer and a Content-Format joins it, so there it no longer fits. The server would use Inner Blocks near its limit.
        server(contexts, host = loopback, port = UdpDevice.PORT, maxDatagramSize = 1_400)
        val proxy = LibcoapProxy.start(loopback)
        cleanUps += { proxy.closeKeepingLog(File("build/interop-logs/outer-blocks-proxy.log")) }
        val received = Collections.synchronizedList(mutableListOf<CoapMessage>())
        val recorder = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = message

            override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage = message.also { received += it }
        }
        val protection = OscoreClient(context(sender = 1, recipient = 2))
        val client = CoapClient(
            KtorUdpTransport.bind("127.0.0.1"), scope,
            CoapClientConfig { security = protection },
            CoapEndpointConfig { interceptors = listOf(recorder) },
        )
        cleanUps += { client.close() }
        val gateway = CoapUri(CoapScheme.COAP, "127.0.0.1", proxy.udpPort)
        withTimeout(60.seconds) {
            while (!runCatching { withTimeout(1.seconds) { client.ping(gateway) } }.getOrDefault(false)) {
                delay(200.milliseconds)
            }
            val target = CoapUri(CoapScheme.COAP, loopback, UdpDevice.PORT, listOf("large"))
            val request = ProxyRoute(gateway).viaProxyScheme(CoapRequest.Builder(CoapCode.GET, target).build())
            received.clear()

            val response = client.request(request)

            assertEquals(CoapCode.CONTENT, response.code, proxy.logs())
            assertContentEquals(body(1_134), response.payload)
        }
        val blocks = received.filter { it.isResponse }.mapNotNull { it.options.block2 }
        assertEquals(listOf(0L, 1L), blocks.map { it.number }, "the proxy cut the response: $received")
    }

    // ------------------------------------------------------------------------------------------- fixtures

    private fun put(size: Int): CoapMessage = CoapMessage.request(CoapCode.PUT) {
        options { uriPath("store") }
        payload = body(size)
    }

    /**
     * Protects [request] with [security] and has `coap-client` send the result to [port] in blocks of 64 bytes, from the
     * local port [from] if given. Returns what libcoap logged. It drops the protected answer, which it cannot read.
     */
    private suspend fun sendInBlocks(
        request: CoapMessage,
        security: ClientMessageSecurity,
        port: Int,
        from: Int? = null,
    ): String {
        val peer = Endpoint.Udp("127.0.0.1", port)
        val protected = assertNotNull(security.protectRequest(request, peer, 65_535)).message
        assertEquals(CoapCode.POST, protected.code)
        File(conf, "payload").writeBytes(protected.payload)
        val options = protected.options.flatMap { option ->
            val value = if (option.length == 0) "" else "0x${option.value.toHex()}"
            listOf("-O", "${option.number},$value")
        }
        val source = from?.let { listOf("-a", "127.0.0.1", "-p", "$it") }.orEmpty()
        val command = listOf(
            "docker", "run", "--rm", "--network", "host", "-v", "${conf.absolutePath}:/conf:ro", LibcoapProxy.IMAGE,
            "timeout", "30", "coap-client", "-m", "post", "-b", "64", "-v", "7", "-B", "5", "-f", "/conf/payload",
        ) + source + options + "coap://127.0.0.1:$port/"
        return LibcoapProxy.run(command, 60).output
    }

    /** libcoap sent the request in [atLeast] blocks. */
    private fun assertBlocks(log: String, atLeast: Int) {
        val blocks = Regex("""c:POST .*Block1:(\d+)/""").findAll(log).map { it.groupValues[1].toInt() }.toSet()
        assertTrue(blocks.size >= atLeast, "blocks $blocks in: $log")
    }

    private suspend fun context(sender: Byte, recipient: Byte): SecurityContext {
        val parameters = SecurityContextParameters(
            masterSecret = ByteArray(16) { it.toByte() },
            senderId = byteArrayOf(sender),
            recipientId = byteArrayOf(recipient),
        )
        return SecurityContext.derive(parameters, crypto, EphemeralSequenceNumberStore())
    }

    /** A kcoap server whose `/store` takes a PUT and whose `/large` answers 1134 bytes, with EDHOC if there are [peers]. */
    private suspend fun server(
        contexts: InMemoryContextRepository,
        peers: Peers? = null,
        host: String = "127.0.0.1",
        port: Int = 0,
        maxDatagramSize: Int = KtorUdpTransport.DEFAULT_MAX_DATAGRAM_SIZE,
    ): Endpoint.Udp {
        val transport = KtorUdpTransport.bind(host, port, maxDatagramSize)
        val edhoc = peers?.let { EdhocServer(it.responderConfig(), crypto, contexts) }
        val oscore = OscoreServer(contexts)
        val security = if (edhoc == null) oscore else CombinedRequestServer(edhoc, oscore)
        val server = CoapServer(transport, scope, CoapServerConfig(security = security)) {
            edhoc?.let { resource(".well-known") { add(EdhocResource(it)) } }
            resource("store") {
                put {
                    stored += payload
                    CoapResponse.changed()
                }
            }
            resource("large") { get { CoapResponse.content(body(1_134)) } }
        }
        cleanUps += { server.close() }
        return transport.localEndpoint
    }

    private fun assumeLibcoap() {
        assumeTrue(LibcoapProxy.isAvailable, "Docker with ${LibcoapProxy.IMAGE} is needed for this interop test")
    }
}
