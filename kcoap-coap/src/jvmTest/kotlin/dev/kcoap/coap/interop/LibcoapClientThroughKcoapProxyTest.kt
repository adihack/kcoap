package dev.kcoap.coap.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import java.io.File
import java.nio.file.Files
import java.util.Collections
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance

/**
 * kcoap's [ForwardProxy] between libcoap's `coap-client` and libcoap's `coap-server`, on real sockets: neither side of
 * the conversation is kcoap's. `coap-client -P` puts the whole URI into Proxy-Uri. The proxy checks clients over UDP as
 * it does by default, with Echo. Skipped when docker or the `kcoap/libcoap` image is missing.
 */
@Tag("interop")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class LibcoapClientThroughKcoapProxyTest {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val directory: File = Files.createTempDirectory("kcoap-interop").toFile()
    private val large: String = Random(6).let { random -> String(CharArray(3000) { 'a' + random.nextInt(26) }) }

    private lateinit var origin: Libcoap.Server
    private lateinit var upstream: CoapEndpoint
    private lateinit var proxy: CoapServer
    private lateinit var udp: String
    private lateinit var tcp: String
    private lateinit var webSocket: String

    /** The messages on the proxy's two sides. */
    private class Side : MessageInterceptor {
        val sent: MutableList<CoapMessage> = Collections.synchronizedList(mutableListOf())
        val received: MutableList<CoapMessage> = Collections.synchronizedList(mutableListOf())

        override fun onSend(to: Endpoint, message: CoapMessage) = message.also { sent += it }
        override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { received += it }
    }

    private val clients = Side()
    private val servers = Side()

    @BeforeAll
    fun start() {
        assumeTrue(Libcoap.isAvailable, "docker or ${Libcoap.IMAGE} not available")
        origin = Libcoap.startServer("-d", "10", "-v", "4")
        val port = Libcoap.freePort()
        udp = "coap://127.0.0.1:$port"
        tcp = "coap+tcp://127.0.0.1:${Libcoap.freeTcpPort()}"
        webSocket = "coap+ws://127.0.0.1:${Libcoap.freeTcpPort()}"
        val addresses = listOf(udp, tcp, webSocket).map(CoapUri::parse)
        runBlocking {
            val seesServers = CoapEndpointConfig { interceptors = listOf(servers) }
            upstream = CoapEndpoint(KtorUdpTransport.bind("127.0.0.1"), scope, seesServers)
            val endpoint = CoapEndpoint(
                scope, CoapEndpointConfig { interceptors = listOf(clients) },
                transport = KtorUdpTransport.bind("127.0.0.1", port),
                listeners = listOf(
                    KtorTcpListener.bind("127.0.0.1", addresses[1].port),
                    KtorWebSocketListener.start(CIO, "127.0.0.1", addresses[2].port),
                ),
            )
            val targets = ProxyTargets { server(origin.uri) }
            proxy = CoapServer(endpoint, CoapServerConfig(proxy = ForwardProxy(addresses, targets, upstream))) {}
        }
    }

    @BeforeEach
    fun forgetMessages() {
        for (side in listOf(clients, servers)) {
            side.sent.clear()
            side.received.clear()
        }
    }

    @AfterAll
    fun stop() {
        runBlocking {
            if (::proxy.isInitialized) proxy.close()
            if (::upstream.isInitialized) upstream.close()
        }
        if (::origin.isInitialized) origin.close()
        scope.cancel()
        directory.deleteRecursively()
    }

    private fun client(vararg arguments: String, through: String = udp): Libcoap.Result =
        Libcoap.client("-B", "10", "-v", "6", "-P", through, *arguments, mount = directory)

    /** The requests that the proxy sent on, retransmissions left out. */
    private fun forwarded(): List<CoapMessage> =
        servers.sent.toList().filter { it.isRequest }.distinctBy { it.messageId }

    private fun assertIdle() = runBlocking {
        withTimeout(10.seconds) {
            while (proxy.stats().run { proxiedExchanges + proxiedObservations + observers } != 0) delay(20.milliseconds)
        }
    }

    @Test
    fun rfc7252Section5_7_2AProxyUriIsAskedForAtTheServerItNames() {
        val result = client("-o", "-", "${origin.uri}/")

        assertTrue("This is a test server made with libcoap" in result.stdout, "$result")
        val asked = clients.received.first { it.isRequest }
        assertTrue(asked.options.proxyUri.orEmpty().startsWith(origin.uri), "$asked")
        val request = forwarded().single()
        assertNull(request.options.proxyUri)
        assertNull(request.options.proxyScheme)
        assertEquals("/", request.options.path)
        // RFC 9175 §2.3: libcoap answered the proxy's challenge, whose Echo value ends at the proxy.
        assertEquals(CoapCode.UNAUTHORIZED, clients.sent.first { it.isResponse }.code)
        assertNull(request.options.echo)
        assertIdle()
    }

    /** RFC 8768 §3: one less than the client said, and nothing when it is used up. */
    @Test
    fun rfc8768Section3TheHopLimitOfLibcoapCounts() {
        client("-H", "7", "${origin.uri}/")
        assertEquals(6, forwarded().single().options.hopLimit)

        val usedUp = client("-H", "1", "${origin.uri}/")
        assertTrue("5.08" in usedUp.stdout + usedUp.stderr, "$usedUp")
        assertEquals(1, forwarded().size)
        assertIdle()
    }

    /** RFC 7959 §2.10: blocks of 64 bytes to the client, and of 1024 to the server, or the other way round. */
    @Test
    fun rfc7959Section2_10EachSideHasBlocksOfItsOwn() {
        File(directory, "large").writeText(large)

        val put = client("-m", "put", "-b", "64", "-f", "/data/large", "${origin.uri}/example_data")
        assertTrue(put.messages.any { "c:2.04" in it || "c:2.01" in it }, "$put")
        assertEquals(47, clients.received.mapNotNull { it.options.block1 }.maxOf { it.number.toInt() } + 1)
        assertEquals(listOf(1024, 1024, 1024), forwarded().map { it.options.block1?.size })

        val got = client("-o", "/data/got", "-b", "128", "${origin.uri}/example_data")
        assertEquals(large, File(directory, "got").readText(), "$got")
        assertTrue(clients.sent.any { it.options.block2?.size == 128 })
        assertIdle()
    }

    /** RFC 7641 §5: both ends of an observation are libcoap's, and the end of it reaches the server. */
    @Test
    fun rfc7641Section5AnObservationOfLibcoapGoesThrough() {
        val result = client("-s", "3", "-o", "-", "${origin.uri}/time")

        // Not [Libcoap.Result.messages]: what `-o -` prints ends without a line break.
        val notifications = Regex("""c:2\.05 [^\[]*\[ Observe:""").findAll(result.stdout + result.stderr).count()
        assertTrue(notifications >= 3, "one a second: $result")
        assertIdle()
        assertEquals(listOf(0L, 1L), forwarded().map { it.options.observe }.filterNotNull())
        val (registration, end) = forwarded().filter { it.options.observe != null }
        assertTrue(registration.token.contentEquals(end.token))
    }

    @Test
    fun nothingGoesToAServerThatIsNotListed() {
        val result = client("coap://127.0.0.1:${origin.port + 1}/")

        assertTrue("5.05" in result.stdout + result.stderr, "$result")
        assertEquals(0, forwarded().size)
        assertIdle()
    }

    /** libcoap's client reaches the proxy over TCP and a WebSocket too, and the server hears UDP. */
    @Test
    fun libcoapComesOverConnectionsToo() {
        for (through in listOf(tcp, webSocket)) {
            val result = client("-o", "-", "${origin.uri}/", through = through)
            assertTrue("This is a test server made with libcoap" in result.stdout, "$through $result")
        }
        // On a connection nobody can forge an address, so nobody is asked to prove it.
        assertFalse(clients.sent.any { it.code == CoapCode.UNAUTHORIZED })
        assertIdle()
    }

    /** What a page in a browser does: kcoap's client, a WebSocket, kcoap's proxy, and libcoap's server on UDP. */
    @Test
    fun aWebSocketClientOfKcoapReadsAndObservesALibcoapServer() = runBlocking {
        val config = CoapClientConfig { proxy = CoapUri.parse(webSocket) }
        val client = CoapClient(listOf(KtorWebSocketConnector()), scope, config)
        withTimeout(30.seconds) {
            assertTrue("libcoap" in client.get("${origin.uri}/").payloadAsText())
            assertTrue(client.put("${origin.uri}/example_data", large.encodeToByteArray()).code.isSuccess)
            assertEquals(large, client.get("${origin.uri}/example_data").payloadAsText())
            assertTrue(client.observe("${origin.uri}/time").first().payloadSize > 0)
        }
        client.close()
        assertIdle()
    }
}
