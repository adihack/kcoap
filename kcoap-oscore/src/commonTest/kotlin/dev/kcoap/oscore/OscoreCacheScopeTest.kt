package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** Whose responses a client's response cache may hand to whom under OSCORE: those of the same [SecurityContext] only. */
class OscoreCacheScopeTest {
    // Real cryptography under CoAP timers: on WebCrypto it must not let virtual time run.
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val get = CoapMessage.request(CoapCode.GET) { options { uriPath("r") } }

    private val server = byteArrayOf(0x0b)
    private val admin = byteArrayOf(0x0a)
    private val guest = byteArrayOf(0x0c)

    /** The context of the client that the server knows as [id], and the server's own for it. */
    private suspend fun contexts(id: ByteArray): Pair<SecurityContext, SecurityContext> {
        val secret = ByteArray(16) { id[0] }
        return ephemeralContext(SecurityContextParameters(secret, senderId = id, recipientId = server), crypto) to
            ephemeralContext(SecurityContextParameters(secret, senderId = server, recipientId = id), crypto)
    }

    @Test
    fun theScopeIsTheContextNotTheIdentity() = runTest {
        val (first, _) = contexts(admin)
        val (second, _) = contexts(guest)
        assertEquals(first.identity, second.identity, "on a client the identity is the server's")

        val scope = assertNotNull(OscoreClient(first).cacheScope(get, peer))

        assertSame(scope, OscoreClient(first).cacheScope(get, peer))
        assertSame(scope, OscoreClient(first).protectRequest(get, peer)?.cacheScope)
        assertNotSame(scope, OscoreClient(second).cacheScope(get, peer))
        assertNotSame(scope, OscoreClient(contexts(admin).first).cacheScope(get, peer), "derived again")
    }

    @Test
    fun theScopeCostsNoSequenceNumber() = runTest {
        val (context, _) = contexts(admin)

        OscoreClient(context).cacheScope(get, peer)

        assertEquals(0, context.peekSequenceNumber())
    }

    @Test
    fun withoutAContextAnUnprotectedRequestHasAScopeAndAFailingOneHasNone() = runTest {
        val none = ClientContextResolver { _, _ -> null }

        assertSame(CacheScope.Unprotected, OscoreClient(none, allowUnprotected = true).cacheScope(get, peer))
        assertNull(OscoreClient(none).cacheScope(get, peer))
    }

    /** A client with a response cache whose requests go out in [context]; [sent] is what it put on the wire. */
    private class Setup(val client: CoapClient, val uri: String, val sent: List<CoapMessage>, val received: List<CoapMessage>) {
        var context: SecurityContext? = null

        suspend fun get(): CoapResponse = client.get(uri)
    }

    /** A server whose resource "r" says how often it ran and for whom, with the ETag 1 and a Max-Age of 10 seconds. */
    private suspend fun TestScope.setup(vararg serverContexts: SecurityContext, asksFor: RequestFreshness? = null): Setup {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val repository = InMemoryContextRepository().apply { serverContexts.forEach { add(it) } }
        val transport = network.attach()
        val serverConfig = CoapEndpointConfig { timeSource = testScheduler.timeSource; random = Random(1) }
        var runs = 0
        CoapServer(CoapEndpoint(transport, backgroundScope, serverConfig), CoapServerConfig(security = OscoreServer(repository))) {
            resource("r") {
                freshness = asksFor
                get {
                    runs++
                    CoapResponse.content("$runs for ${securityIdentity?.description}").withOptions { etag(byteArrayOf(1)).maxAge(10) }
                }
            }
        }
        val sent = mutableListOf<CoapMessage>()
        val received = mutableListOf<CoapMessage>()
        val clientConfig = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(2)
            interceptors = listOf(object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage) = message.also { sent += it }
                override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { received += it }
            })
        }
        lateinit var setup: Setup
        val client = CoapClient(
            CoapEndpoint(network.attach(), backgroundScope, clientConfig),
            CoapClientConfig {
                security = OscoreClient(ClientContextResolver { _, _ -> setup.context })
                responseCache = ResponseCacheConfig()
            },
        )
        setup = Setup(client, transport.localEndpoint.let { "coap://${it.host}:${it.port}/r" }, sent, received)
        return setup
    }

    @Test
    fun everyContextHasItsOwnResponses() = runTest {
        val (first, firstAtServer) = contexts(admin)
        val (second, secondAtServer) = contexts(guest)
        val setup = setup(firstAtServer, secondAtServer)

        repeat(2) {
            setup.context = first
            assertEquals("1 for OSCORE rid=0a", setup.get().payloadAsText())
            setup.context = second
            assertEquals("2 for OSCORE rid=0c", setup.get().payloadAsText())
        }
        assertEquals(2, setup.sent.size, "the second round needed no message")

        setup.context = null
        val failure = assertFailsWith<CoapException> { setup.get() }
        assertEquals(CoapException.Reason.SECURITY, failure.reason, "a fresh response is no way around a missing context")
    }

    @Test
    fun rfc9175Section2_3AResourceThatAsksForFreshGetsIsCachedAndValidated() = runTest {
        val (context, atServer) = contexts(admin)
        val setup = setup(atServer, asksFor = RequestFreshness(5.seconds, setOf(CoapCode.GET)))
        setup.context = context

        repeat(2) { assertEquals("1 for OSCORE rid=0a", setup.get().payloadAsText()) }
        assertEquals(2, setup.sent.size, "the request and its repeat with Echo; the second call needed no message")
        delay(11.seconds)

        val validated = setup.get()

        assertEquals(CoapCode.CONTENT to "1 for OSCORE rid=0a", validated.code to validated.payloadAsText())
        assertEquals(4, setup.sent.size, "the repeat names the ETag as well, so the server answers it with 2.03")
        assertNull(validated.options.echo)
    }

    @Test
    fun a203InsideOscoreValidates() = runTest {
        val (context, atServer) = contexts(admin)
        val setup = setup(atServer)
        setup.context = context
        val first = setup.get()
        delay(11.seconds)

        val validated = setup.get()

        assertEquals(CoapCode.CONTENT to "1 for OSCORE rid=0a", validated.code to validated.payloadAsText())
        assertEquals(10, validated.options.maxAge)
        val (whole, valid) = setup.received
        assertEquals(CoapCode.CHANGED, valid.code, "the code is hidden (RFC 8613 §4.1.3.5)")
        assertEquals(first.payloadSize + 1 + 1, whole.payload.size - valid.payload.size, "a 2.03 without payload, marker and Content-Format")
        assertEquals(2, setup.sent.size)
    }
}
