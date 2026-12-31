package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * One `PeerSecurity` for several servers behind one proxy, whose requests all go to the proxy's address. No message
 * leaves the client here: each protection says who it is and refuses. The handshake through a proxy is in
 * `EdhocThroughProxyTest`.
 */
class PeerSecurityProxyTest {
    /** Fails each request with its [name], so a test sees whose protection a request got. */
    private class Named(val name: String) : ClientMessageSecurity {
        val scope = CacheScope()

        override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): Nothing =
            throw MessageSecurityException(name)

        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint) = scope
    }

    private val gateway = CoapUri.parse("coap://192.0.2.1:5700")
    private val first = CoapUri.parse("coap://device-1.example.org")
    private val second = CoapUri.parse("coap://[2001:db8::2]:5684")
    private val security = PeerSecurity()

    private suspend fun TestScope.client(): CoapClient = CoapClient(
        InMemoryNetwork(backgroundScope, Random(5)).attach(),
        backgroundScope,
        CoapClientConfig {
            security = this@PeerSecurityProxyTest.security
            proxy = gateway
        },
    )

    /** What became of a request of [client] for [uri]: the name of the protection, or why there was none. */
    private suspend fun askedFor(client: CoapClient, uri: String): String? {
        val failure = assertFailsWith<CoapException> { client.get(uri) }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        return failure.cause?.message
    }

    @Test
    fun eachServerBehindOneProxyHasItsOwnProtection() = runTest {
        val client = client()

        assertEquals(Endpoint.Udp("192.0.2.1", 5700), security.install(client, first, Named("one")))
        security.install(client, second, Named("two"))

        assertEquals("one", askedFor(client, "coap://device-1.example.org/lights"))
        assertEquals("one", askedFor(client, "coap://DEVICE-1.example.org:5683/lights"))
        assertEquals("two", askedFor(client, "coap://[2001:db8:0::2]:5684/lights"))

        security.install(client, first, Named("new"))
        assertEquals("new", askedFor(client, "coap://device-1.example.org/lights"))
        assertTrue(security.isProtected(client, second))
        security.remove(client, second)
        assertFalse(security.isProtected(client, second))
        assertTrue("installed for coap://[2001:db8::2]:5684" in askedFor(client, "$second").orEmpty())
    }

    /** RFC 8613 §8.1: the context is the one of the server; under another one the wrong party could read the request. */
    @Test
    fun aServerWithoutAProtectionNeverGetsAnotherOne() = runTest {
        val client = client()
        val peer = Endpoint.Udp("192.0.2.1", 5700)
        security.install(peer, Named("the proxy itself"))
        security.install(client, first, Named("one"))

        val authority = "device-1.example.org"
        for (uri in listOf("$second", "coap://$authority:5700", "coap+tcp://$authority", "$gateway")) {
            assertTrue("No message security installed" in askedFor(client, uri).orEmpty(), uri)
        }
        // A client without the proxy talks to the address itself, and gets what is installed for that.
        assertTrue(security.isProtected(peer))
        assertFalse(security.isProtected(client, gateway))
    }

    @Test
    fun aRequestThatNamesNoServerIsNotForTheProxy() = runTest {
        val peer = Endpoint.Udp("192.0.2.1", 5700)
        security.install(peer, Named("the proxy itself"))
        val request = CoapMessage.request(CoapCode.GET) { options { proxyUri("http://example.org/") } }

        val failure = assertFailsWith<MessageSecurityException> { security.protectRequest(request, peer, 1152) }

        assertTrue("which server" in failure.message.orEmpty(), failure.message)
    }

    /** What a cache keeps under the context of one server is not found by a request for another (ADR 0020). */
    @Test
    fun theScopeIsTheServers() = runTest {
        val client = client()
        val one = Named("one").also { security.install(client, first, it) }
        val two = Named("two").also { security.install(client, second, it) }
        val peer = Endpoint.Udp("192.0.2.1", 5700)

        for ((server, protection) in listOf(first to one, second to two)) {
            val request = CoapMessage.request(CoapCode.GET) {
                options {
                    proxyScheme("coap")
                    addAll(server.toOptions(peer.host, peer.port))
                }
            }
            assertSame(protection.scope, security.cacheScope(request, peer))
        }
    }
}
