package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.ReliableFixture
import dev.kcoap.coap.StackFixture
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest

/**
 * RFC 7252 §6.4 steps 5 and 7: a request names the authority of its URI where that is not the address and port it goes
 * to, as when a resolver maps the URI to a gateway or a forwarded port. The server sees the URI the client was given.
 */
class RequestAuthorityTest {
    private val seen = mutableListOf<String>()

    /** Notes the authority each request names. */
    private val routes: ResourceBuilder.() -> Unit = {
        resource("x") {
            get { CoapResponse.content("x").also { seen += authorityOf(options) } }
            put { CoapResponse.changed().also { seen += authorityOf(options) } }
        }
        add(
            object : ObservableResource("o") {
                override suspend fun handleGet(context: RequestContext) =
                    CoapResponse.content("o").also { seen += authorityOf(context.options) }
            },
        )
    }

    private fun authorityOf(options: OptionSet) = "${options.uriHost}:${options.uriPort}"

    /** What the requests to [authority] name when the resolver sends them all to the server. */
    private suspend fun CoapClient.namedFor(authority: String, scheme: String = "coap"): List<String> {
        seen.clear()
        assertEquals("x", get("$scheme://$authority/x").payloadAsText())
        assertEquals(CoapCode.CHANGED, put("$scheme://$authority/x", ByteArray(10)).code)
        assertEquals("o", observe("$scheme://$authority/o").first().payloadAsText())
        // The deregistration, with the options of the registration.
        delay(1.seconds)
        return seen.distinct()
    }

    @Test
    fun rfc7252Section6_4ARequestNamesAnAuthorityThatTheResolverMapsElsewhere() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.address(fixture.server(routes = routes).endpoint)
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { peer } })
        val other = if (peer.port == 61616) 61617 else 61616
        val expected = mapOf(
            "${peer.host}:${peer.port}" to "null:null",
            "${peer.host}:$other" to "null:$other",
            "192.0.2.99:${peer.port}" to "192.0.2.99:null",
            "[2001:db8::1]:$other" to "[2001:db8::1]:$other",
            "device.example:${peer.port}" to "device.example:null",
            "device.example:$other" to "device.example:$other",
        )
        for ((authority, named) in expected) assertEquals(listOf(named), client.namedFor(authority), authority)
    }

    /** RFC 8323 §8.1 decomposes a `coap+tcp` URI as RFC 7252 §6.4 does. */
    @Test
    fun rfc8323Section8_1SoDoesOneOverTcp() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(port = 5683, routes = routes)
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { Endpoint.Tcp("127.0.0.1", 5683) } })
        val expected = mapOf(
            "127.0.0.1" to "null:null",
            "127.0.0.1:61616" to "null:61616",
            "[2001:db8::1]" to "[2001:db8::1]:null",
            "device.example:61616" to "device.example:61616",
        )
        for ((authority, named) in expected) assertEquals(listOf(named), client.namedFor(authority, "coap+tcp"), authority)
    }

    @Test
    fun aRequestOverAWebSocketToItsOwnAddressNamesNone() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(port = 80, scheme = CoapScheme.COAP_WS, routes = routes)
        val client = fixture.client()
        assertEquals(listOf("null:null"), client.namedFor("127.0.0.1", "coap+ws"))
        assertEquals(listOf("null:null"), client.namedFor("127.0.0.1:80", "coap+ws"))
    }

    /**
     * RFC 8323 §8.5: "For CoAP over WebSockets, the default value of the Uri-Host Option in requests from the WebSocket
     * client to the WebSocket server is indicated by the Host header field from the WebSocket handshake", which has the
     * host and the port of the `ws` URI. The request says so where its own URI has others.
     */
    @Test
    fun rfc8323Section8_5SoDoesOneOverAWebSocketThatTheResolverNamed() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(port = 8080, scheme = CoapScheme.COAP_WS, routes = routes)
        val expected = mapOf(
            "127.0.0.1:8080" to "null:null",
            "127.0.0.1" to "null:80",
            "127.0.0.1:61616" to "null:61616",
            "192.0.2.99:8080" to "192.0.2.99:null",
            "[2001:db8::1]:61616" to "[2001:db8::1]:61616",
            "device.example" to "device.example:80",
        )
        val address = "127.0.0.1:8080"
        for (gateway in listOf("ws://$address/.well-known/coap", "WS://$address/gateway?a=%zz", "ws://$address")) {
            val resolved = Endpoint.WebSocket(gateway)
            val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { resolved } })
            for ((authority, named) in expected) {
                assertEquals(listOf(named), client.namedFor(authority, "coap+ws"), "$authority through $gateway")
            }
        }
    }
}
