package dev.kcoap.coap.security

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.OptionSet
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/** Which server a request to a proxy is for (RFC 7252 §5.10.2, §6.5). */
class ProxiedOriginTest {
    private val proxy = Endpoint.Udp("192.0.2.1", 5700)

    private fun origin(proxy: Endpoint = this.proxy, options: OptionSet.Builder.() -> Unit): String? =
        CoapMessage.request(CoapCode.GET) { options(options) }
            .proxiedOrigin(proxy)?.toString()?.removeSuffix("/")

    @Test
    fun aRequestWithoutProxyOptionsIsForItsPeer() =
        assertNull(origin { uriHost("example.org").uriPort(5683).uriPath("a") })

    @Test
    fun proxySchemeAndTheUriOptionsNameTheServer() {
        val named = origin { proxyScheme("coap").uriHost("Device.example").uriPort(5683).uriPath("a").uriQuery("b") }
        assertEquals("coap://device.example", named)
    }

    @Test
    fun rfc7252Section6_5AMissingHostOrPortIsTheProxys() {
        assertEquals("coap://device:5700", origin { proxyScheme("coap").uriHost("device") })
        assertEquals("coap://192.0.2.1", origin { proxyScheme("COAP").uriPort(5683) })
        val webSocket = Endpoint.WebSocket("wss://gateway.example.org/.well-known/coap")
        assertEquals("coap://gateway.example.org:443", origin(webSocket) { proxyScheme("coap") })
        assertEquals("coap+tcp://192.0.2.9:7000", origin(Endpoint.Tcp("192.0.2.9", 7000)) { proxyScheme("coap+tcp") })
    }

    @Test
    fun proxyUriNamesTheServerWhateverElseIsThere() {
        val named = origin { proxyUri("coap://[2001:DB8:0::7]:5684/a?b").uriHost("elsewhere") }
        assertEquals("coap://[2001:db8::7]:5684", named)
    }

    @Test
    fun anAddressHasOneForm() {
        assertEquals("coap://[2001:db8::7]", origin { proxyScheme("coap").uriHost("[2001:DB8:0:0::7]").uriPort(5683) })
        assertEquals("coap://192.0.2.7", origin { proxyScheme("coap").uriHost("192.0.2.7").uriPort(5683) })
    }

    @Test
    fun optionsThatNameNoServerAreNotTakenForNone() {
        val session = Endpoint.Secure(SessionId(1), 0, proxy, PeerIdentity.None)
        assertFailsWith<IllegalArgumentException> { origin { proxyUri("http://example.org/") } }
        assertFailsWith<IllegalArgumentException> { origin { proxyScheme("http").uriHost("example.org") } }
        assertFailsWith<IllegalArgumentException> { origin { proxyScheme("coap").uriPort(0) } }
        // The address of a session or of another link than IP is no host.
        assertFailsWith<IllegalArgumentException> { origin(session) { proxyScheme("coap") } }
        val link = Endpoint.Opaque("ble", "1")
        assertFailsWith<IllegalArgumentException> { origin(link) { proxyScheme("coap").uriHost("a") } }
        assertEquals("coap://a:7", origin(session) { proxyScheme("coap").uriHost("a").uriPort(7) })
    }
}
