package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

class DnsEndpointResolverTest {
    private fun answering(vararg addresses: String, prefersIpv6: Boolean = false) =
        DnsEndpointResolver(60.seconds, prefersIpv6, HostLookup { addresses.map { IpAddress.parse(it)!! } })

    private val lookingNothingUp = DnsEndpointResolver(60.seconds, false, HostLookup { error("looked up $it") })

    private suspend fun EndpointResolver.resolve(uri: String): Endpoint = resolve(CoapUri.parse(uri))

    /** RFC 7252 §6.1: the host of a coap URI may be a registered name. */
    @Test
    fun rfc7252Section6_1ARequestGoesToTheHostTheNameStandsFor() = real {
        val scope = CoroutineScope(Dispatchers.IO)
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = CoapServer(transport, scope) { resource("hello") { get { CoapResponse.content("Hello") } } }
        val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { resolver = answering("127.0.0.1") })
        try {
            val uri = "coap://device.example:${transport.localEndpoint.port}/hello"
            assertEquals("Hello", client.get(uri).payloadAsText())
        } finally {
            client.close()
            server.close()
            scope.cancel()
        }
    }

    /** The default transport of the native targets reaches IPv4 only, and hosts often have an IPv6 address first. */
    @Test
    fun anIpv4AddressIsTakenBeforeAnIpv6OneUnlessTheOtherIsPreferred() = real {
        val ipv4 = Endpoint.Udp("192.0.2.1", 5683)
        val ipv6 = Endpoint.Udp("2001:db8::1", 5683)
        val both = arrayOf("2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2")
        assertEquals<Endpoint>(ipv4, answering(*both).resolve("coap://device.example"))
        assertEquals<Endpoint>(ipv6, answering(*both, prefersIpv6 = true).resolve("coap://device.example"))
        assertEquals<Endpoint>(ipv6, answering("2001:db8::1").resolve("coap://device.example"))
        assertEquals<Endpoint>(ipv4, answering("192.0.2.1", prefersIpv6 = true).resolve("coap://device.example"))
    }

    @Test
    fun anUnknownHostIsUnresolved() = real {
        val unknown = DnsEndpointResolver(60.seconds, false, HostLookup { throw IOException("Name or service not known") })
        val failure = assertFailsWith<CoapException> { unknown.resolve("coap://nosuch.example") }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
        assertEquals("Cannot resolve 'nosuch.example': Name or service not known", failure.message)
    }

    /** A DNS server that is gone keeps the platform's call for up to half a minute. */
    @Test
    fun aLookupThatTakesTooLongIsGivenUp() = runTest {
        val gate = CompletableDeferred<Unit>()
        val slow = HostLookup {
            // On the caller's thread it would wait for the end of this test; so it fails instead.
            runBlocking { withTimeoutOrNull(10.seconds) { gate.await() } }
            emptyList()
        }
        val failure = assertFailsWith<CoapException> { DnsEndpointResolver(3.seconds, false, slow).resolve("coap://device.example") }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
        assertEquals("Cannot resolve 'device.example': no answer within 3s", failure.message)
        assertEquals(3000, currentTime)
        gate.complete(Unit)
        assertFailsWith<IllegalArgumentException> { DnsEndpointResolver(Duration.ZERO) }
        assertEquals("DnsEndpointResolver(timeout=5s, prefersIpv6=false)", DnsEndpointResolver().toString())
    }

    @Test
    fun whatNeedsNoLookupResolvesAsByDefault() = runTest {
        for (uri in listOf(
            "coap://192.0.2.1:61616", "coap://[2001:DB8:0::1]", "coap://localhost", "coap+tcp://device.example",
            "coaps+tcp://device.example", "coap+ws://device.example", "coaps+ws://device.example", "coap+tcp://[2001:db8::1]",
        )) {
            assertEquals(EndpointResolver.Default.resolve(uri), lookingNothingUp.resolve(uri), uri)
        }
    }

    /** RFC 6874 §2: `%25` stands for the `%` before the zone. A CoapUri built from its parts has the plain form. */
    @Test
    fun rfc6874Section2ALiteralMayHaveAZone() = runTest {
        val loopback = interfaceName(1)
        val link = Endpoint.Udp("fe80::1%$loopback", 5683)
        assertEquals<Endpoint>(link, lookingNothingUp.resolve("coap://[fe80::1%25$loopback]"))
        assertEquals<Endpoint>(link, lookingNothingUp.resolve("coap://[fe80::1%251]"))
        assertEquals<Endpoint>(link, lookingNothingUp.resolve(CoapUri(CoapScheme.COAP, "fe80::1%$loopback")))
        assertEquals<Endpoint>(Endpoint.Udp("fe80::1%25", 5683), lookingNothingUp.resolve("coap://[fe80::1%25]"), "interface 25")
        assertEquals<Endpoint>(Endpoint.Tcp("fe80::1%$loopback", 5683), lookingNothingUp.resolve("coap+tcp://[fe80::1%25$loopback]"))
        assertEquals<Endpoint>(
            Endpoint.Tcp("fe80::1%$loopback", 5684, usesTls = true),
            lookingNothingUp.resolve("coaps+tcp://[fe80::1%25$loopback]"),
        )
        val failure = assertFailsWith<CoapException> { lookingNothingUp.resolve("coap://[fe80::1%25nosuch0]") }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
    }
}
