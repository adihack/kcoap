package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.test.runTest

/** IPv6 zones (RFC 4007 §11): which interface leads to a link-local peer. */
class ZoneTest {
    /** The loopback interface, on every system the first. */
    private val loopback = assertNotNull(interfaceName(1))

    private fun parse(host: String): IpAddress = assertNotNull(IpAddress.parse(host))

    @Test
    fun aZoneIsTheNameOrTheIndexOfAnInterface() {
        for (host in listOf("fe80::1%$loopback", "FE80:0::1%1", "fe80::1%$loopback")) {
            assertEquals(1, parse(host).scopeId)
            assertEquals("fe80::1%$loopback", parse(host).text)
        }
        assertEquals(0, parse("fe80::1").scopeId)
        assertEquals("fe80::1", parse("fe80::1").text)
        assertEquals("fe80::1%99999", parse("fe80::1%99999").text, "an index without interface")
        assertNull(interfaceName(99999))
    }

    @Test
    fun aZoneThatNamesNoInterfaceIsRefused() {
        for (zone in listOf("nosuch0", "", "0", "99999999999", "-1", "+1")) {
            val failure = assertFailsWith<IllegalArgumentException>(zone) { IpAddress.parse("fe80::1%$zone") }
            assertEquals("This host has no network interface '$zone'", failure.message)
        }
        assertNull(IpAddress.parse("192.0.2.1%$loopback"), "only IPv6 addresses have zones")
        assertNull(IpAddress.parse("device.example%$loopback"))
    }

    /** RFC 4007 §6: other addresses are unique, so a peer must not be another one for the interface it came through. */
    @Test
    fun onlyALinkLocalAddressIsReportedWithItsZone() {
        assertEquals(1, parse("2001:db8::1%1").scopeId)
        assertEquals("2001:db8::1", parse("2001:db8::1%1").text)
        assertEquals("ff02::fd", parse("ff02::fd%1").text)
        assertEquals("febf::1%$loopback", parse("febf::1%1").text)
        assertEquals("fec0::1", parse("fec0::1%1").text)
    }

    @Test
    fun aPeerIsReportedAsTheApplicationSentToIt() = runTest {
        val spellings = PeerSpellings()
        val received = parse("fe80::1%1")
        assertEquals("fe80::1%$loopback", spellings.hostOf(received), "a peer that nobody sent to")
        // The last one counts, also when it is the name the transport would choose itself.
        for (host in listOf("fe80::1%$loopback", "fe80::1%1", "fe80::1%1", "fe80::1%$loopback")) {
            spellings.sent(host, parse(host))
            assertEquals(host, spellings.hostOf(received))
        }
        assertEquals("fe80::1%99999", spellings.hostOf(IpAddress(received.bytes, 99999)), "another link's fe80::1 is another peer")

        spellings.sent("fe80::2", parse("fe80::2"))
        assertEquals("fe80::2", spellings.hostOf(parse("fe80::2%1")), "the system picked the interface")
        spellings.sent("2001:db8::1%1", parse("2001:db8::1%1"))
        assertEquals("2001:db8::1%1", spellings.hostOf(parse("2001:db8::1")), "a zone the address did not need")
        spellings.sent("2001:db8::2", parse("2001:db8::2"))
        assertEquals("2001:db8::2", spellings.hostOf(parse("2001:db8::2")))
    }

    /** RFC 7252 §5.3.2: a response comes from the endpoint the request went to, which is the one last sent to. */
    @Test
    fun theLastSpellingCountsInEveryOrder() = runTest {
        val received = parse("fe80::1%1")
        val spelled = listOf("fe80::1", "fe80::1%$loopback", "fe80::1%1")
        for (first in spelled) for (second in spelled) {
            val spellings = PeerSpellings()
            for (host in listOf(first, second, first)) {
                spellings.sent(host, parse(host))
                assertEquals(host, spellings.hostOf(received), "$first, $second, $first")
            }
        }
        val spellings = PeerSpellings()
        for (host in listOf("2001:db8::1%1", "2001:db8::1", "2001:db8::1%$loopback")) {
            spellings.sent(host, parse(host))
            assertEquals(host, spellings.hostOf(parse("2001:db8::1")))
        }
    }

    /** RFC 4007 §4: the same address on two links is two peers, until the application leaves the choice to the system. */
    @Test
    fun aSpellingReplacesOnlyThoseOfTheSamePeer() = runTest {
        val spellings = PeerSpellings()
        for (host in listOf("fe80::1%99998", "fe80::1%1", "fe80::11%1")) spellings.sent(host, parse(host))
        assertEquals("fe80::1%99998", spellings.hostOf(parse("fe80::1%99998")))
        assertEquals("fe80::1%1", spellings.hostOf(parse("fe80::1%1")))
        spellings.sent("fe80::1", parse("fe80::1"))
        assertEquals("fe80::1", spellings.hostOf(parse("fe80::1%99998")), "the system picked an interface")
        assertEquals("fe80::1", spellings.hostOf(parse("fe80::1%1")))
        assertEquals("fe80::11%1", spellings.hostOf(parse("fe80::11%1")), "another address")
    }

    /** A send that failed reached nobody, so the spelling before it counts, unless a later send chose another. */
    @Test
    fun aSpellingThatWasNotSentToIsTakenBack() = runTest {
        val received = parse("fe80::1%1")
        val spelled = listOf("fe80::1", "fe80::1%$loopback", "fe80::1%1")
        for (before in spelled + null) for (failed in spelled) {
            val spellings = PeerSpellings()
            before?.let { spellings.sent(it, parse(it)) }
            spellings.sent("fe80::1%99998", parse("fe80::1%99998"))
            before?.let { spellings.sent(it, parse(it)) }
            val undo = spellings.sent(failed, parse(failed))
            assertEquals(failed, spellings.hostOf(received))
            undo()
            assertEquals(before ?: "fe80::1%$loopback", spellings.hostOf(received), "$before, then $failed failed")

            for (later in spelled - failed) {
                val undoTwice = spellings.sent(failed, parse(failed))
                spellings.sent(later, parse(later))
                undoTwice()
                assertEquals(later, spellings.hostOf(received), "$later was sent to after $failed")
            }
        }
        val spellings = PeerSpellings()
        val undo = spellings.sent("2001:db8::1", parse("2001:db8::1"))
        spellings.sent("2001:db8::1%1", parse("2001:db8::1%1"))
        undo()
        assertEquals("2001:db8::1%1", spellings.hostOf(parse("2001:db8::1")))
    }

    /** What the application sends to is up to it, but not how much of it is kept. */
    @Test
    fun theSpellingsKeptAreBounded() = runTest {
        val spellings = PeerSpellings()
        for (i in 1..257) spellings.sent("fe80::${i.toString(16)}%1", parse("fe80::${i.toString(16)}%1"))
        assertEquals("fe80::1%$loopback", spellings.hostOf(parse("fe80::1%1")), "the oldest is gone")
        assertEquals("fe80::2%1", spellings.hostOf(parse("fe80::2%1")))
        assertEquals("fe80::101%1", spellings.hostOf(parse("fe80::101%1")))

        // A send without a zone that fails gives back the zones it replaced, the latest of them where that is too many.
        for (index in 90002..90256) spellings.sent("fe80::1%0$index", parse("fe80::1%$index"))
        val undo = spellings.sent("fe80::1", parse("fe80::1"))
        for (i in 1..10) spellings.sent("fe80::2:$i%1", parse("fe80::2:$i%1"))
        undo()
        assertEquals("fe80::1%90002", spellings.hostOf(parse("fe80::1%90002")), "the oldest is gone")
        assertEquals("fe80::1%090256", spellings.hostOf(parse("fe80::1%90256")))
        assertEquals("fe80::2:1%1", spellings.hostOf(parse("fe80::2:1%1")))
    }

    /** Runs [block] with a link-local address of this host. A host without one, such as a container, skips the test. */
    private fun withLinkLocalAddress(block: suspend (IpAddress) -> Unit) = real {
        val address = linkLocalAddress() ?: return@real println("Skipped: this host has no link-local IPv6 address")
        block(address)
    }

    /**
     * A failure of the network, after which a Confirmable message is sent again (RFC 7252 §4.2), and not the caller's
     * mistake, which ends the exchange: a server answers a peer whose interface may just have gone.
     */
    @Test
    fun sendingThroughAnInterfaceThatIsGoneFailsAsTheNetworkDoes() = real {
        val transport = KtorUdpTransport.bind("::1")
        try {
            val failure = failureOf { transport.send(Endpoint.Udp("fe80::1%nosuch0", 5683), byteArrayOf(1)) }
            assertEquals("Cannot reach Udp(host=fe80::1%nosuch0, port=5683). This host has no network interface 'nosuch0'", failure.message)
        } finally {
            transport.close()
        }
    }

    /** A response whose peer lost the zone would match no request (RFC 7252 §5.3.2). */
    @Test
    fun aLinkLocalServerAnswersHoweverItsZoneIsWritten() = withLinkLocalAddress { address ->
        val name = assertNotNull(interfaceName(address.scopeId))
        val scope = CoroutineScope(Dispatchers.IO)
        val transport = KtorUdpTransport.bind("::")
        val server = CoapServer(transport, scope) { resource("peer") { get { CoapResponse.content((peer as Endpoint.Udp).host) } } }
        try {
            for (zone in listOf(name, address.scopeId.toString())) {
                val peer = Endpoint.Udp("${address.literal}%$zone", transport.localEndpoint.port)
                val client = CoapClient(KtorUdpTransport.bind("::"), scope, CoapClientConfig { resolver = { peer } })
                val answer = client.get("coap://device.example/peer").payloadAsText()
                assertEquals("${address.literal}%$name", answer, "the server can answer, and tell which link it was")
                client.close()
            }
        } finally {
            server.close()
            scope.cancel()
        }
    }

    /** Without a zone Linux sends nothing to a link-local peer: a request that goes nowhere must not rename the peer. */
    @Test
    fun aSendThatFailsLeavesThePeersNameAsItWas() = withLinkLocalAddress { address ->
        val transport = KtorUdpTransport.bind("::")
        val other = KtorUdpTransport.bind("::")
        try {
            val peer = Endpoint.Udp("${address.literal}%${address.scopeId}", other.localEndpoint.port)
            val unzoned = Endpoint.Udp(address.literal, other.localEndpoint.port)
            val zoned = Endpoint.Udp(address.text, transport.localEndpoint.port)
            transport.send(peer, byteArrayOf(1))
            val isSent = runCatching { transport.send(unzoned, byteArrayOf(2)) }.isSuccess
            other.send(zoned, byteArrayOf(3))
            assertEquals<Endpoint>(if (isSent) unzoned else peer, assertIs<DatagramEvent.Received>(transport.receive()).from)

            transport.send(peer, byteArrayOf(4))
            other.send(zoned, byteArrayOf(5))
            assertEquals<Endpoint>(peer, assertIs<DatagramEvent.Received>(transport.receive()).from)
        } finally {
            transport.close()
            other.close()
        }
    }

    @Test
    fun aTcpPeerHasItsZoneToo() = withLinkLocalAddress { address ->
        val listener = KtorTcpListener.bind(address.text)
        val connector = KtorTcpConnector()
        try {
            assertEquals(address.text, listener.localEndpoint.host)
            coroutineScope {
                val accepted = async { listener.accept() }
                val peer = Endpoint.Tcp("${address.literal}%${address.scopeId}", listener.localEndpoint.port)
                val connection = connector.connect(peer)
                assertEquals<Endpoint>(peer, connection.remote)
                assertEquals(address.text, (assertNotNull(accepted.await()).remote as Endpoint.Tcp).host)
                connection.close()
            }
        } finally {
            listener.close()
            connector.close()
        }
    }
}
