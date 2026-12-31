package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapUri
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import dev.kcoap.transport.PeerIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class ProxyTargetsTest {
    private fun request(uri: String) =
        ProxyRequest(CoapCode.GET, CoapUri.parse(uri), CLIENT, PeerIdentity.None, hasOscore = false)

    private suspend fun ProxyTargets.permits(uri: String): Boolean = permitsTarget(request(uri))

    /** Whether a request to [uri] may go to [address], after its target was permitted. */
    private suspend fun ProxyTargets.permits(uri: String, address: String, port: Int = 5683): Boolean =
        permits(uri) && permitsAddress(request(uri), Endpoint.Udp(address, port))

    @Test
    fun nothingIsPermittedThatIsNotListed() = runTest {
        val targets = ProxyTargets { }
        assertFalse(targets.permits("coap://10.20.0.7"))
        assertFalse(targets.permits("coap://example.org"))
        assertFalse(targets.permitsAddress(request("coap://example.org"), Endpoint.Udp("192.0.2.1", 5683)))
    }

    @Test
    fun aNetworkEndsWhereItsPrefixSays() = runTest {
        val targets = ProxyTargets { network("10.20.4.0/22") }
        for (inside in listOf("10.20.4.1", "10.20.5.0", "10.20.7.254")) {
            assertTrue(targets.permits("coap://$inside", inside), inside)
        }
        for (outside in listOf("10.20.3.255", "10.20.8.0", "10.20.8.1", "10.21.4.1", "11.20.4.1")) {
            assertFalse(targets.permits("coap://$outside"), outside)
        }
    }

    @Test
    fun theNetworksOwnAndBroadcastAddressAreNoTargets() = runTest {
        val targets = ProxyTargets {
            network("10.20.4.0/22")
            network("192.0.2.4/31")
            network("192.0.2.9/32")
            network("2001:db8:7::/64")
        }
        assertFalse(targets.permits("coap://10.20.4.0"))
        assertFalse(targets.permits("coap://10.20.7.255"))
        assertFalse(targets.permits("coap://[2001:db8:7::]"), "the anycast address of the routers, RFC 4291 §2.6.1")
        assertTrue(targets.permits("coap://[2001:db8:7::1]"))
        // RFC 3021: both addresses of a /31 are hosts.
        assertTrue(targets.permits("coap://192.0.2.4") && targets.permits("coap://192.0.2.5"))
        assertTrue(targets.permits("coap://192.0.2.9"))
    }

    @Test
    fun aNetworkIsForAddressesOnItsPortsOnly() = runTest {
        val targets = ProxyTargets {
            network("10.20.0.0/16")
            network("10.30.0.0/16", ports = 5683..5684)
        }
        assertFalse(targets.permits("coap://10.20.0.7:5684"))
        assertTrue(targets.permits("coap://10.30.0.7:5684", "10.30.0.7", port = 5684))
        assertFalse(targets.permits("coap://10.30.0.7:5685"))
        assertFalse(targets.permits("coap://device-7.example.org"), "a name is never looked up for a network")
        for (scheme in listOf("coaps", "coap+tcp", "coaps+tcp", "coap+ws", "coaps+ws")) {
            assertFalse(targets.permits("$scheme://10.20.0.7:5683"), scheme)
        }
    }

    @Test
    fun exceptionsWinOverEverything() = runTest {
        val targets = ProxyTargets {
            network("10.20.0.0/16")
            server("coap://10.20.0.2")
            server("coap://boiler.example.org")
            except("10.20.0.1")
            except("10.20.0.2")
            except("10.20.9.0/24")
        }
        assertTrue(targets.permits("coap://10.20.0.7"))
        assertFalse(targets.permits("coap://10.20.0.1"))
        assertFalse(targets.permits("coap://10.20.0.2"))
        assertFalse(targets.permits("coap://10.20.9.77"))
        assertFalse(targets.permits("coap://boiler.example.org", "10.20.0.1"))
    }

    @Test
    fun aServerIsPermittedAsItIsWritten() = runTest {
        val targets = ProxyTargets {
            server("coap://Boiler.Example.ORG:61616")
            server("coap://127.0.0.1:5684")
        }
        assertTrue(targets.permits("coap://boiler.example.org:61616", "192.0.2.1", port = 61616))
        assertFalse(targets.permits("coap://boiler.example.org"))
        assertFalse(targets.permits("coap://boiler.example.org.:61616"))
        assertFalse(targets.permits("coap://evil.boiler.example.org:61616"))
        // Written out it is what the application wants.
        assertTrue(targets.permits("coap://127.0.0.1:5684", "127.0.0.1", port = 5684))
        assertFalse(targets.permits("coap://127.0.0.1"))
        assertFalse(targets.permits("coap://127.0.0.2:5684"))
    }

    @Test
    fun aNameNeverLeadsToTheProxysHostOrOutOfItsNetwork() = runTest {
        val targets = ProxyTargets {
            server("coap://anywhere.example.org")
            server("coap://boiler.example.org", within = "10.30.0.0/16")
        }
        assertTrue(targets.permits("coap://anywhere.example.org", "10.99.0.1"))
        for (address in listOf("127.0.0.1", "127.9.9.9", "::1", "169.254.169.254", "fe80::1", "::ffff:127.0.0.1")) {
            assertFalse(targets.permits("coap://anywhere.example.org", address), address)
            assertFalse(targets.permits("coap://boiler.example.org", address), address)
        }
        // DNS rebinding: the name is asked again for every request, and each answer is checked.
        assertTrue(targets.permits("coap://boiler.example.org", "10.30.0.7"))
        assertFalse(targets.permits("coap://boiler.example.org", "10.31.0.7"))
        assertFalse(targets.permits("coap://boiler.example.org", "2001:db8::7"))
    }

    @Test
    fun loopbackAndLinkLocalNeedAServerOfTheirOwn() = runTest {
        val everything = ProxyTargets {
            network("0.0.0.0/0")
            network("::/0")
        }
        for (address in listOf("127.0.0.1", "169.254.169.254", "[::1]", "[fe80::1]", "[::ffff:127.0.0.1]")) {
            assertFalse(everything.permits("coap://$address"), address)
        }
        assertTrue(everything.permits("coap://192.0.2.1") && everything.permits("coap://[2001:db8::1]"))
    }

    @Test
    fun anIpv4MappedAddressIsTheIpv4One() = runTest {
        val targets = ProxyTargets { network("10.20.0.0/16") }
        assertTrue(targets.permits("coap://[::ffff:10.20.0.7]", "10.20.0.7"))
        val mapped = ProxyTargets { except("::ffff:10.20.0.1").network("10.20.0.0/16") }
        assertFalse(mapped.permits("coap://10.20.0.1"))
        assertFalse(mapped.permits("coap://[::ffff:a14:1]"))
    }

    @Test
    fun aResolverThatChangesAnAddressIsNotFollowed() = runTest {
        val targets = ProxyTargets { network("10.20.0.0/16") }
        assertFalse(targets.permits("coap://10.20.0.7", "10.20.0.8"))
        assertFalse(targets.permits("coap://10.20.0.7", "10.20.0.7", port = 5684))
    }

    @Test
    fun addressesThatNoRequestGoesTo() {
        fun isNever(address: String) = ProxyAddressRules.isNeverPermitted(checkNotNull(IpLiteral.parse(address)))
        val never = listOf(
            "0.0.0.0", "0.1.2.3", "224.0.1.187", "239.255.255.255", "240.0.0.1", "255.255.255.255",
            "::", "ff02::fd", "ff05::fd",
            // With one of those, or the proxy's own host, inside: IPv4-compatible, NAT64, 6to4, Teredo.
            "::0.0.0.2", "::127.0.0.1", "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::e000:1bb",
            "2002:7f00:1::1", "2002:a9fe:a9fe::", "2001:0:4136:e378:8000:63bf:80ff:fffe",
        )
        for (address in never) assertTrue(isNever(address), address)
        val upToThePolicy = listOf(
            "10.20.0.7", "192.0.2.1", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "2001:db8::1",
            "64:ff9b::c000:201", "2002:c000:201::1",
        )
        for (address in upToThePolicy) assertFalse(isNever(address), address)
    }

    @Test
    fun whatMakesNoSenseIsRefusedWhenItIsWritten() {
        val networks = listOf(
            "10.20.0.1/16", "10.20.0.0/33", "10.20.0.0/", "10.20.0.0/-1", "10.20.0.0/16x",
            "example.org", "10.20/16", "::/129", "",
        )
        for (cidr in networks) {
            assertFailsWith<IllegalArgumentException>(cidr) { ProxyTargets { network(cidr) } }
            assertFailsWith<IllegalArgumentException>(cidr) { ProxyTargets { except(cidr) } }
        }
        for (ports in listOf(0..5683, 5683..65536, IntRange.EMPTY)) {
            assertFailsWith<IllegalArgumentException> { ProxyTargets { network("10.20.0.0/16", ports) } }
        }
        val servers = listOf(
            "coap://localhost", "coap://a.localhost", "coaps://example.org", "coap+tcp://example.org",
            "coap://example.org/path", "coap://example.org?q", "coap://0.0.0.0", "coap://224.0.1.187",
            "coap://[fe80::1%25eth0]", "http://example.org",
        )
        for (uri in servers) assertFailsWith<IllegalArgumentException>(uri) { ProxyTargets { server(uri) } }
        val targets = ProxyTargets.Builder()
        assertFailsWith<IllegalArgumentException> { targets.server("coap://10.20.0.7", within = "10.20.0.0/16") }
        assertFailsWith<IllegalArgumentException> { targets.server("coap://example.org", within = "10.20.0.1/16") }
    }

    @Test
    fun namesAreKnownToNeedAResolver() {
        assertTrue(ProxyTargets { server("coap://example.org") }.hasNames)
        assertFalse(ProxyTargets { server("coap://192.0.2.1").network("10.20.0.0/16") }.hasNames)
    }

    @Test
    fun theLogSaysHowMuchIsListed() {
        val targets = ProxyTargets { network("10.20.0.0/16") }
        assertEquals("ProxyTargets(0 servers, 1 networks, 0 exceptions)", targets.toString())
    }

    private companion object {
        val CLIENT = Endpoint.Udp("192.0.2.9", 40000)
    }
}
