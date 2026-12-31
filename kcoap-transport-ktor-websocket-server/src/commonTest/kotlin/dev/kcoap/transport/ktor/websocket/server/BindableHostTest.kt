package dev.kcoap.transport.ktor.websocket.server

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** ktor's native server engine leaves out the address of an IPv6 socket, and so listens on every interface. */
class BindableHostTest {
    @Test
    fun anEngineThatDropsIpv6AddressesIsNotGivenOne() {
        for (host in listOf("::1", "[::1]", "0:0:0:0:0:0:0:1", "fe80::1%eth0", "2001:db8::1", "::ffff:127.0.0.1")) {
            val refused = assertFailsWith<IllegalArgumentException>(host) { bindableHost(host, bindsIpv6Addresses = false) }
            assertTrue("would listen on every interface instead of $host" in refused.message.orEmpty(), refused.message)
        }
    }

    @Test
    fun everyInterfaceAndIpv4AreGivenAsTheyAre() {
        for (host in listOf("0.0.0.0", "127.0.0.1", "192.0.2.1", "::", "coap.example.com")) {
            assertEquals(host, bindableHost(host, bindsIpv6Addresses = false))
        }
        assertEquals("127.0.0.1", bindableHost("localhost", bindsIpv6Addresses = false), "its first address may be ::1")
        assertEquals("127.0.0.1", bindableHost("LocalHost", bindsIpv6Addresses = false))
    }

    @Test
    fun anEngineThatBindsToThemIsGivenEveryHost() {
        for (host in listOf("::1", "localhost", "127.0.0.1", "::")) assertEquals(host, bindableHost(host, bindsIpv6Addresses = true))
    }
}
