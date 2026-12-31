package dev.kcoap.transport.ktor

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO

/**
 * Why kcoap makes its own socket calls on the native targets (PosixSocket). When this fails after an update of ktor,
 * ktor fixed the bug, and its sockets can take over again.
 */
class UpstreamKtorNativeSocketsTest {
    /** ktor builds the sockaddr_in6 without the address, so a listener meant for this host serves every interface. */
    @Test
    fun ktorsSocketsBindTheAnyAddressInsteadOfAnIpv6One() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = aSocket(selector).tcp().bind(InetSocketAddress("::1", 0))
        assertEquals("::", (listener.localAddress as InetSocketAddress).hostname)
        listener.close()
        selector.close()
    }
}
