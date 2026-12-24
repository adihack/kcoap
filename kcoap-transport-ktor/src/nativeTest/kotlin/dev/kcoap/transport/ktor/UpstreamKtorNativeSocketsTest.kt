package dev.kcoap.transport.ktor

import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.withTimeout

/**
 * Why kcoap makes its own socket calls on the native targets (PosixSocket). A test that fails here after an update
 * of ktor means that ktor fixed the bug; with all of them fixed, ktor's sockets can take over again.
 */
class UpstreamKtorNativeSocketsTest {
    /** ktor takes the 0 that recvfrom returns for an empty datagram for a closed socket. */
    @Test
    fun ktorsUdpSocketStopsReceivingAfterAnEmptyDatagram() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val socket = aSocket(selector).udp().bind(InetSocketAddress("127.0.0.1", 0))
        val endpoint = Endpoint.Udp("127.0.0.1", (socket.localAddress as InetSocketAddress).port)
        sendRawDatagram(endpoint, ByteArray(0))
        sendRawDatagram(endpoint, byteArrayOf(1))
        assertFailsWith<ClosedReceiveChannelException> { withTimeout(5.seconds) { socket.receive() } }
        socket.close()
        selector.close()
    }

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
