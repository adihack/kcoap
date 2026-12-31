package dev.kcoap.transport.ktor

import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionId
import io.ktor.network.selector.SelectorManager
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

class KtorUdpTransportTest {
    @Test
    fun datagramsTravelBetweenTwoSocketsWithCanonicalAddresses() = real {
        val a = KtorUdpTransport.bind("127.0.0.1")
        val b = KtorUdpTransport.bind("127.0.0.1", maxDatagramSize = 2000)
        try {
            assertEquals("127.0.0.1", a.localEndpoint.host)
            assertTrue(a.localEndpoint.port > 0)
            assertEquals(1152, a.maxDatagramSize)
            assertEquals(2000, b.maxDatagramSize)

            a.send(b.localEndpoint, byteArrayOf(1, 2, 3))
            val received = assertIs<DatagramEvent.Received>(b.receive())
            assertEquals(a.localEndpoint, received.from)
            assertContentEquals(byteArrayOf(1, 2, 3), received.datagram)

            b.send(received.from, ByteArray(1500) { 7 })
            assertEquals(1500, (a.receive() as DatagramEvent.Received).datagram.size, "larger datagrams are received")
            assertTrue(a.toString().contains(a.localEndpoint.port.toString()))
        } finally {
            a.close()
            b.close()
        }
    }

    @Test
    fun ipv6LoopbackIsReportedInCanonicalForm() = real {
        val a = KtorUdpTransport.bind("::1")
        val b = KtorUdpTransport.bind("::1")
        try {
            a.send(Endpoint.Udp("::1", b.localEndpoint.port), byteArrayOf(9))
            val received = b.receive() as DatagramEvent.Received
            assertEquals(Endpoint.Udp("::1", a.localEndpoint.port), received.from)
        } finally {
            a.close()
            b.close()
        }
    }

    @Test
    fun sendingIsLimitedToUdpEndpointsAndTheDatagramSize() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val a = KtorUdpTransport.bind("127.0.0.1", selector = selector)
        try {
            assertFailsWith<IllegalArgumentException> { a.send(Endpoint.Udp("127.0.0.1", 9), ByteArray(1153)) }
            val secure = Endpoint.Secure(SessionId(1), 0, Endpoint.Udp("127.0.0.1", 9), PeerIdentity.None)
            assertFailsWith<IllegalArgumentException> { a.send(secure, ByteArray(1)) }
            assertFailsWith<IllegalArgumentException> { KtorUdpTransport.bind(port = 70000) }
            assertFailsWith<IllegalArgumentException> { KtorUdpTransport.bind(maxDatagramSize = 10) }
            assertFailsWith<IllegalArgumentException> { KtorUdpTransport.bind(receiveBufferSize = 0) }
        } finally {
            a.close()
            selector.close()
        }
    }

    @Test
    fun theSystemKeepsAsManyUnreadDatagramsAsTheReceiveBufferHolds() = real {
        // Fewer than any system's default holds, and many times what 4 KiB do.
        val sent = 150
        suspend fun kept(receiveBufferSize: Int?): Int {
            val receiver = KtorUdpTransport.bind("127.0.0.1", receiveBufferSize = receiveBufferSize)
            val sender = KtorUdpTransport.bind("127.0.0.1")
            try {
                repeat(sent) { sender.send(receiver.localEndpoint, ByteArray(100)) }
                var count = 0
                while (withTimeoutOrNull(500.milliseconds) { receiver.receive() } != null) count++
                return count
            } finally {
                sender.close()
                receiver.close()
            }
        }
        assertEquals(sent, kept(receiveBufferSize = null))
        assertEquals(sent, kept(receiveBufferSize = 1 shl 20))
        val few = kept(receiveBufferSize = 4096)
        assertTrue(few in 1 until sent / 2, "4 KiB held $few datagrams of 100 bytes")
    }

    /**
     * A gateway with a client per device, each with a selector of its own. A selector occupies a thread for half a
     * second at a time, natively until a datagram comes. If that is one of the 64 of `Dispatchers.IO`, the rounds take
     * more than the 20 seconds of [real], natively for ever.
     */
    @Test
    fun moreTransportsThanDispatchersIoHasThreadsReceiveAtOnce() = real {
        val transports = List(160) { KtorUdpTransport.bind("127.0.0.1") }
        suspend fun round() = coroutineScope {
            val received = transports.map { async { (it.receive() as DatagramEvent.Received).datagram.single() } }
            // Until every selector waits for its socket.
            delay(200.milliseconds)
            val sender = transports.first()
            transports.forEachIndexed { index, to -> sender.send(to.localEndpoint, byteArrayOf(index.toByte())) }
            assertEquals(List(160) { it.toByte() }, received.awaitAll())
        }
        try {
            repeat(8) { round() }
        } finally {
            transports.forEach { it.close() }
        }
    }

    @Test
    fun bindingATakenPortFails() = real {
        val a = KtorUdpTransport.bind("127.0.0.1")
        try {
            val port = a.localEndpoint.port
            val error = assertFailsWith<IOException> { KtorUdpTransport.bind("127.0.0.1", port) }
            assertContains(error.message.orEmpty(), "127.0.0.1:$port")
        } finally {
            a.close()
        }
    }
}
