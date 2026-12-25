package dev.kcoap.transport.ktor

import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException

/** What a datagram peer, or the application at an awkward moment, can do to a UDP transport. */
class AwkwardUdpPeersTest {
    private suspend fun KtorUdpTransport.receiveBytes(): ByteArray = assertIs<DatagramEvent.Received>(receive()).datagram

    /** RFC 768: a datagram may have no data. Anyone can send one, so it must not end the transport. */
    @Test
    fun anEmptyDatagramIsReceivedAndDoesNotEndTheTransport() = real {
        val transport = KtorUdpTransport.bind("127.0.0.1")
        try {
            repeat(10) { sendRawDatagram(transport.localEndpoint, ByteArray(0)) }
            sendRawDatagram(transport.localEndpoint, byteArrayOf(1, 2, 3))
            repeat(10) { assertEquals(0, transport.receiveBytes().size) }
            assertContentEquals(byteArrayOf(1, 2, 3), transport.receiveBytes())
        } finally {
            transport.close()
        }
    }

    @Test
    fun theLargestDatagramArrivesWhole() = real {
        val a = KtorUdpTransport.bind("127.0.0.1", maxDatagramSize = LARGEST_DATAGRAM)
        val b = KtorUdpTransport.bind("127.0.0.1")
        try {
            val largest = ByteArray(LARGEST_DATAGRAM) { (it * 31).toByte() }
            sendRawDatagram(b.localEndpoint, largest)
            assertContentEquals(largest, b.receiveBytes())
            a.send(b.localEndpoint, largest)
            assertContentEquals(largest, b.receiveBytes())
            sendRawDatagram(b.localEndpoint, byteArrayOf(1))
            assertContentEquals(byteArrayOf(1), b.receiveBytes(), "nothing of the last datagram is left")
        } finally {
            a.close()
            b.close()
        }
    }

    /** A datagram to a port nobody listens on brings an ICMP error back, which is not the socket's own failure. */
    @Test
    fun anUnreachablePeerDoesNotEndTheTransport() = real {
        val gone = KtorUdpTransport.bind("127.0.0.1").run { close().let { localEndpoint } }
        val a = KtorUdpTransport.bind("127.0.0.1")
        try {
            repeat(3) { a.send(gone, byteArrayOf(1)) }
            sendRawDatagram(a.localEndpoint, byteArrayOf(2))
            assertContentEquals(byteArrayOf(2), a.receiveBytes())
            a.send(a.localEndpoint, byteArrayOf(3))
            assertContentEquals(byteArrayOf(3), a.receiveBytes())
        } finally {
            a.close()
        }
    }

    @Test
    fun manySendersAtOnceLoseNothing() = real {
        val receiver = KtorUdpTransport.bind("127.0.0.1")
        val sender = KtorUdpTransport.bind("127.0.0.1")
        try {
            coroutineScope {
                List(50) { n -> async { sender.send(receiver.localEndpoint, byteArrayOf(n.toByte())) } }.awaitAll()
            }
            assertEquals((0 until 50).toSet(), List(50) { receiver.receiveBytes().single().toInt() }.toSet())
        } finally {
            receiver.close()
            sender.close()
        }
    }

    @Test
    fun closingEndsAWaitingReceiveWithAFailure() = real {
        val transport = KtorUdpTransport.bind("127.0.0.1")
        coroutineScope {
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { failureOf { transport.receive() } }
            delay(0.1.seconds)
            transport.close()
            transport.close()
            withTimeout(5.seconds) { waiting.await() }
        }
        failureOf { transport.receive() }
        failureOf { transport.send(Endpoint.Udp("127.0.0.1", 9), byteArrayOf(1)) }
    }

    /** The application owns the selector it passes, and may close it first. */
    @Test
    fun closingTheSelectorEndsAWaitingReceiveWithAFailure() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val transport = KtorUdpTransport.bind("127.0.0.1", selector = selector)
        coroutineScope {
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { failureOf { transport.receive() } }
            delay(0.1.seconds)
            selector.close()
            withTimeout(5.seconds) { waiting.await() }
        }
        transport.close()
    }

    /** What a server that restarts in place does. */
    @Test
    fun thePortIsFreeWhenCloseReturns() = real {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            // Below the ports that the system gives to other tests, which would take this one while it is free.
            val port = generateSequence { Random.nextInt(20_000, 32_000) }.first { isFree(it) }
            // With the application's selector, closing the transport's own cannot free the port.
            repeat(300) { KtorUdpTransport.bind("127.0.0.1", port, selector = selector.takeIf { _ -> it % 2 == 0 }).close() }
        } finally {
            selector.close()
        }
    }

    private suspend fun isFree(port: Int): Boolean = try {
        KtorUdpTransport.bind("127.0.0.1", port).close()
        true
    } catch (_: IOException) {
        false
    }

    /** A socket on :: serves both families, and names an IPv4 peer by its IPv4 address. */
    @Test
    fun aDualStackSocketReachesAnIpv4Peer() = real {
        val dual = KtorUdpTransport.bind("::")
        val ipv4 = KtorUdpTransport.bind("127.0.0.1")
        try {
            assertEquals("::", dual.localEndpoint.host)
            dual.send(ipv4.localEndpoint, byteArrayOf(1))
            val request = assertIs<DatagramEvent.Received>(ipv4.receive())
            assertEquals<Endpoint>(Endpoint.Udp("127.0.0.1", dual.localEndpoint.port), request.from)
            ipv4.send(request.from, byteArrayOf(2))
            assertEquals<Endpoint>(ipv4.localEndpoint, assertIs<DatagramEvent.Received>(dual.receive()).from)
        } finally {
            dual.close()
            ipv4.close()
        }
    }

    /** Its socket cannot send there at all; the caller learns it at once instead of after the last retransmission. */
    @Test
    fun anIpv4SocketRefusesAnIpv6Peer() = real {
        val transport = KtorUdpTransport.bind("127.0.0.1")
        try {
            val failure = assertFailsWith<IllegalArgumentException> { transport.send(Endpoint.Udp("2001:db8::1", 5683), byteArrayOf(1)) }
            assertEquals("A UDP socket on the IPv4 address 127.0.0.1 cannot reach 2001:db8::1; bind to :: to reach both", failure.message)
        } finally {
            transport.close()
        }
    }

    /** Responses match by address, so a name has to be looked up before, by the client's resolver. */
    @Test
    fun aNameIsNoPeer() = real {
        val transport = KtorUdpTransport.bind("127.0.0.1")
        try {
            val failure = assertFailsWith<IllegalArgumentException> { transport.send(Endpoint.Udp("localhost", 9), byteArrayOf(1)) }
            assertEquals("A UDP peer has an IP address, which 'localhost' is not: look the name up first", failure.message)
        } finally {
            transport.close()
        }
    }
}
