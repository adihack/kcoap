package dev.kcoap.coap.interop

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Assumptions.assumeTrue

/** [Libcoap], which the cross-tests of this module run on, when a `coap-client` does not end. */
class LibcoapTest {
    @BeforeTest
    fun needsLibcoap() = assumeTrue(Libcoap.isAvailable, "Docker with ${Libcoap.IMAGE} is needed for libcoap interop")

    /**
     * Killing `docker run` leaves its container running. A Confirmable request without an answer goes again after 2 to
     * 3 s and after 4 to 6 s more (RFC 7252 §4.2), so a client that lived on would be heard within 8 s.
     */
    @Test
    fun aClientPastItsLimitSendsNothingMore() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { silent ->
            val result = Libcoap.client("-B", "60", "coap://127.0.0.1:${silent.localPort}/", timeoutSeconds = 5)

            assertEquals(-1, result.exitCode, "$result")
            val packet = DatagramPacket(ByteArray(64), 64)
            // What came before the client was stopped, which includes the request, is in the socket's buffer.
            silent.soTimeout = 1
            silent.receive(packet)
            assertFailsWith<SocketTimeoutException> { while (true) silent.receive(packet) }
            silent.soTimeout = 8_000
            assertFailsWith<SocketTimeoutException>("a stopped client is still sending") { silent.receive(packet) }
        }
    }
}
