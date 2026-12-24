package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import io.ktor.client.plugins.websocket.WebSocketException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/** The client that `KtorWebSocketConnector()` brings, against a server that means it no good: the limits of `limitFrames`. */
class HostileWebSocketServerTest {
    /** Answers one opening handshake (RFC 6455 §4.2.2), and then does what [behave] says with the socket. */
    private fun against(behave: (Socket) -> Unit, client: suspend (MessageConnection) -> Unit) = runBlocking(Dispatchers.IO) {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            // A small buffer, so that a server that does not read is felt soon.
            server.receiveBufferSize = 4096
            var accepted: Socket? = null
            thread(isDaemon = true) { server.accept().also { accepted = it }.run { answerHandshake(this); behave(this) } }
            val connector = KtorWebSocketConnector()
            try {
                withTimeout(20.seconds) { client(connector.connect(Endpoint.WebSocket.of("127.0.0.1", server.localPort)) as MessageConnection) }
            } finally {
                accepted?.close()
                connector.close()
            }
        }
    }

    private fun answerHandshake(socket: Socket) {
        val request = StringBuilder()
        while (!request.endsWith("\r\n\r\n")) request.append(socket.getInputStream().read().toChar())
        val key = request.lines().first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }.substringAfter(':').trim()
        val digest = MessageDigest.getInstance("SHA-1").digest("${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encodeToByteArray())
        val response = listOf(
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Accept: ${Base64.getEncoder().encodeToString(digest)}",
            "Sec-WebSocket-Protocol: ${CoapScheme.WEBSOCKET_SUBPROTOCOL}",
        )
        socket.getOutputStream().write(response.joinToString("\r\n", postfix = "\r\n\r\n").encodeToByteArray())
    }

    /**
     * RFC 6455 §5.2: ten bytes announce a frame of 1 GiB, for which ktor by itself would set the memory aside. Sent a
     * moment after the handshake, since ktor's CIO client reads before it sets the limit (docs/platforms.md).
     */
    @Test
    fun aServerThatAnnouncesAHugeFrameIsLeft() = against({ socket ->
        Thread.sleep(300)
        socket.getOutputStream().write(byteArrayOf(0x82.toByte(), 127) + ByteBuffer.allocate(8).putLong(1L shl 30).array())
    }) { client ->
        val refused = assertFailsWith<WebSocketException> { client.receive() }
        assertEquals("The peer sent a frame above ${1 shl 20} bytes", refused.message)
    }

    /** RFC 6455 §7.4.1: why a server closed is worth knowing, or a client sends the same message again and again. */
    @Test
    fun theCloseCodeOfTheServerReachesTheCaller() = against({ socket ->
        val text = "too large".encodeToByteArray()
        socket.getOutputStream().write(byteArrayOf(0x88.toByte(), (2 + text.size).toByte(), (1009 shr 8).toByte(), (1009 and 0xff).toByte()) + text)
    }) { client ->
        val closed = assertFailsWith<WebSocketException> { client.receive() }
        assertEquals("The peer closed the WebSocket with 1009 TOO_BIG: too large", closed.message)
    }

    /** A server that does not read holds the client up, whose queues would otherwise take whatever it is given. */
    @Test
    fun sendingWaitsForAServerThatDoesNotRead() = against({ }) { client ->
        assertTakesLittle(client)
        client.close()
    }
}

/**
 * Sends to a peer that does not read for as long as [connection] takes it, for three seconds at most. ktor's queues hold
 * 1040 frames on the JVM, whatever their size; kcoap lets 64 KiB into them, ktor's sockets take 3 MiB more, and the
 * system's about 4.
 */
internal suspend fun assertTakesLittle(connection: MessageConnection) {
    val message = ByteArray(64 * 1024)
    var sent = 0
    withTimeoutOrNull(3.seconds) {
        while (sent < 1000) {
            connection.send(message)
            sent++
        }
    }
    assertTrue(sent < 300, "$sent messages of 64 KiB were taken")
}
