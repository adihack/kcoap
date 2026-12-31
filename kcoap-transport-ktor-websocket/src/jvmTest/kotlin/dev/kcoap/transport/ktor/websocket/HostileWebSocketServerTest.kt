package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import io.ktor.client.plugins.websocket.WebSocketException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/** The client that `KtorWebSocketConnector()` brings, against a server that means it no good: the limits of `limitFrames`. */
class HostileWebSocketServerTest {
    /** What follows the answer to the handshake in the same write, so that it is there when the client starts to read. */
    private var sentWithTheAnswer = ByteArray(0)

    /** Answers one opening handshake (RFC 6455 §4.2.2), and then does what [behave] says with the socket. */
    private fun against(behave: (Socket) -> Unit, client: suspend (MessageConnection) -> Unit) = againstServer(behave) { connector, peer ->
        client(connector.connect(peer) as MessageConnection)
    }

    private fun againstServer(
        behave: (Socket) -> Unit,
        subprotocol: String = CoapScheme.WEBSOCKET_SUBPROTOCOL,
        client: suspend (KtorWebSocketConnector, Endpoint) -> Unit,
    ) = runBlocking(Dispatchers.IO) {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            // A small buffer, so that a server that does not read is felt soon.
            server.receiveBufferSize = 4096
            var accepted: Socket? = null
            serving {
                server.accept().also { accepted = it }.run {
                    answerHandshake(this, subprotocol)
                    behave(this)
                }
            }
            val connector = KtorWebSocketConnector()
            try {
                withTimeout(20.seconds) { client(connector, Endpoint.WebSocket.of("127.0.0.1", server.localPort)) }
            } finally {
                accepted?.close()
                connector.close()
            }
        }
    }

    /** The server's side, which ends when the test closes its sockets; on Android, what a thread throws ends the process. */
    private fun serving(block: () -> Unit) {
        thread(isDaemon = true) {
            try {
                block()
            } catch (_: SocketException) {
                // The client is done, and so is the server.
            }
        }
    }

    private fun answerHandshake(socket: Socket, subprotocol: String) {
        val request = StringBuilder()
        while (!request.endsWith("\r\n\r\n")) request.append(socket.getInputStream().read().toChar())
        val key = request.lines().first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }.substringAfter(':').trim()
        val digest = MessageDigest.getInstance("SHA-1").digest("${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encodeToByteArray())
        val response = listOf(
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Accept: ${Base64.getEncoder().encodeToString(digest)}",
            "Sec-WebSocket-Protocol: $subprotocol",
        )
        val answer = response.joinToString("\r\n", postfix = "\r\n\r\n").encodeToByteArray()
        socket.getOutputStream().write(answer + sentWithTheAnswer)
    }

    /** RFC 6455 §5.2: ten bytes announce a frame of 1 GiB. */
    private val hugeFrame = byteArrayOf(0x82.toByte(), 127) + ByteBuffer.allocate(8).putLong(1L shl 30).array()

    /** Announced once the client is connected: ktor's CIO client reads before it sets the limit (docs/platforms.md). */
    @Test
    fun aServerThatAnnouncesAHugeFrameIsLeft() {
        val connected = CountDownLatch(1)
        against({ socket ->
            connected.await()
            socket.getOutputStream().write(hugeFrame)
        }) { client ->
            connected.countDown()
            val refused = assertFailsWith<WebSocketException> { client.receive() }
            assertEquals("The peer sent a frame above ${1 shl 20} bytes", refused.message)
        }
    }

    /**
     * Announced with the answer to the handshake, the frame comes before the limit in some of the rounds and is then not
     * refused. The client waits for it, but sets no memory aside for what has not arrived.
     */
    @Test
    fun aHugeFrameAnnouncedWithTheHandshakeCostsNoMemory() {
        sentWithTheAnswer = hugeFrame
        repeat(20) { round ->
            against({}) { client ->
                val refused = runCatching { withTimeoutOrNull(100.milliseconds) { client.receive() } }.exceptionOrNull()
                if (refused != null) assertEquals("The peer sent a frame above ${1 shl 20} bytes", refused.message)
                val used = Runtime.getRuntime().run { totalMemory() - freeMemory() }
                assertTrue(used < 1L shl 30, "round $round: $used bytes of the heap are in use")
            }
        }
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

    /**
     * A server that does not read holds the client up, whose queues would otherwise take whatever it is given. The
     * Close frame cannot reach it either; ktor's CIO client keeps the TCP connection then until the connector closes
     * (docs/platforms.md).
     */
    @Test
    fun sendingWaitsForAServerThatDoesNotRead() {
        val closed = CountDownLatch(1)
        val ended = CompletableDeferred<Boolean>()
        againstServer({ closed.await(); ended.complete(it.failsToSend()) }) { connector, peer ->
            val client = connector.connect(peer) as MessageConnection
            assertTakesLittle(client)
            client.close()
            connector.close()
            closed.countDown()
            assertTrue(ended.await(), "the TCP connection is still open")
        }
    }

    /** Whether the client closed the TCP connection, whatever it sent before, within ten seconds. */
    private fun Socket.seesTheEnd(): Boolean {
        soTimeout = 10_000
        return try {
            getInputStream().readBytes()
            true
        } catch (_: SocketTimeoutException) {
            false
        } catch (_: SocketException) {
            true
        }
    }

    /** Whether the client's socket is gone within ten seconds, found out without reading: Pongs nobody asked for fail then. */
    private fun Socket.failsToSend(): Boolean {
        repeat(200) {
            try {
                getOutputStream().write(byteArrayOf(0x8a.toByte(), 0))
            } catch (_: SocketException) {
                return true
            }
            Thread.sleep(50)
        }
        return false
    }

    /** RFC 6455 §7.1.1: a server that does not answer the Close frame does not keep the client's TCP connection. */
    @Test
    fun aServerThatNeverAnswersACloseIsCutOff() {
        val ended = CompletableDeferred<Boolean>()
        against({ ended.complete(it.seesTheEnd()) }) { client ->
            client.close()
            assertTrue(ended.await(), "the TCP connection is still open")
        }
    }

    /** RFC 8323 §4.1: nor does one that selected another subprotocol than `coap`, which no caller could close. */
    @Test
    fun rfc8323Section4_1AServerWithAnotherSubprotocolIsCutOff() {
        val ended = CompletableDeferred<Boolean>()
        againstServer({ ended.complete(it.seesTheEnd()) }, subprotocol = "mqtt") { connector, peer ->
            val refused = assertFailsWith<IllegalStateException> { connector.connect(peer) }
            assertEquals("$peer did not select the WebSocket subprotocol coap (got mqtt)", refused.message)
            assertTrue(ended.await(), "the TCP connection is still open")
        }
    }

    /** A server that takes the TCP connection and never answers the handshake keeps nothing of a client that gave up. */
    @Test
    fun aHandshakeThatIsGivenUpEndsTheConnection() = runBlocking(Dispatchers.IO) {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val ended = CompletableDeferred<Boolean>()
            serving { server.accept().use { ended.complete(it.seesTheEnd()) } }
            val connector = KtorWebSocketConnector()
            try {
                assertNull(withTimeoutOrNull(500.milliseconds) { connector.connect(Endpoint.WebSocket.of("127.0.0.1", server.localPort)) })
                assertTrue(ended.await(), "the TCP connection is still open")
            } finally {
                connector.close()
            }
        }
    }

    /**
     * RFC 8323 §5.5, RFC 6455 §7.1.2: a Release or a last message sent before [MessageConnection.close] arrives, and so
     * does the Close frame. ktor's own `webSocketSession` cancels its writer on a close, which lost both every now and then.
     */
    @Test
    fun rfc8323Section5_5WhatIsSentBeforeACloseArrives() = runBlocking(Dispatchers.IO) {
        val connector = KtorWebSocketConnector()
        try {
            repeat(300) { round ->
                ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
                    val received = CompletableDeferred<Int>()
                    serving {
                        server.accept().use { socket ->
                            answerHandshake(socket, CoapScheme.WEBSOCKET_SUBPROTOCOL)
                            // A masked frame has a header of 6 bytes; the Close carries its code of two.
                            val input = socket.getInputStream()
                            received.complete((1..6 + 20 + 6 + 2).takeWhile { input.read() >= 0 }.size)
                        }
                    }
                    val client = connector.connect(Endpoint.WebSocket.of("127.0.0.1", server.localPort)) as MessageConnection
                    client.send(ByteArray(20))
                    client.close()
                    assertEquals(34, withTimeout(10.seconds) { received.await() }, "round $round")
                }
            }
        } finally {
            connector.close()
        }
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
