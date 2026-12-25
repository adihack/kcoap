package dev.kcoap.transport.ktor.websocket.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.cio.CIO
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * RFC 6455 §7.1.1: only the client's Close frame says that the server's own, and all before it, has arrived. A server
 * that stops earlier drops what ktor has not sent yet, which happens now and then on a busy machine. With a client that
 * never answers it shows each time.
 */
class ClosingHandshakeTest {
    /** Nobody answers, so the close has to take the whole second that a client gets. */
    @Test
    fun rfc6455Section7_1_1AServerThatStopsWaitsForTheClientsCloseFrame() = onListener { client ->
        val server = assertNotNull(accept())
        close()
        val waited = client.timeOf { server.close() }
        assertTrue(waited >= A_SECOND, "the server waited $waited")
    }

    /** One that nobody accepted before the listener closed gets as long, also when it was just about to be queued. */
    @Test
    fun rfc6455Section7_1_1SoDoesOneThatNobodyAccepted() = onListener { client ->
        val waited = client.timeOf { close() }
        assertTrue(waited >= A_SECOND, "the server waited $waited")
    }

    /** The wait is for the answer, and ends with it. */
    @Test
    fun aServerThatStopsEndsTheConnectionOnceTheClientHasAnswered() = onListener { client ->
        val server = assertNotNull(accept())
        close()
        val closing = launch { server.close() }
        assertEquals(CLOSE_FRAME, client.input.readByte())
        client.answer()
        client.awaitEnd()
        closing.join()
    }

    /**
     * A client that has the answer to its handshake has a WebSocket, also when the listener closes before it knows of
     * it. That was so for one client in four on an idle machine, hence the many rounds.
     */
    @Test
    fun aClientThatHasJustConnectedGetsACloseFrameToo() = repeat(30) {
        onListener { client ->
            val closing = launch { close() }
            assertEquals(CLOSE_FRAME, client.input.readByte())
            client.answer()
            closing.join()
        }
    }

    private class Client(val input: ByteReadChannel, val output: ByteWriteChannel) {
        /** How long [close] takes, which has to send this client a Close frame. */
        suspend fun timeOf(close: suspend () -> Unit): Duration {
            val start = TimeSource.Monotonic.markNow()
            close()
            val took = start.elapsedNow()
            assertEquals(CLOSE_FRAME, input.readByte())
            return took
        }

        /** Sends a Close frame without a code, masked with zeros as a client's has to be (RFC 6455 §5.3). */
        suspend fun answer() {
            output.writeFully(byteArrayOf(CLOSE_FRAME, 0x80.toByte(), 0, 0, 0, 0))
            output.flush()
        }

        suspend fun awaitEnd() {
            val rest = ByteArray(64)
            while (input.readAvailable(rest) >= 0) Unit
        }
    }

    private fun onListener(block: suspend ListenerScope.(Client) -> Unit): Unit = runBlocking(Dispatchers.IO) {
        withTimeout(20.seconds) {
            val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
            val port = listener.localEndpoint!!.uri.substringAfter("127.0.0.1:").substringBefore('/').toInt()
            SelectorManager(Dispatchers.IO).use { selector ->
                aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", port)).use { socket ->
                    val client = Client(socket.openReadChannel(), socket.openWriteChannel())
                    client.output.writeStringUtf8(HANDSHAKE)
                    client.output.flush()
                    while (!client.input.readLine().isNullOrEmpty()) Unit
                    ListenerScope(listener, this).block(client)
                }
            }
            listener.close()
        }
    }

    private class ListenerScope(private val listener: KtorWebSocketListener, scope: CoroutineScope) :
        CoroutineScope by scope {
        suspend fun accept() = listener.accept()

        suspend fun close() = listener.close()
    }

    private companion object {
        /** RFC 6455 §5.2: FIN and opcode 8. */
        const val CLOSE_FRAME = 0x88.toByte()

        /** Less than the second that the listener gives a client, as far as clocks differ. A slow machine makes it longer. */
        val A_SECOND = 900.milliseconds

        val HANDSHAKE = listOf(
            "GET /.well-known/coap HTTP/1.1",
            "Host: 127.0.0.1",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: coap",
        ).joinToString("\r\n", postfix = "\r\n\r\n")
    }
}
