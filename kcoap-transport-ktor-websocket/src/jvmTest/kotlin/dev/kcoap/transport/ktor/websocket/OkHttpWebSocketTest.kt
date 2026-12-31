package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.websocket.WebSocketException
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.server.cio.CIO
import io.ktor.websocket.ChannelOverflow
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * The connector on ktor's OkHttp engine, which the documentation names for `coaps+ws` on Android, with the settings it
 * gives for it (README, "Limits for a client of your own").
 */
class OkHttpWebSocketTest {
    private fun WebSockets.Config.documentedLimits(incomingFrames: Int = 512) {
        channels {
            incoming = bounded(incomingFrames, ChannelOverflow.CLOSE)
            outgoing = bounded(8)
        }
    }

    /** Runs [block] with a listener and a connector on OkHttp whose WebSockets plugin has what [limits] sets. */
    private fun onOkHttp(limits: WebSockets.Config.() -> Unit, block: suspend (KtorWebSocketConnector, KtorWebSocketListener) -> Unit) =
        runBlocking(Dispatchers.IO) {
            val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
            val client = HttpClient(OkHttp) { install(WebSockets) { limits() } }
            try {
                withTimeout(20.seconds) { block(KtorWebSocketConnector(client), listener) }
            } finally {
                client.close()
                listener.close()
            }
        }

    @Test
    fun aClientWithTheDocumentedLimitsConnects() = onOkHttp({ documentedLimits() }) { connector, listener ->
        val client = assertIs<MessageConnection>(connector.connect(listener.localEndpoint!!))
        val server = assertIs<MessageConnection>(listener.accept())
        client.limitMessageSize(8704) // as an endpoint does; OkHttp has no such limit
        client.send(ByteArray(3000) { it.toByte() })
        assertContentEquals(ByteArray(3000) { it.toByte() }, server.receive())
        // A burst within the queue arrives in full, although nobody reads meanwhile.
        for (i in 0 until 500) server.send(byteArrayOf(i.toByte()))
        for (i in 0 until 500) assertContentEquals(byteArrayOf(i.toByte()), client.receive())
        client.close()
        assertNull(server.receive(), "closed with 1000")
    }

    /** The queue has an end: the connection fails instead of filling the heap, and says why. */
    @Test
    fun aServerThatSendsFasterThanTheClientReadsLosesTheConnection() = onOkHttp({ documentedLimits(incomingFrames = 4) }) { connector, listener ->
        val client = assertIs<MessageConnection>(connector.connect(listener.localEndpoint!!))
        val server = assertIs<MessageConnection>(listener.accept())
        for (i in 0 until 6) server.send(byteArrayOf(i.toByte()))
        // The server's end of the WebSocket arrives after all it sent, so the queue has overflowed by then.
        server.close()
        val received = mutableListOf<Byte>()
        val error = assertFailsWith<WebSocketException> { while (true) received += client.receive()!!.single() }
        assertTrue("Channel overflowed" in error.message.orEmpty(), error.message)
        assertEquals(listOf<Byte>(1, 2, 3, 4), received, "the oldest is what is lost")
        client.close()
    }

    /** Why the settings for CIO are not those for OkHttp: ktor refuses each when the WebSocket opens. */
    @Test
    fun theLimitsForOtherEnginesAreRefusedByOkHttp() {
        onOkHttp({ maxFrameSize = 1L shl 20 }) { connector, listener ->
            val error = assertFailsWith<WebSocketException> { connector.connect(listener.localEndpoint!!) }
            assertTrue("Max frame size" in error.message.orEmpty(), error.message)
        }
        onOkHttp({ channels { incoming = bounded(8) } }) { connector, listener ->
            val error = assertFailsWith<IllegalArgumentException> { connector.connect(listener.localEndpoint!!) }
            assertTrue("SUSPEND" in error.message.orEmpty(), error.message)
        }
    }
}
