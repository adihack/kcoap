package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.http.HttpHeaders
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import kotlin.concurrent.Volatile
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.toList
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The connector's default client against the server adapter over real loopback sockets, natively: on
 * Apple the client runs on the Darwin engine (URLSession's WebSocket task), on Linux on CIO. The server
 * runs on CIO everywhere.
 */
class NativeWebSocketLoopbackTest {
    /** What the test waits for, named when its time is up: a timeout alone does not say which side was silent. */
    @Volatile
    private var step = "the start"

    // On a worker thread: an engine on URLSession must not wait for a main queue that runBlocking holds.
    private fun real(block: suspend () -> Unit) = runBlocking {
        withContext(Dispatchers.Default) {
            withTimeoutOrNull(20.seconds) { block() } ?: fail("20 s passed, the last of them waiting for $step")
        }
    }

    /** RFC 8323 §4.1: the default client asks for coap, the listener selects it, and messages travel. */
    @Test
    fun rfc8323Section4_1TheDefaultClientNegotiatesCoapWithTheListener() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val connector = KtorWebSocketConnector()
        try {
            val endpoint = listener.localEndpoint!!
            coroutineScope {
                val accepted = async { listener.accept() }
                step = "the client's handshake"
                val client = assertIs<MessageConnection>(connector.connect(endpoint))
                step = "the listener's side of the connection"
                val server = assertIs<MessageConnection>(accepted.await())
                assertEquals(endpoint, client.remote)

                step = "the client's message"
                client.send(ByteArray(3000) { it.toByte() })
                assertContentEquals(ByteArray(3000) { it.toByte() }, server.receive())
                step = "the server's message"
                server.send(byteArrayOf(9))
                assertContentEquals(byteArrayOf(9), client.receive())

                step = "the client's close"
                client.close()
                step = "the end of the connection at the server"
                assertNull(server.receive(), "the end of the WebSocket ends the connection")
            }
            step = "the end of the connector and the listener"
        } finally {
            connector.close()
            listener.close()
        }
    }

    /**
     * RFC 8323 §4.1: a server that selects no subprotocol is refused. On Linux the connector does that and on Apple it
     * may be URLSession, so the failure has no one type. What makes it this failure: the handshake reached the server
     * and asked for `coap`, and a server that differs only in selecting it is accepted.
     */
    @Test
    fun rfc8323Section4_1ServersMustSelectTheSubprotocol() = real {
        val connector = KtorWebSocketConnector()
        try {
            step = "a server that selects the subprotocol"
            assertEquals(setOf<String?>("coap"), askedOf(selected = "coap") { assertIs<MessageConnection>(connector.connect(it)).close() })
            step = "a server that selects none"
            assertEquals(setOf<String?>("coap"), askedOf(selected = null) { peer -> assertFails { connector.connect(peer) } })
        } finally {
            connector.close()
        }
    }

    /**
     * Runs [block] against a server that selects the subprotocol [selected]; returns what its handshakes asked for,
     * however many there were, since a platform's client may try again after a refusal.
     */
    private suspend fun askedOf(selected: String?, block: suspend (Endpoint) -> Unit): Set<String?> {
        val asked = Channel<String?>(Channel.UNLIMITED)
        val server = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(WebSockets)
            intercept(ApplicationCallPipeline.Plugins) { asked.trySend(call.request.headers[HttpHeaders.SecWebSocketProtocol]) }
            routing { webSocket("/.well-known/coap", protocol = selected) { incoming.receiveCatching() } }
        }
        server.startSuspend(wait = false)
        try {
            block(Endpoint.WebSocket.of("127.0.0.1", server.engine.resolvedConnectors().first().port))
        } finally {
            server.stopSuspend(0, 1000)
        }
        asked.close()
        return asked.toList().toSet()
    }
}
