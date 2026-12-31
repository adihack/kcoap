package dev.kcoap.transport.ktor.websocket

import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import dev.kcoap.transport.ktor.websocket.server.coapOverWebSockets
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.websocket.WebSocketException
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.header
import io.ktor.http.HttpHeaders
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.routing
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.CloseReason
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import io.ktor.client.engine.cio.CIO as ClientCIO
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.WebSockets.WebSocketOptions as WebSocketServerOptions

/** The WebSocket client and server adapters over real loopback sockets. */
class KtorWebSocketTransportTest {
    private fun real(block: suspend CoroutineScope.() -> Unit) = runBlocking(Dispatchers.IO) { withTimeout(20.seconds) { block() } }

    /** RFC 8323 §4.1: subprotocol coap at /.well-known/coap, then binary messages both ways. */
    @Test
    fun rfc8323Section4_1MessagesTravelOverTheOpenedWebSocket() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val connector = KtorWebSocketConnector()
        try {
            val endpoint = listener.localEndpoint!!
            assertTrue(endpoint.uri.startsWith("ws://127.0.0.1:") && endpoint.uri.endsWith("/.well-known/coap"), endpoint.uri)
            assertEquals(setOf(CoapScheme.COAP_WS), connector.schemes, "CIO does not authenticate wss servers")
            coroutineScope {
                val accepted = async { listener.accept() }
                val client = assertIs<MessageConnection>(connector.connect(endpoint))
                val server = assertIs<MessageConnection>(accepted.await())
                assertTrue((server.remote as Endpoint.WebSocket).uri.startsWith("ws://127.0.0.1:"), "${server.remote}")
                assertEquals(endpoint, client.remote)

                client.send(ByteArray(3000) { it.toByte() })
                assertContentEquals(ByteArray(3000) { it.toByte() }, server.receive())
                server.send(byteArrayOf(9))
                assertContentEquals(byteArrayOf(9), client.receive())

                client.close()
                assertNull(server.receive(), "the end of the WebSocket ends the connection")
            }
        } finally {
            listener.close()
            listener.close()
            connector.close()
        }
        assertNull(listener.accept())
        assertTrue(listener.toString().startsWith("KtorWebSocketListener("))
    }

    /** An accept() cancelled just as it gets a WebSocket never returns it, so nobody but the listener can close it. */
    @Test
    fun aWebSocketHandedToACancelledAcceptIsClosed() = real {
        val held = LinkedBlockingQueue<Runnable>()
        val holding = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                held.add(block)
            }
        }
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val connector = KtorWebSocketConnector()
        try {
            val accepting = launch(holding) { listener.accept() }
            assertNotNull(held.poll(5, TimeUnit.SECONDS)).run()
            val client = assertIs<MessageConnection>(connector.connect(listener.localEndpoint!!))
            val resumed = assertNotNull(held.poll(5, TimeUnit.SECONDS), "accept() has the WebSocket and waits for its thread")
            accepting.cancel()
            resumed.run()
            assertNull(withTimeout(5.seconds) { client.receive() })
            client.close()
        } finally {
            connector.close()
            listener.close()
        }
    }

    /** RFC 8323 §5.5: what a server sends before it closes, such as its Release, arrives, and the end is an orderly one. */
    @Test
    fun rfc8323Section5_5WhatAServerSendsBeforeItClosesArrives() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val connector = KtorWebSocketConnector()
        val slow = TimeSource.Monotonic.markNow() + 10.seconds
        try {
            repeat(300) { round ->
                // An emulator does not get through all of them in the time that a test has.
                if (round >= 50 && slow.hasPassedNow()) return@real
                coroutineScope {
                    val accepted = async { listener.accept() }
                    val client = assertIs<MessageConnection>(connector.connect(listener.localEndpoint!!))
                    val server = assertIs<MessageConnection>(accepted.await())
                    val closing = async { server.send(byteArrayOf(1, 2)); server.close() }
                    assertContentEquals(byteArrayOf(1, 2), client.receive(), "round $round")
                    assertNull(client.receive(), "round $round")
                    client.close()
                    closing.await()
                }
            }
        } finally {
            connector.close()
            listener.close()
        }
    }

    /** An application may cancel its client in the middle of a handshake. The caller of the connector is not cancelled. */
    @Test
    fun aClientThatIsCancelledFailsTheHandshake() = real {
        for (client in listOf(HttpClient(ClientCIO) { install(WebSockets) }, HttpClient(OkHttp) { install(WebSockets) })) {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { silent ->
                coroutineScope {
                    val connecting = async { runCatching { KtorWebSocketConnector(client).connect(Endpoint.WebSocket.of("127.0.0.1", silent.localPort)) } }
                    silent.accept().use { socket ->
                        socket.getInputStream().read()
                        client.cancel()
                        val error = withTimeout(5.seconds) { connecting.await() }.exceptionOrNull()
                        assertIs<IllegalStateException>(error, "${client.engine}")
                        assertFalse(error is CancellationException, "${client.engine}: $error")
                        assertEquals("The WebSocket handshake was cancelled", error.message)
                    }
                }
            }
        }
    }

    /** RFC 8323 §4.1: a server that does not select the subprotocol coap is not a CoAP server. */
    @Test
    fun rfc8323Section4_1ServersMustSelectTheSubprotocol() = real {
        val plain = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(ServerWebSockets)
            routing { webSocket("/.well-known/coap") { incoming.receiveCatching() } }
        }
        plain.startSuspend(wait = false)
        val connector = KtorWebSocketConnector()
        try {
            val port = plain.engine.resolvedConnectors().first().port
            val error = assertFailsWith<IllegalStateException> { connector.connect(Endpoint.WebSocket.of("127.0.0.1", port)) }
            assertTrue("subprotocol coap" in error.message!!)
        } finally {
            connector.close()
            plain.stopSuspend(0, 1000)
        }
    }

    /** The CoAP endpoint answers only clients that ask for the subprotocol coap. */
    @Test
    fun rfc8323Section4_1ClientsWithoutTheSubprotocolAreRefused() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val client = HttpClient(ClientCIO) { install(WebSockets) }
        try {
            val uri = listener.localEndpoint!!.uri
            val refusal = assertFailsWith<WebSocketException> { client.webSocketSession(uri) }
            assertTrue("status code 101 but was 400" in refusal.message.orEmpty(), "${refusal.message}")
            // The subprotocol is all that was missing: the listener takes the same client once it asks for it.
            client.webSocketSession(uri) { header(HttpHeaders.SecWebSocketProtocol, CoapScheme.WEBSOCKET_SUBPROTOCOL) }
            assertIs<MessageConnection>(listener.accept()).close()
            assertFailsWith<IllegalArgumentException> { KtorWebSocketConnector(HttpClient(ClientCIO)) }
            assertFailsWith<IllegalArgumentException> { KtorWebSocketConnector(client).connect(Endpoint.Tcp("127.0.0.1", 1)) }
            assertFailsWith<IllegalArgumentException> { KtorWebSocketListener(CoapScheme.COAP_TCP) }
            assertFailsWith<IllegalArgumentException> { KtorWebSocketListener.start(CIO, port = 70000) }
            assertFailsWith<IllegalArgumentException> { KtorWebSocketListener.start(CIO, maxFrameSize = 0) }
            assertEquals("KtorWebSocketConnector", KtorWebSocketConnector(client).toString())
        } finally {
            client.close()
            listener.close()
        }
    }

    /** An application mounts the endpoint in its own ktor server; a closed listener turns sessions away. */
    @Test
    fun theEndpointMountsInAnExistingApplication() = real {
        val listener = KtorWebSocketListener()
        val app = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(ServerWebSockets)
            routing { coapOverWebSockets(listener) }
        }
        app.startSuspend(wait = false)
        val connector = KtorWebSocketConnector()
        try {
            val port = app.engine.resolvedConnectors().first().port
            assertNull(listener.localEndpoint)
            coroutineScope {
                val accepted = async { listener.accept() }
                val client = connector.connect(Endpoint.WebSocket.of("127.0.0.1", port)) as MessageConnection
                val server = accepted.await()!!
                assertTrue((server.remote as Endpoint.WebSocket).uri.startsWith("ws://"), "the listener's scheme names the peer")
                client.close()
            }
            listener.close()
            val late = connector.connect(Endpoint.WebSocket.of("127.0.0.1", port)) as MessageConnection
            val turnedAway = assertFailsWith<WebSocketException> { late.receive() }
            assertEquals("The peer closed the WebSocket with 1001 GOING_AWAY: not accepting", turnedAway.message)
        } finally {
            connector.close()
            app.stopSuspend(0, 1000)
        }
    }

    /** ktor waits for a client's Close frame without a limit, and would keep the socket of each that sends none. */
    @Test
    fun aClientThatIsTurnedAwayAndDoesNotAnswerIsCutOff() = real {
        val listener = KtorWebSocketListener()
        val app = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(ServerWebSockets)
            routing { coapOverWebSockets(listener) }
        }
        app.startSuspend(wait = false)
        try {
            listener.close()
            val port = app.engine.resolvedConnectors().first().port
            RawWebSocket(Endpoint.WebSocket.of("127.0.0.1", port)).use { silent ->
                // The start of a message, which ktor cannot answer. Its bytes go through until the server has let go.
                silent.write(byteArrayOf(0x82.toByte(), 0xFE.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0, 0, 0, 0))
                assertFailsWith<IOException> {
                    while (true) {
                        delay(50.milliseconds)
                        silent.write(byteArrayOf(0))
                    }
                }
            }
        } finally {
            app.stopSuspend(0, 1000)
        }
    }

    /** The contract of a listener: closing it leaves the connections it accepted, and its server ends with the last. */
    @Test
    fun closingAListenerKeepsTheConnectionsItAccepted() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val endpoint = listener.localEndpoint!!
        val connector = KtorWebSocketConnector()
        try {
            val client = connector.connect(endpoint) as MessageConnection
            val server = listener.accept() as MessageConnection
            val waiting = connector.connect(endpoint) as MessageConnection

            listener.close()
            // Closed with 1000 out of the queue, or with 1001 when the server had not queued it yet: its client is through
            // with the handshake a moment earlier.
            try {
                assertNull(waiting.receive(), "one that nobody accepted is closed")
            } catch (e: WebSocketException) {
                assertEquals("The peer closed the WebSocket with 1001 GOING_AWAY: not accepting", e.message)
            }
            client.send(byteArrayOf(1))
            assertContentEquals(byteArrayOf(1), server.receive())
            server.send(byteArrayOf(2))
            assertContentEquals(byteArrayOf(2), client.receive())

            server.close()
            assertNull(client.receive(), "a normal end, not a server that went away")
            while (runCatching { connector.connect(endpoint).close() }.isSuccess) delay(50.milliseconds)
        } finally {
            connector.close()
            listener.close()
        }
    }

    /** RFC 6455 §7.1.2: none of these clients answers the Close frame, and each is waited for, but all at once. */
    @Test
    fun closingAListenerTakesNoLongerForManyThatWait() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val silent = List(8) { RawWebSocket(listener.localEndpoint!!) }
        try {
            // Each was handed over before the answer to its successor's handshake, but for the last one.
            delay(300.milliseconds)
            val start = System.nanoTime()
            listener.close()
            val took = (System.nanoTime() - start) / 1_000_000
            assertTrue(took < 5_000, "took $took ms")
        } finally {
            silent.forEach { it.close() }
        }
    }

    /** RFC 7252 §11.3: WebSockets that nobody accepts yet are turned away beyond a number of them. */
    @Test
    fun onlySoManyWebSocketsWaitToBeAccepted() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val waiting = List(128) { RawWebSocket(listener.localEndpoint!!) }
        val connector = KtorWebSocketConnector()
        try {
            delay(300.milliseconds)
            val late = connector.connect(listener.localEndpoint!!) as MessageConnection
            val turnedAway = assertFailsWith<WebSocketException> { late.receive() }
            assertEquals("The peer closed the WebSocket with 1001 GOING_AWAY: not accepting", turnedAway.message)

            assertNotNull(listener.accept())
            val next = connector.connect(listener.localEndpoint!!) as MessageConnection
            assertNull(withTimeoutOrNull(300.milliseconds) { next.receive() ?: "closed" }, "there is room for one again")
        } finally {
            waiting.forEach { it.close() }
            connector.close()
            listener.close()
        }
    }

    /** A client that does not read holds the server up, or its responses pile up in ktor until the heap is full. */
    @Test
    fun sendingWaitsForAClientThatDoesNotRead() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        try {
            RawWebSocket(listener.localEndpoint!!).use { assertTakesLittle(listener.accept() as MessageConnection) }
        } finally {
            listener.close()
        }
    }

    /** RFC 6455 §5.2: a header may announce 2^63 bytes. No memory is set aside for a frame above the limit. */
    @Test
    fun aFrameAboveTheLimitIsRefusedByItsHeader() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        try {
            for ((limit, announced) in listOf(null to (2L shl 20), 1152L to 65_537L)) {
                RawWebSocket(listener.localEndpoint!!).use { raw ->
                    val server = listener.accept() as MessageConnection
                    limit?.let(server::limitMessageSize)
                    raw.write(byteArrayOf(0x82.toByte(), 0xff.toByte()) + ByteBuffer.allocate(12).putLong(announced).putInt(0).array())
                    val refused = assertFailsWith<WebSocketException> { server.receive() }
                    assertEquals("The peer sent a frame above ${limit?.let { 65536 } ?: (1 shl 20)} bytes", refused.message)
                }
            }
        } finally {
            listener.close()
        }
    }

    /** RFC 6455 §7.1.5: a TCP connection that ends without a Close frame is a failure, and told from an orderly end. */
    @Test
    fun aConnectionThatBreaksIsNoOrderlyEnd() = real {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        try {
            for (end in listOf(RawWebSocket::reset, RawWebSocket::close)) {
                val raw = RawWebSocket(listener.localEndpoint!!)
                val server = listener.accept() as MessageConnection
                end(raw)
                val lost = assertFailsWith<WebSocketException> { server.receive() }
                assertTrue(lost.message.orEmpty().startsWith("The WebSocket was lost"), "${lost.message}")
            }
        } finally {
            listener.close()
        }
    }

    /** ktor's own defaults have no limit, and one client could fill the heap of the application. */
    @Test
    fun aPluginWithoutLimitsIsLoggedWhereTheEndpointIsMounted() = real {
        fun warnings(install: WebSocketServerOptions.() -> Unit): List<String> {
            val records = CopyOnWriteArrayList<LogRecord>()
            val listener = KtorWebSocketListener(loggerFactory = LoggerFactory(LogConfig.build { sink = LogSink { records += it } }))
            val app = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
                install(ServerWebSockets) { install() }
                routing { coapOverWebSockets(listener) }
            }
            app.start(wait = false)
            app.stop(0, 1000)
            return records.map { it.message }
        }
        val unlimited = warnings {}
        assertEquals(2, unlimited.size, "$unlimited")
        assertTrue("maxFrameSize = KtorWebSocketListener.DEFAULT_MAX_FRAME_SIZE" in unlimited[0], unlimited[0])
        assertTrue("incoming = bounded(8); outgoing = bounded(8)" in unlimited[1], unlimited[1])
        assertEquals(emptyList(), warnings { maxFrameSize = 1L shl 20; channels { incoming = bounded(8); outgoing = bounded(8) } })
    }

    /**
     * RFC 8323 §9.2: a `coaps+ws` listener says its connections run TLS, so a session that reached it on a plain
     * connector (CIO's server has no other) is closed with 1008 and never accepted.
     */
    @Test
    fun rfc8323Section9_2ACoapsWsListenerRefusesASessionThatDidNotArriveOverTls() = real {
        val listener = KtorWebSocketListener(CoapScheme.COAPS_WS)
        val app = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(ServerWebSockets)
            routing { coapOverWebSockets(listener) }
        }
        app.startSuspend(wait = false)
        val client = HttpClient(ClientCIO) { install(WebSockets) }
        try {
            val port = app.engine.resolvedConnectors().first().port
            val session = client.webSocketSession(Endpoint.WebSocket.of("127.0.0.1", port).uri) {
                header(HttpHeaders.SecWebSocketProtocol, CoapScheme.WEBSOCKET_SUBPROTOCOL)
            }
            val reason = session.closeReason.await()
            assertEquals(CloseReason.Codes.VIOLATED_POLICY.code, reason?.code, "$reason")
            assertEquals("coaps+ws needs TLS", reason?.message)
            assertNull(withTimeoutOrNull(300.milliseconds) { listener.accept() }, "nothing was accepted")
        } finally {
            client.close()
            listener.close()
            app.stopSuspend(0, 1000)
        }
    }
}
