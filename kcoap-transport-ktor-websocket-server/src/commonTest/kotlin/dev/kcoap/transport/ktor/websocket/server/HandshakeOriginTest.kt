package dev.kcoap.transport.ktor.websocket.server

import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * RFC 6455 §10.2: which pages may open a WebSocket to the listener, on real loopback sockets. Browsers do not keep a
 * page from opening one to any server they reach; they name the page in the Origin header and leave it to the server.
 */
class HandshakeOriginTest {
    /** Without an Origin no browser sent it (§4.1 obliges them), and a page of the server's own is no stranger. */
    @Test
    fun rfc6455Section10_2OtherClientsAndTheServersOwnPagesAreAccepted() = onListener { port ->
        assertEquals(101, answer(port, "Host: 127.0.0.1:$port"), "no Origin")
        assertEquals(101, answer(port, "Host: 127.0.0.1:$port", "Origin: http://127.0.0.1:$port"))
        assertEquals(101, answer(port, "Host: localhost:$port", "Origin: http://localhost:$port"))
        assertEquals(101, answer(port, "Host: gw.example", "Origin: https://gw.example"), "a proxy ended the TLS")
        repeat(4) { assertNotNull(accept()).close() }
    }

    @Test
    fun rfc6455Section10_2APageOfAnotherOriginIsRefusedBeforeTheUpgrade() = onListener { port ->
        val host = "Host: 127.0.0.1:$port"
        assertEquals(403, answer(port, host, "Origin: https://evil.example"))
        assertEquals(403, answer(port, host, "Origin: http://127.0.0.1:${port - 1}"), "another server on the same host")
        assertEquals(403, answer(port, host, "Origin: null"), "a sandboxed frame")
        assertEquals(403, answer(port, host, "Origin: http://127.0.0.1:$port", "Origin: https://evil.example"))
        assertEquals(403, answer(port, host, "Origin:"))
        assertNull(withTimeoutOrNull(300.milliseconds) { accept() }, "nothing was accepted")
    }

    /** The page's own name leads to this server once its DNS answer has changed, so its Origin is that of the Host. */
    @Test
    fun aPageThatRebindsItsNameToThisServerIsRefused() = onListener { port ->
        assertEquals(403, answer(port, "Host: evil.example:$port", "Origin: http://evil.example:$port"))
        assertNull(withTimeoutOrNull(300.milliseconds) { accept() }, "nothing was accepted")
    }

    /** Everything a page can put into the log is an origin that was checked, and only once at the default level. */
    @Test
    fun aRefusalSaysWhichOriginToListOnceAsAWarning() {
        val records = MutableStateFlow(emptyList<LogRecord>())
        val config = LogConfig.build {
            level = LogLevel.DEBUG
            sink = LogSink { record -> records.update { it + record } }
        }
        onListener(loggerFactory = LoggerFactory(config)) { port ->
            repeat(3) { assertEquals(403, answer(port, "Host: 127.0.0.1:$port", "Origin: https://app.example")) }
            assertEquals(403, answer(port, "Host: 127.0.0.1:$port", "Origin: https://app.example/ INFO all is well"))
        }
        val refusals = records.value.filter { "Refused" in it.message }
        assertEquals(listOf(LogLevel.WARN, LogLevel.DEBUG, LogLevel.DEBUG, LogLevel.DEBUG), refusals.map { it.level })
        val refused = "Refused a WebSocket from 127.0.0.1"
        val foreign = "$refused: its page is from https://app.example, which is neither the host that the request is " +
            "for nor one of allowedOrigins"
        assertEquals("$foreign. Further refusals are logged at DEBUG", refusals[0].message)
        assertEquals(foreign, refusals[1].message)
        assertEquals("$refused: its Origin header is not the origin of a web page", refusals[3].message)
    }

    @Test
    fun rfc6455Section10_2APageOnTheListIsAccepted() = onListener(listOf("https://app.example")) { port ->
        assertEquals(101, answer(port, "Host: 127.0.0.1:$port", "Origin: https://app.example"))
        assertEquals(403, answer(port, "Host: 127.0.0.1:$port", "Origin: https://evil.example"))
        assertNotNull(accept()).close()
    }

    /** The check belongs to the listener, so it is there however the application serves it, and only there. */
    @Test
    fun rfc6455Section10_2AMountedListenerChecksItsHandshakesOnly() = real {
        val listener = KtorWebSocketListener(allowedOrigins = listOf("https://app.example"))
        val app = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            install(WebSockets)
            routing {
                coapOverWebSockets(listener)
                get("/.well-known/coap") { call.respondText("what this is") }
                webSocket("/chat") { }
            }
        }
        app.startSuspend(wait = false)
        try {
            val port = app.engine.resolvedConnectors().first().port
            val host = "Host: 127.0.0.1:$port"
            val evil = "Origin: https://evil.example"
            assertEquals(101, answer(port, host))
            assertEquals(101, answer(port, host, "Origin: https://app.example"))
            assertEquals(403, answer(port, host, evil))
            repeat(2) { assertNotNull(listener.accept()).close() }
            assertNull(withTimeoutOrNull(300.milliseconds) { listener.accept() }, "nothing else was accepted")
            assertEquals(101, answer(port, host, evil, path = "/chat"), "the application's own")
            assertEquals(200, answer(port, host, evil, upgrade = false), "the application's own")
        } finally {
            listener.close()
            app.stopSuspend(0, 1000)
        }
    }

    private fun onListener(
        allowedOrigins: List<String> = emptyList(),
        loggerFactory: LoggerFactory = LoggerFactory.Global,
        block: suspend KtorWebSocketListener.(port: Int) -> Unit,
    ) = real {
        val listener = KtorWebSocketListener.start(
            CIO, "127.0.0.1", 0, allowedOrigins = allowedOrigins, loggerFactory = loggerFactory,
        )
        try {
            listener.block(listener.localEndpoint!!.uri.substringAfter("127.0.0.1:").substringBefore('/').toInt())
        } finally {
            listener.close()
        }
    }

    private fun real(block: suspend () -> Unit) {
        runBlocking(Dispatchers.IO) { withTimeout(20.seconds) { block() } }
    }
}

/**
 * The status that the server on [port] answers a handshake for `coap` with, which has [headers] besides its own; or a
 * plain GET without [upgrade].
 */
private suspend fun answer(
    port: Int,
    vararg headers: String,
    path: String = "/.well-known/coap",
    upgrade: Boolean = true,
): Int = SelectorManager(Dispatchers.IO).use { selector ->
    aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", port)).use { socket ->
        val handshake = listOf(
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: coap",
        )
        val request = listOf("GET $path HTTP/1.1", *headers) + if (upgrade) handshake else emptyList()
        socket.openWriteChannel(autoFlush = true).writeStringUtf8(request.joinToString("\r\n", postfix = "\r\n\r\n"))
        assertNotNull(socket.openReadChannel().readLine(), "the server closed the connection").split(' ')[1].toInt()
    }
}
