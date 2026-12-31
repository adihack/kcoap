package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import io.ktor.server.cio.CIO as ServerCIO

/** Which interfaces a native ktor server listens on (`BindableHost.native.kt`). */
class LinuxIpv6BindTest {
    private fun real(block: suspend () -> Unit) = runBlocking(Dispatchers.Default) { withTimeout(20.seconds) { block() } }

    @Test
    fun anIpv6AddressIsRefusedAndLocalhostIsItsIpv4One() = real {
        assertFailsWith<IllegalArgumentException> { KtorWebSocketListener.start(ServerCIO, "::1", 0) }
        val listener = KtorWebSocketListener.start(ServerCIO, "localhost", 0)
        val connector = KtorWebSocketConnector()
        try {
            val port = listener.localEndpoint!!.uri.substringAfterLast(':').substringBefore('/').toInt()
            connector.connect(Endpoint.WebSocket.of("127.0.0.1", port)).close()
        } finally {
            connector.close()
            listener.close()
        }
    }

    /**
     * Why the listener refuses it: a server that ktor binds to the IPv6 loopback address answers on an IPv4 one, so it
     * listens everywhere. When this fails, ktor binds as told, and `engineBindsIpv6Addresses` can become true.
     */
    @Test
    fun ktorStillListensOnEveryInterfaceForAnIpv6Address() = real {
        val server = embeddedServer(ServerCIO, port = 0, host = "::1") {
            routing { get("/") { call.respondText("reached") } }
        }
        server.startSuspend(wait = false)
        val client = HttpClient(CIO)
        try {
            val port = server.engine.resolvedConnectors().first().port
            assertEquals("reached", client.get("http://127.0.0.1:$port/").bodyAsText())
        } finally {
            client.close()
            server.stopSuspend(0, 1000)
        }
    }
}
