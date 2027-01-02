package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import java.net.DatagramSocket
import java.net.ServerSocket
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * The way of a web page to a device: over a WebSocket, or over TCP, to a [ForwardProxy] and from there over UDP (RFC
 * 8323 §1, RFC 7252 §5.7.2), on real sockets of the loopback interface.
 */
class ProxyLoopbackTest {
    /**
     * Each run of the handler has a number of its own, so the same one twice is something that the proxy passed on twice.
     * With the number of ticks it would not be: a tick while the handler starts is in its answer already, and brings a
     * notification with the same state all the same (RFC 7641 §4.5).
     */
    private class Clock : ObservableResource("time") {
        private val runs = AtomicInteger()
        override suspend fun handleGet(context: RequestContext) = CoapResponse.content("${runs.incrementAndGet()}")
    }

    private class Way(val client: CoapClient, val device: String, val clock: Clock, val proxy: CoapServer)

    private fun through(overWebSocket: Boolean, block: suspend Way.() -> Unit) = runBlocking {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        val clock = Clock()
        val stored = Collections.synchronizedList(mutableListOf(ByteArray(0)))
        val port = DatagramSocket(0).use { it.localPort }
        val device = CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope) {
            resource("hello") { get { CoapResponse.content("Hello over ${peer::class.simpleName}") } }
            resource("store") {
                get { CoapResponse.content(stored.last()) }
                put {
                    stored += payload
                    CoapResponse.changed()
                }
            }
            add(clock)
        }
        scope.launch {
            while (isActive) {
                delay(100.milliseconds)
                clock.notifyObservers()
            }
        }
        val scheme = if (overWebSocket) "coap+ws" else "coap+tcp"
        val gateway = CoapUri.parse("$scheme://127.0.0.1:${ServerSocket(0).use { it.localPort }}")
        val listener = if (overWebSocket) {
            KtorWebSocketListener.start(CIO, gateway.host, gateway.port)
        } else {
            KtorTcpListener.bind(gateway.host, gateway.port)
        }
        val upstream = CoapEndpoint(KtorUdpTransport.bind("127.0.0.1"), scope)
        val targets = ProxyTargets { server("coap://127.0.0.1:$port") }
        val config = CoapServerConfig(proxy = ForwardProxy(listOf(gateway), targets, upstream))
        val proxy = CoapServer(listOf(listener), scope, config) {}
        val connector = if (overWebSocket) KtorWebSocketConnector() else KtorTcpConnector()
        val client = CoapClient(listOf(connector), scope, CoapClientConfig { this.proxy = gateway })
        try {
            withTimeout(30.seconds) { Way(client, "coap://127.0.0.1:$port", clock, proxy).block() }
        } finally {
            client.close()
            proxy.close()
            upstream.close()
            device.close()
            scope.cancel()
        }
    }

    private suspend fun Way.usesTheDevice() {
        assertEquals("Hello over Udp", client.get("$device/hello").payloadAsText())
        val body = ByteArray(20_000) { (it % 251).toByte() }
        assertEquals(CoapCode.CHANGED, client.put("$device/store", body).code)
        assertContentEquals(body, client.get("$device/store").payload)

        val runs = client.observe("$device/time").take(3).toList().map { it.payloadAsText().toInt() }
        assertEquals(runs.sorted().distinct(), runs)
        while (clock.observerCount != 0 || proxy.stats().proxiedObservations != 0) delay(20.milliseconds)
        assertEquals(0, proxy.stats().proxiedExchanges)
    }

    @Test
    fun aWebSocketClientUsesADeviceOnUdp() = through(overWebSocket = true) { usesTheDevice() }

    @Test
    fun aTcpClientUsesADeviceOnUdp() = through(overWebSocket = false) { usesTheDevice() }

    /** A page that is closed deregisters nothing: its connection ends what it observed, at the proxy and the device. */
    @Test
    fun aConnectionThatClosesTakesItsObservationWithIt() = through(overWebSocket = true) {
        val seen = Collections.synchronizedList(mutableListOf<String>())
        val scope = CoroutineScope(Dispatchers.IO)
        val page = scope.async {
            assertFailsWith<CoapException> { client.observe("$device/time").collect { seen += it.payloadAsText() } }
        }
        while (seen.size < 2) delay(20.milliseconds)
        assertEquals(1, clock.observerCount)

        client.endpoint.close()
        assertEquals(CoapException.Reason.CLOSED, page.await().reason)
        while (clock.observerCount != 0 || proxy.stats().proxiedObservations != 0) delay(20.milliseconds)
    }
}
