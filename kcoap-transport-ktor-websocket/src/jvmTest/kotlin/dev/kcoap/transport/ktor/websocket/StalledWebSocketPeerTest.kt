package dev.kcoap.transport.ktor.websocket

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** CoAP endpoints over real WebSockets, where ktor's own queues lie between the endpoint and the socket. */
class StalledWebSocketPeerTest {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val events = CopyOnWriteArrayList<EndpointEvent>()
    private val config = CoapEndpointConfig { eventListener = EndpointEventListener { events += it } }

    private fun test(block: suspend CoroutineScope.() -> Unit): Unit = runBlocking(Dispatchers.IO) {
        try {
            withTimeout(60.seconds) { block() }
        } finally {
            scope.cancel()
        }
    }

    private fun usedMemory(): Long {
        val runtime = Runtime.getRuntime()
        // Android's System.gc() alone does nothing.
        runtime.gc()
        return runtime.totalMemory() - runtime.freeMemory()
    }

    /** RFC 8323 §5.4: every Ping wants a Pong. Without limits the queues grew for as long as the client went on. */
    @Test
    fun aClientThatPingsAndNeverReadsCostsABoundedAmountOfMemory() = test {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val endpoint = CoapEndpoint(scope, config, listeners = listOf(listener))
        val body = ByteArray(8 shl 20)
        val answered = CompletableDeferred<Unit>()
        CoapServer(endpoint) { resource("r") { get { answered.complete(Unit); CoapResponse.content(body) } } }
        RawWebSocket(listener.localEndpoint!!).use { client ->
            // RFC 8323 §4.2: a token length, the code, the token and the options. A CSM that takes messages of 16 MiB, a
            // GET whose response fills the buffers of both sides, and Pings.
            client.write(client.frame(byteArrayOf(0x00, CoapCode.CSM.value.toByte(), 0x24, 1, 0, 0, 0)))
            client.write(client.frame(byteArrayOf(0x01, CoapCode.GET.value.toByte(), 7, 0xb1.toByte(), 'r'.code.toByte())))
            val frame = client.frame(byteArrayOf(0x00, CoapCode.PING.value.toByte()))
            val flood = ByteArray(frame.size * 4096) { frame[it % frame.size] }
            // Its first message does not go out whole, so the Pongs wait behind it.
            withTimeout(10.seconds) { answered.await() }
            delay(300.milliseconds)
            val before = usedMemory()
            // On its own: a write into a full socket cannot be cancelled, and ends when the socket is closed.
            var sent = 0L
            val flooding = scope.launch {
                try {
                    while (true) {
                        client.write(flood)
                        sent += flood.size
                    }
                } catch (_: IOException) {
                    // Cut off by the server.
                }
            }
            withTimeout(30.seconds) { while (events.none { it is EndpointEvent.ConnectionClosed }) delay(10.milliseconds) }
            assertEquals(1, events.count { it is EndpointEvent.LimitReached && it.limit == Limit.PENDING_PONGS })
            val held = usedMemory() - before
            assertTrue(held < 16L shl 20, "$held bytes held after $sent bytes of Pings")

            endpoint.close()
            withTimeout(5.seconds) { flooding.join() }
        }
    }

    /**
     * RFC 6455 §5.5.2: ktor answers the Pings of the WebSocket itself, below CoAP and its count of Pongs. With short queues
     * it stops reading once nobody takes them, so the client is held up instead.
     */
    @Test
    fun aClientThatSendsWebSocketPingsAndNeverReadsIsHeldUp() = test {
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val endpoint = CoapEndpoint(scope, config, listeners = listOf(listener))
        CoapServer(endpoint) { }
        RawWebSocket(listener.localEndpoint!!).use { client ->
            client.write(client.frame(byteArrayOf(0x00, CoapCode.CSM.value.toByte())))
            // A masked Ping with the largest payload a control frame may have.
            val ping = byteArrayOf(0x89.toByte(), 0xfd.toByte(), 0, 0, 0, 0) + ByteArray(125)
            val flood = ByteArray(ping.size * 64) { ping[it % ping.size] }
            val before = usedMemory()
            val sent = AtomicLong()
            val enough = 128L shl 20
            val flooding = scope.launch {
                try {
                    while (sent.get() < enough) {
                        client.write(flood)
                        sent.addAndGet(flood.size.toLong())
                    }
                } catch (_: IOException) {
                    // The end of the test closes the socket.
                }
            }
            var last = -1L
            while (last != sent.get()) {
                last = sent.get()
                delay(1.seconds)
            }
            assertTrue(last < enough, "$last bytes were taken")
            val held = usedMemory() - before
            assertTrue(held < 16L shl 20, "$held bytes held after $last bytes of Pings")
            endpoint.close()
            client.close()
            withTimeout(5.seconds) { flooding.join() }
        }
    }

    /** RFC 8323 §5.5: a client told of a Release knows why its request ended, which a lost WebSocket does not say. */
    @Test
    fun rfc8323Section5_5AClosingServerReleasesItsWebSockets() = test {
        val asked = CompletableDeferred<Unit>()
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val endpoint = CoapEndpoint(scope, CoapEndpointConfig.Default, listeners = listOf(listener))
        CoapServer(endpoint) {
            resource("r") { get { CoapResponse.content("ok") } }
            resource("slow") { get { asked.complete(Unit); awaitCancellation() } }
        }
        val client = CoapClient(CoapEndpoint(scope, config, connectors = listOf(KtorWebSocketConnector())), CoapClientConfig { requestTimeout = 5.minutes })
        val base = "coap+ws://127.0.0.1:${listener.localEndpoint!!.uri.substringAfterLast(':').substringBefore('/')}"
        assertEquals("ok", client.get("$base/r").payloadAsText())
        val slow = async { runCatching { client.get("$base/slow") } }
        asked.await()
        endpoint.close()
        slow.await().onSuccess { assertEquals(CoapCode.SERVICE_UNAVAILABLE, it.code) }.onFailure { assertIs<CoapException>(it) }
        while (events.none { it is EndpointEvent.ConnectionClosed }) delay(10.milliseconds)
        // Which of the two depends on whether the 5.03 for /slow went out before the Release.
        val reasons = setOf("released by the peer", "released by the peer before every request was answered")
        assertTrue(events.filterIsInstance<EndpointEvent.ConnectionClosed>().single().detail in reasons, "$events")
        client.endpoint.close()
    }
}
