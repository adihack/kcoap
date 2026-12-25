package dev.kcoap.coap

import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.Signal
import dev.kcoap.transport.ktor.KtorTcpListener
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** `StalledPeerTest` over a real TCP socket, whose buffers and ktor's lie between the endpoint and its peer. */
class StalledTcpPeerTest {
    private fun usedMemory(): Long {
        val runtime = Runtime.getRuntime()
        // Android's System.gc() alone does nothing.
        runtime.gc()
        return runtime.totalMemory() - runtime.freeMemory()
    }

    /** RFC 8323 §5.4: every Ping wants a Pong. Without a limit the queue grew for as long as the client went on. */
    @Test
    fun aClientThatPingsAndNeverReadsCostsABoundedAmountOfMemory() = runBlocking {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        val events = CopyOnWriteArrayList<EndpointEvent>()
        val listener = KtorTcpListener.bind("127.0.0.1")
        val config = CoapEndpointConfig { eventListener = EndpointEventListener { events += it } }
        val endpoint = CoapEndpoint(scope, config, listeners = listOf(listener))
        val body = ByteArray(8 shl 20)
        val answered = CompletableDeferred<Unit>()
        CoapServer(endpoint) { resource("r") { get { answered.complete(Unit); CoapResponse.content(body) } } }
        val client = Socket().apply {
            receiveBufferSize = 4096
            connect(InetSocketAddress("127.0.0.1", listener.localEndpoint.port))
        }
        try {
            // The response fills the buffers of both sides.
            val get = CoapMessage.request(CoapCode.GET) { token = byteArrayOf(1); options { uriPath("r") } }
            client.getOutputStream().write(ReliableMessageCodec.Tcp.encode(Signal.Csm(16L shl 20, true).toMessage()) + ReliableMessageCodec.Tcp.encode(get))
            val ping = ReliableMessageCodec.Tcp.encode(Signal.Ping(custody = false).toMessage())
            val pings = ByteArray(ping.size * 4096) { ping[it % ping.size] }
            // Its first message does not go out whole, so the Pongs wait behind it.
            withTimeout(10.seconds) { answered.await() }
            delay(300.milliseconds)
            val before = usedMemory()
            var sent = 0L
            // On its own: a write into a full socket ends only when the socket is closed.
            val flooding = thread {
                try {
                    while (true) {
                        client.getOutputStream().write(pings)
                        sent += pings.size
                    }
                } catch (_: IOException) {
                    // Cut off by the server, or by the end of the test.
                }
            }
            withTimeout(30.seconds) { while (events.none { it is EndpointEvent.ConnectionClosed }) delay(10.milliseconds) }
            assertEquals(1, events.count { it is EndpointEvent.LimitReached && it.limit == Limit.PENDING_PONGS })
            val held = usedMemory() - before
            assertTrue(held < 16L shl 20, "$held bytes held after $sent bytes of Pings")

            withTimeout(10.seconds) { endpoint.close() }
            assertEquals(0, endpoint.stats().connections)
            client.close()
            flooding.join(5_000)
        } finally {
            client.close()
            scope.cancel()
        }
    }
}
