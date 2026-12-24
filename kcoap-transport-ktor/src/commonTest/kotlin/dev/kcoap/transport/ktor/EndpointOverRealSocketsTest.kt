package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.flow.update

/** A whole CoAP client and server over loopback sockets, on every target that has sockets. */
class EndpointOverRealSocketsTest {
    /** Counts up whenever an observer has seen its value. */
    private class Counter : ObservableResource("counter") {
        private val value = MutableStateFlow(1)

        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(value.value.toString())

        fun countUp() {
            value.update { it + 1 }
            notifyObservers()
        }
    }

    private val counter = Counter()
    private val large = ByteArray(100_000) { (it * 31).toByte() }

    private val resources: ResourceBuilder.() -> Unit = {
        resource("hello") { get { CoapResponse.content("Hello") } }
        resource("large") { get { CoapResponse.content(large) } }
    }

    /** Gives [block] a scope for its endpoints, and ends what they left. */
    private fun withScope(block: suspend (CoroutineScope) -> Unit) = real {
        val scope = CoroutineScope(Dispatchers.IO)
        try {
            block(scope)
        } finally {
            scope.cancel()
        }
    }

    private suspend fun CoapClient.useServer(authority: String) {
        assertEquals("Hello", get("$authority/hello").payloadAsText())
        assertContentEquals(large, get("$authority/large").payload, "in blocks")
        val seen = observe("$authority/counter").onEach { counter.countUp() }.take(3).toList().map { it.payloadAsText().toInt() }
        assertEquals(seen.distinct().sorted(), seen)
    }

    @Test
    fun aClientUsesAServerOverUdp() = withScope { scope ->
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = CoapServer(transport, scope, routes = resources).apply { add(counter) }
        val client = CoapClient(KtorUdpTransport.bind(), scope)
        client.useServer("coap://127.0.0.1:${transport.localEndpoint.port}")
        client.close()
        server.close()
    }

    @Test
    fun aClientUsesAServerOverTcp() = withScope { scope ->
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope, routes = resources).apply { add(counter) }
        val client = CoapClient(listOf(KtorTcpConnector()), scope)
        client.useServer("coap+tcp://127.0.0.1:${listener.localEndpoint.port}")
        client.useServer("coap+tcp://localhost:${listener.localEndpoint.port}")
        client.close()
        server.close()
    }

    @Test
    fun aClientUsesAServerOverIpv6() = withScope { scope ->
        val transport = KtorUdpTransport.bind("::1")
        val listener = KtorTcpListener.bind("::1", transport.localEndpoint.port)
        val servers = listOf(CoapServer(transport, scope, routes = resources), CoapServer(listOf(listener), scope, routes = resources))
        val overUdp = CoapClient(KtorUdpTransport.bind("::1"), scope)
        val overTcp = CoapClient(listOf(KtorTcpConnector()), scope)
        assertEquals("Hello", overUdp.get("coap://[::1]:${listener.localEndpoint.port}/hello").payloadAsText())
        assertEquals("Hello", overTcp.get("coap+tcp://[::1]:${listener.localEndpoint.port}/hello").payloadAsText())
        overUdp.close()
        overTcp.close()
        servers.forEach { it.close() }
    }

    /** One packet from anybody must not stop a server. */
    @Test
    fun aServerAnswersAfterEmptyDatagrams() = withScope { scope ->
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = CoapServer(transport, scope, routes = resources)
        val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
        repeat(10) { sendRawDatagram(transport.localEndpoint, ByteArray(0)) }
        assertEquals("Hello", client.get("coap://127.0.0.1:${transport.localEndpoint.port}/hello").payloadAsText())
        client.close()
        server.close()
    }

    /** RFC 8323 §3.2: a frame is a run of bytes in a stream, which may bring them one at a time. */
    @Test
    fun rfc8323Section3_2AServerPutsAFrameTogetherFromSingleBytes() = withScope { scope ->
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope, routes = resources)
        val peer = connectRaw(listener.localEndpoint)
        // A CSM without options, then GET /hello with the token 2A: Len 6, TKL 1; Uri-Path is option 11.
        val csm = byteArrayOf(0x00, 0xE1.toByte())
        val get = byteArrayOf(0x61, 0x01, 0x2A, 0xB5.toByte()) + "hello".encodeToByteArray()
        for (byte in csm + get) peer.send(byteArrayOf(byte))
        // The answer: 2.05 with that token somewhere behind the server's own CSM, "Hello" at its end.
        var received = ByteArray(0)
        while (!received.decodeToString().endsWith("Hello")) {
            val next = peer.receive(1)
            assertTrue(next.isNotEmpty(), "the server closed the connection")
            received += next
        }
        assertTrue(received.toList().windowed(2).contains(listOf<Byte>(0x45, 0x2A)), received.toList().toString())
        peer.close()
        server.close()
    }

    /** A peer that breaks off in the middle of a frame, one way or the other, costs the others nothing. */
    @Test
    fun aServerOutlivesPeersThatBreakOff() = withScope { scope ->
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope, routes = resources)
        val client = CoapClient(listOf(KtorTcpConnector()), scope)
        repeat(10) {
            connectRaw(listener.localEndpoint).run {
                send(byteArrayOf(0x00, 0xE1.toByte(), 0x61, 0x01))
                if (it % 2 == 0) reset() else close()
            }
        }
        repeat(3) { assertEquals("Hello", client.get("coap+tcp://127.0.0.1:${listener.localEndpoint.port}/hello").payloadAsText()) }
        client.close()
        server.close()
    }
}
