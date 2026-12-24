package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.test.runTest

/** What the buffers below a connection do to it: small ones that fill up both ways. */
class TransportBufferTest {
    private fun ReliableFixture.closeReasons(): List<String> = events.filterIsInstance<EndpointEvent.ConnectionClosed>().map { it.reason }

    /** A side that takes a write while its peer has less than 16 KiB to read; [there] and [here] count that. */
    private class Bounded(
        private val inner: InMemoryByteStream,
        private val there: MutableStateFlow<Int>,
        private val here: MutableStateFlow<Int>,
    ) : ByteStreamConnection by inner {
        override suspend fun write(bytes: ByteArray) {
            there.first { it < 16 * 1024 }
            there.update { it + bytes.size }
            inner.write(bytes)
        }

        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int =
            inner.read(into, offset, length).also { count -> if (count > 0) here.update { it - count } }
    }

    /**
     * Both ends are client and server (RFC 8323 §3.3) and send more large requests than the other handles at once. The
     * responses wait behind the requests, so both sides refuse, and the refusals must not keep either from reading.
     */
    @Test
    fun twoPeersThatRefuseEachOthersRequestsGoOnReading() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val toServer = MutableStateFlow(0)
        val toClient = MutableStateFlow(0)
        val inner = fixture.listen()
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { Bounded(it as InMemoryByteStream, toClient, toServer) }
        }
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection =
                Bounded(fixture.connections.connector.connect(peer) as InMemoryByteStream, toServer, toClient)
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(maxMessageSize = 65_536)).toBuilder()
            .apply { maxConcurrentRequestsPerConnection = 4 }.build()
        val opener = CoapEndpoint(backgroundScope, config, connectors = listOf(connector))
        val acceptor = CoapEndpoint(backgroundScope, config, listeners = listOf(listener))
        for (endpoint in listOf(opener, acceptor)) CoapServer(endpoint) { resource("r") { post { CoapResponse.changed() } } }
        assertTrue(opener.ping(Endpoint.Tcp("127.0.0.1", 5683)))

        val calls = listOf(CoapClient(opener) to 5683, CoapClient(acceptor) to 40_000).flatMap { (client, port) ->
            List(60) { async { client.post("coap+tcp://127.0.0.1:$port/r", ByteArray(60_000)).code } }
        }
        val answers = calls.map { call -> runCatching { call.await() } }
        assertEquals(emptyList(), fixture.closeReasons())
        assertEquals(setOf(CoapCode.CHANGED, CoapCode.SERVICE_UNAVAILABLE), answers.map { it.getOrThrow() }.toSet())
        assertTrue(fixture.now < 30.seconds, "nobody waited for a timeout: ${fixture.now}")
    }
}
