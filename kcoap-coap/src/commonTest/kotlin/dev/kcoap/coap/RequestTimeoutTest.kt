package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** `CoapClientConfig.requestTimeout` bounds sending a request too, not only the wait for its response. */
class RequestTimeoutTest {
    /** Connections whose peer stops reading: once [isStalled], a write waits until [resume]. */
    private class Stalling(private val inner: Connector) : Connector by inner {
        var isStalled = false
        val resume = CompletableDeferred<Unit>()

        override suspend fun connect(peer: Endpoint): Connection {
            val connection = inner.connect(peer) as ByteStreamConnection
            return object : ByteStreamConnection by connection {
                override suspend fun write(bytes: ByteArray) {
                    if (isStalled) resume.await()
                    connection.write(bytes)
                }
            }
        }
    }

    private suspend fun TestScope.stalledPuts(qBlock: QBlockClientConfig): List<Pair<CoapException.Reason?, Boolean>> {
        val fixture = ReliableFixture(this, chunkSize = 100_000)
        val large = ReliableTransportConfig(maxMessageSize = 1_000_000)
        val server = fixture.server(endpointConfig = fixture.endpointConfig(large)) { resource("r") { put { CoapResponse.changed() } } }
        val connector = Stalling(fixture.connections.connector)
        val client = CoapClient(
            CoapEndpoint(backgroundScope, fixture.endpointConfig(large), connectors = listOf(connector)),
            CoapClientConfig {
                requestTimeout = 5.seconds
                this.qBlock = qBlock
            },
        )
        assertEquals(CoapCode.CHANGED, client.put(fixture.uri("/r"), ByteArray(10)).code)
        connector.isStalled = true

        val started = fixture.now
        val outcomes = List(4) {
            async {
                val error = runCatching { client.put(fixture.uri("/r"), ByteArray(200_000)) }.exceptionOrNull() as? CoapException
                error?.reason to (fixture.now - started <= 11.seconds)
            }
        }.awaitAll()
        delay(1.seconds)
        assertEquals(0, client.endpoint.exchangeCount(), "nothing is left of requests that were never sent")
        server.close()
        return outcomes
    }

    @Test
    fun aServerThatStopsReadingEndsEveryCallWithAResponseTimeout() = runTest(timeout = 60.seconds) {
        val outcomes = stalledPuts(QBlockClientConfig())
        assertEquals(List(4) { CoapException.Reason.RESPONSE_TIMEOUT to true }, outcomes)
    }

    @Test
    fun aServerThatStopsReadingEndsAQBlockUploadToo() = runTest(timeout = 60.seconds) {
        val outcomes = stalledPuts(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, onReliableTransports = true))
        assertTrue(outcomes.all { it == (CoapException.Reason.RESPONSE_TIMEOUT to true) }, "$outcomes")
    }
}
