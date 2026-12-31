package dev.kcoap.coap

import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * Cancelling the scope of an endpoint is a way to end it, and closes its transports, whenever it comes. On a dispatcher
 * that queues, as the one of `runTest` or a UI thread does, a coroutine that was launched just before is cancelled
 * before its first line.
 */
class ConnectionScopeTest {
    private fun TestScope.queueingScope() = CoroutineScope(coroutineContext + Job())

    private suspend fun assertAllClosed(fixture: ReliableFixture, endpoint: CoapEndpoint) {
        withTimeout(1.minutes) { endpoint.awaitClosed() }
        val sides = fixture.connections.connections()
        assertEquals(2, sides.size, "one connection was opened")
        assertTrue(sides.all { it.isClosed }, "nobody else would close it")
        assertEquals(0, endpoint.stats().connections)
    }

    @Test
    fun anAcceptedConnectionIsClosedWhenTheScopeEndsBeforeItsWriterRan() = runTest {
        val fixture = ReliableFixture(this)
        val scope = queueingScope()
        val config = fixture.endpointConfig().toBuilder().apply {
            eventListener = EndpointEventListener { if (it is EndpointEvent.ConnectionOpened) scope.cancel() }
        }.build()
        val endpoint = CoapEndpoint(scope, config, listeners = listOf(fixture.listen())).also { it.attach() }
        fixture.connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683))
        assertAllClosed(fixture, endpoint)
    }

    @Test
    fun anOpenedConnectionIsClosedWhenTheScopeEndsBeforeItsWriterRan() = runTest {
        val fixture = ReliableFixture(this)
        fixture.listen()
        val scope = queueingScope()
        val config = fixture.endpointConfig().toBuilder().apply {
            eventListener = EndpointEventListener { if (it is EndpointEvent.ConnectionOpened) scope.cancel() }
        }.build()
        val endpoint = CoapEndpoint(scope, config, connectors = listOf(fixture.connections.connector))
        val request = async { runCatching { endpoint.ping(Endpoint.Tcp("127.0.0.1", 5683)) }.exceptionOrNull() }
        assertAllClosed(fixture, endpoint)
        assertIs<CoapException>(request.await())
    }

    /** The scope is over, and the endpoint has not noticed yet: its coroutine that does waits in the same queue. */
    @Test
    fun aConnectionThatArrivesAfterTheScopeEndedIsClosed() = runTest {
        val fixture = ReliableFixture(this)
        val scope = queueingScope()
        val inner = fixture.listen()
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept().also { scope.cancel() }
        }
        val endpoint = CoapEndpoint(scope, fixture.endpointConfig(), listeners = listOf(listener)).also { it.attach() }
        fixture.connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683))
        assertAllClosed(fixture, endpoint)
    }

    @Test
    fun aConnectionThatOpensAfterTheScopeEndedIsClosed() = runTest {
        val fixture = ReliableFixture(this)
        fixture.listen()
        val scope = queueingScope()
        val inner = fixture.connections.connector
        val connector = object : Connector by inner {
            override suspend fun connect(peer: Endpoint): Connection = inner.connect(peer).also { scope.cancel() }
        }
        val endpoint = CoapEndpoint(scope, fixture.endpointConfig(), connectors = listOf(connector))
        val request = async { runCatching { endpoint.ping(Endpoint.Tcp("127.0.0.1", 5683)) }.exceptionOrNull() }
        runCurrent()
        assertAllClosed(fixture, endpoint)
        assertIs<CoapException>(request.await())
    }
}
