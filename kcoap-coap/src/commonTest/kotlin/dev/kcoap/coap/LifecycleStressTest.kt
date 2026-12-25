package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.Stress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

/**
 * Endpoints, servers and clients that start and end on several threads at once, in every way the KDoc of
 * [CoapEndpoint] names: one terminal transition, that everybody who waits for it hears of.
 */
class LifecycleStressTest {
    private val quiet = CoapEndpointConfig { loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.WARN }) }

    private fun uriOf(endpoint: CoapEndpoint, path: String): String =
        "coap://127.0.0.1:${(endpoint.transport as InMemoryTransport).localEndpoint.port}$path"

    /** The first requests race the start of the server: they are answered, since datagrams wait until a server attaches. */
    @Test
    fun requestsThatRaceTheStartOfTheServerAreAnswered() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 60) {
            val network = InMemoryNetwork()
            val endpoint = CoapEndpoint(network.attach(), background, quiet)
            val client = CoapClient(network.attach(), background, endpointConfig = quiet)
            val uri = uriOf(endpoint, "/hello")
            val results = Stress.race<Any>(
                { CoapServer(endpoint) { resource("hello") { get { CoapResponse.content("Hello") } } } },
                { client.get(uri).payloadAsText() },
                { client.get(uri).payloadAsText() },
                { client.get(uri).payloadAsText() },
            ).map { it.getOrThrow() }
            assertEquals(listOf<Any>("Hello", "Hello", "Hello"), results.drop(1))
        }
    }

    /** close() from several callers, on the server and on its endpoint, and the end of the scope, all at once. */
    @Test
    fun everyWayToEndAnEndpointAtOnceEndsItOnce() = runTest(timeout = 2.minutes) {
        Stress.run(iterations = 100) {
            val network = InMemoryNetwork()
            val owner = Job(background.coroutineContext[Job])
            val scope = CoroutineScope(background.coroutineContext + owner)
            val server = CoapServer(network.attach(), scope, endpointConfig = quiet) {
                resource("silent") { get { awaitCancellation() } }
            }
            val client = CoapClient(network.attach(), scope, endpointConfig = quiet)
            val endpoint = server.endpoint
            val uri = uriOf(endpoint, "/silent")

            val results = Stress.race<Any?>(
                { client.get(uri) },
                { endpoint.close() },
                { server.close() },
                { if (iteration % 2 == 0) owner.cancel() else client.close() },
                { client.close() },
                { endpoint.awaitClosed() },
                { client.endpoint.awaitClosed() },
            )
            // Nobody answers: the request ends with its endpoint, or with a Reset when the server went first.
            val failure = assertIs<CoapException>(results.first().exceptionOrNull(), "the request")
            assertContains(setOf(CoapException.Reason.CLOSED, CoapException.Reason.RESET), failure.reason, "$failure")
            results.drop(1).forEach { it.getOrThrow() }
            assertSame(endpoint.closeCause, endpoint.awaitClosed(), "one cause, for whoever asks")
            assertTrue(client.endpoint.isClosed)
            assertEquals(0, endpoint.exchangeCount() + client.endpoint.exchangeCount())
            // And it stays closed.
            assertEquals(CoapException.Reason.CLOSED, assertFailsWith<CoapException> { client.get(uri) }.reason)
            server.close()
        }
    }
}
