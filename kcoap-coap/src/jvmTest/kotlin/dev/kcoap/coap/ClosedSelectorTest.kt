package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import io.ktor.network.selector.SelectorManager
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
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
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * An application may share one ktor `SelectorManager` between kcoap and its other sockets. Closing it fails every
 * waiting socket with a `CancellationException` of ktor's, while nobody cancelled the endpoint: over real sockets, since
 * how ktor reports it is what matters here (`TransportCancellationTest` covers the paths on virtual time).
 */
class ClosedSelectorTest {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val records = CopyOnWriteArrayList<LogRecord>()
    private val config = CoapEndpointConfig {
        loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.TRACE; sink = LogSink { records += it } })
    }
    private val errors: List<String> get() = records.filter { it.level == LogLevel.ERROR }.map { it.message }
    private val warnings: List<String> get() = records.filter { it.level == LogLevel.WARN }.map { it.message }

    private fun test(block: suspend CoroutineScope.() -> Unit): Unit = runBlocking {
        try {
            withTimeout(30.seconds) { block() }
        } finally {
            scope.cancel()
        }
    }

    private val patient = CoapClientConfig { requestTimeout = 10.minutes }

    @Test
    fun aDatagramEndpointWhoseSelectorClosesFailsItsRequests() = test {
        val asked = CompletableDeferred<Unit>()
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = CoapServer(CoapEndpoint(transport, scope, CoapEndpointConfig.Default)) {
            resource("slow") { get { asked.complete(Unit); awaitCancellation() } }
        }
        val selector = SelectorManager(Dispatchers.IO)
        val endpoint = CoapEndpoint(KtorUdpTransport.bind("127.0.0.1", selector = selector), scope, config)
        val pending = async { runCatching { CoapClient(endpoint, patient).get("coap://127.0.0.1:${transport.localEndpoint.port}/slow") } }
        asked.await()

        selector.close()

        assertEquals(CoapException.Reason.TRANSPORT_FAILED, assertIs<CoapException>(pending.await().exceptionOrNull()).reason)
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, endpoint.awaitClosed().reason)
        assertEquals(listOf("The datagram transport failed; the endpoint closes"), errors)
        server.close()
    }

    @Test
    fun aConnectionWhoseSelectorClosesFailsItsRequestsAndFreesItsPlace() = test {
        val asked = CompletableDeferred<Unit>()
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope) {
            resource("slow") { get { asked.complete(Unit); awaitCancellation() } }
        }
        val selector = SelectorManager(Dispatchers.IO)
        val endpoint = CoapEndpoint(scope, config, connectors = listOf(KtorTcpConnector(selector)))
        val client = CoapClient(endpoint, patient)
        val uri = "coap+tcp://127.0.0.1:${listener.localEndpoint.port}/slow"
        val pending = async { runCatching { client.get(uri) } }
        asked.await()

        selector.close()

        assertEquals(CoapException.Reason.CONNECTION_CLOSED, assertIs<CoapException>(pending.await().exceptionOrNull()).reason)
        // Not sent into the dead connection, where it would wait for its timeout.
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, assertIs<CoapException>(runCatching { client.get(uri) }.exceptionOrNull()).reason)
        assertEquals(emptyList(), errors)
        server.close()
    }

    @Test
    fun aListenerWhoseSelectorClosesIsLogged() = test {
        val selector = SelectorManager(Dispatchers.IO)
        val server = CoapServer(listOf(KtorTcpListener.bind("127.0.0.1", selector = selector)), scope, endpointConfig = config) {}
        selector.close()
        while (warnings.isEmpty()) delay(10.milliseconds)
        // It is tried again, since most failures pass; this one does not, and is logged once in ten minutes only.
        delay(500.milliseconds)
        assertEquals("Accepting coap+tcp connections failed (1 in a row); trying again", warnings.single())
        server.close()
    }

    /** The transports close their own selector too, which is no failure: the endpoint asked for it. */
    @Test
    fun closingAnEndpointLogsNoFailure() = test {
        repeat(20) {
            val listener = KtorTcpListener.bind("127.0.0.1")
            val udp = KtorUdpTransport.bind("127.0.0.1")
            val endpoint = CoapEndpoint(scope, config, udp, listeners = listOf(listener))
            val server = CoapServer(endpoint) { resource("r") { get { CoapResponse.content("ok") } } }
            val client = CoapClient(CoapEndpoint(scope, config, KtorUdpTransport.bind("127.0.0.1"), connectors = listOf(KtorTcpConnector())))
            assertEquals("ok", client.get("coap://127.0.0.1:${udp.localEndpoint.port}/r").payloadAsText())
            assertEquals("ok", client.get("coap+tcp://127.0.0.1:${listener.localEndpoint.port}/r").payloadAsText())
            for (closing in listOf(client.endpoint, server.endpoint)) {
                closing.close()
                closing.awaitClosed()
            }
        }
        assertEquals(emptyList(), errors + warnings)
    }
}
