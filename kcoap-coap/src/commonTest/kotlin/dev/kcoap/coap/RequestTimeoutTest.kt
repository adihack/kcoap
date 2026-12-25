package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.times
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** Message security that does [before] before it protects a request; those for `/keys` are its own, unprotected. */
internal class BusySecurity(private val before: suspend () -> Unit) : ClientMessageSecurity {
    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest? {
        if (request.options.path == "/keys") return null
        before()
        return object : SimpleProtected {
            override val message = request
            override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)
        }
    }
}

/**
 * `CoapClientConfig.requestTimeout` bounds sending a request too, not only the wait for its response, but not what
 * message security sends itself meanwhile.
 */
class RequestTimeoutTest {
    private suspend fun TestScope.stalledPuts(
        qBlock: QBlockClientConfig = QBlockClientConfig(),
        security: ClientMessageSecurity? = null,
    ): List<Pair<CoapException.Reason?, Boolean>> {
        val fixture = ReliableFixture(this, chunkSize = 100_000)
        val large = ReliableTransportConfig(maxMessageSize = 1_000_000)
        val server = fixture.server(endpointConfig = fixture.endpointConfig(large)) { resource("r") { put { CoapResponse.changed() } } }
        val connector = StallingConnector(fixture.connections.connector)
        val client = CoapClient(
            CoapEndpoint(backgroundScope, fixture.endpointConfig(large), connectors = listOf(connector)),
            CoapClientConfig {
                requestTimeout = 5.seconds
                this.qBlock = qBlock
                this.security = security
            },
        )
        assertEquals(CoapCode.CHANGED, client.put(fixture.uri("/r"), ByteArray(10)).code)
        connector.isStalled = true

        val started = fixture.now
        // Enough to fill the connection's queue for a server that does not read, also under message security.
        val outcomes = List(CALLS) {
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
        for (security in listOf(null, BusySecurity {})) {
            val outcomes = stalledPuts(security = security)
            assertEquals(List(CALLS) { CoapException.Reason.RESPONSE_TIMEOUT to true }, outcomes)
        }
    }

    @Test
    fun aServerThatStopsReadingEndsAQBlockUploadToo() = runTest(timeout = 60.seconds) {
        val outcomes = stalledPuts(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, onReliableTransports = true))
        assertTrue(outcomes.all { it == (CoapException.Reason.RESPONSE_TIMEOUT to true) }, "$outcomes")
    }

    @Test
    fun aConnectionThatDoesNotOpenEndsTheCallWithinItsTimeout() = runTest {
        val fixture = ReliableFixture(this)
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection = awaitCancellation()
        }
        for (mode in listOf(QBlockMode.OFF, QBlockMode.ASSUME_SUPPORTED)) {
            val client = CoapClient(
                CoapEndpoint(backgroundScope, fixture.endpointConfig(), connectors = listOf(connector)),
                CoapClientConfig {
                    requestTimeout = 5.seconds
                    qBlock = QBlockClientConfig(mode, onReliableTransports = true)
                },
            )
            val started = fixture.now
            val error = assertFailsWith<CoapException> { client.get(fixture.uri("/r")) }
            assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
            assertEquals(5.seconds, fixture.now - started)
            assertEquals(0, client.endpoint.exchangeCount())
            client.close()
        }
    }

    /** A client with [BusySecurity] on a link with a round trip of 1.8 s, and `/keys` and `/r` on the server. */
    private class BusyClient(val fixture: StackFixture, val client: CoapClient, val uri: String)

    private suspend fun TestScope.busyClient(before: suspend (CoapClient, uri: String) -> Unit): BusyClient {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 900.milliseconds)
        val server = fixture.server {
            resource("keys") { get { CoapResponse.content("key") } }
            resource("r") { get { CoapResponse.content("answer") } }
        }
        lateinit var client: CoapClient
        val config = CoapClientConfig {
            requestTimeout = 5.seconds
            security = BusySecurity { before(client, fixture.uri(server)) }
        }
        client = fixture.client(config)
        return BusyClient(fixture, client, fixture.uri(server))
    }

    /** A handshake in `protectRequest`, for example: each of its requests has the timeout, not all of them together. */
    @Test
    fun theRequestsOfMessageSecurityDoNotCount() = runTest {
        val busy = busyClient { client, uri -> repeat(4) { client.get("$uri/keys") } }
        assertEquals("answer", busy.client.get(busy.uri + "/r").payloadAsText())
        assertEquals(5 * 1.8.seconds, busy.fixture.now)
    }

    @Test
    fun aRequestOfMessageSecurityThatGetsNoAnswerEndsTheCall() = runTest {
        val busy = busyClient { client, uri ->
            client.get("$uri/keys")
            client.get("coap://192.0.2.99/keys")
        }
        val error = assertFailsWith<CoapException> { busy.client.get(busy.uri + "/r") }
        assertEquals(CoapException.Reason.SECURITY, error.reason)
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, assertIs<CoapException>(error.cause).reason)
        assertEquals(1.8.seconds + 5.seconds, busy.fixture.now)
    }

    /** A sequence number store or a key store, for example, before anything was sent and after. */
    @Test
    fun messageSecurityThatHangsEndsTheCallWithinItsTimeout() = runTest {
        for (requests in 0..1) {
            val busy = busyClient { client, uri ->
                repeat(requests) { client.get("$uri/keys") }
                awaitCancellation()
            }
            val error = assertFailsWith<CoapException> { busy.client.get(busy.uri + "/r") }
            assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
            assertEquals(requests * 1.8.seconds + 5.seconds, busy.fixture.now)
            assertEquals(0, busy.client.endpoint.exchangeCount())
        }
    }

    private companion object {
        const val CALLS = 10
    }
}
