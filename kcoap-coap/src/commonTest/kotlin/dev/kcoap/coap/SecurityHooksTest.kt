package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.RawPeer
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * What the stack tells a client's message security beyond the messages: how large one may be, and that the exchange
 * of a request ended, whatever ended it. A layer that knows neither keeps working (the defaults of the SPI).
 */
class SecurityHooksTest {
    /** Leaves messages as they are and records the hooks; [onProtect] runs before a request counts as protected. */
    private class Recording(private val onProtect: suspend () -> Unit = {}) : ClientMessageSecurity {
        val limits = mutableListOf<Int>()
        val ended = mutableListOf<String>()
        var failure: Exception? = null

        override suspend fun protectRequest(request: CoapMessage, peer: Endpoint): ProtectedRequest = error("the stack gives the limit")

        override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest {
            limits += maxMessageSize
            onProtect()
            return object : ProtectedRequest {
                override val message = request

                override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)

                override suspend fun onExchangeEnded() {
                    ended += request.options.path
                    failure?.let { throw it }
                }
            }
        }
    }

    @Test
    fun theLayerIsToldTheLimitOfTheLinkAndTheEndOfEveryExchange() = runTest {
        val fixture = StackFixture(this)
        val security = Recording()
        val server = fixture.server { resource("hello") { get { CoapResponse.content("Hello") } } }
        val silent = RawPeer(fixture.transport())
        val config = CoapClientConfig { this.security = security; requestTimeout = 30.seconds }
        val client = fixture.client(config)
        val base = fixture.uri(server)

        assertEquals("Hello", client.get("$base/hello").payloadAsText())
        assertEquals(listOf(1152), security.limits)
        assertEquals(listOf("/hello"), security.ended, "answered")

        val lost = assertFailsWith<CoapException> { client.get("coap://127.0.0.1:${silent.address.port}/lost") }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, lost.reason)
        assertEquals("/lost", security.ended.last(), "timed out")

        val cancelled = launch { client.get("coap://127.0.0.1:${silent.address.port}/cancelled") }
        delay(1.seconds)
        cancelled.cancelAndJoin()
        assertEquals("/cancelled", security.ended.last(), "cancelled")

        val big = CoapRequest(CoapCode.GET, CoapUri.parse("$base/big?${"q".repeat(200)}" + "&${"q".repeat(200)}".repeat(9)))
        assertFailsWith<CoapException> { client.request(big) }
        assertEquals("/big", security.ended.last(), "never sent")
        assertEquals(4, security.ended.size, "once each")
        client.close()
    }

    /** The end of the exchange is not the caller's business: a layer that fails on it is logged. */
    @Test
    fun aLayerThatFailsAtTheEndDoesNotCostTheResponse() = runTest {
        val fixture = StackFixture(this)
        val security = Recording().apply { failure = IllegalStateException("broken") }
        val server = fixture.server { resource("hello") { get { CoapResponse.content("Hello") } } }
        val client = fixture.client(CoapClientConfig { this.security = security })
        assertEquals("Hello", client.get("${fixture.uri(server)}/hello").payloadAsText())
        assertEquals(listOf("/hello"), security.ended)
        client.close()
    }

    /** A layer cancelled while it protects has no request to end. */
    @Test
    fun aRequestCancelledWhileItIsProtectedIsNotReported() = runTest {
        val fixture = StackFixture(this)
        val security = Recording { awaitCancellation() }
        val client = fixture.client(CoapClientConfig { this.security = security })
        val request = launch { client.get("coap://127.0.0.1:1/x") }
        delay(1.seconds)
        request.cancelAndJoin()
        assertTrue(security.ended.isEmpty())
        client.close()
    }

    /** An implementation of 0.1.0 knows neither hook. */
    @Test
    fun anImplementationWithoutTheHooksWorksAsBefore() = runTest {
        val old = object : ClientMessageSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint): ProtectedRequest = object : ProtectedRequest {
                override val message = request

                override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)
            }
        }
        val fixture = StackFixture(this)
        val server = fixture.server { resource("hello") { get { CoapResponse.content("Hello") } } }
        val client = fixture.client(CoapClientConfig { security = old })
        assertEquals("Hello", client.get("${fixture.uri(server)}/hello").payloadAsText())
        client.close()
    }
}
