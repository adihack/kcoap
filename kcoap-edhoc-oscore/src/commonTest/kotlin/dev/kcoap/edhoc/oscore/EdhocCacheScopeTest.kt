package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.client.resolvePeer
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** A client with a response cache and EDHOC: the layers around OSCORE pass its scope on, and every session has its own. */
class EdhocCacheScopeTest {
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val get = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }

    /** A layer whose requests all belong to [scope]. */
    private class Scoped(private val scope: CacheScope?) : ClientMessageSecurity {
        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = scope
        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest = object : ProtectedRequest {
            override val message: CoapMessage get() = request
            override val cacheScope: CacheScope? get() = scope

            override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int): ProtectedRequest =
                protectRequest(request, peer, maxMessageSize)

            override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)
            override suspend fun onExchangeEnded() {}
        }
    }

    @Test
    fun theCombinedRequestHasTheScopeOfTheLayerItWraps() = runTest {
        val scope = CacheScope()
        val security = CombinedRequestSecurity(Scoped(scope), message3 = byteArrayOf(1))

        assertSame(scope, security.cacheScope(get, peer))
        val combined = security.protectRequest(get, peer)

        assertTrue(checkNotNull(combined).message.options.edhoc, "message_3 goes along")
        assertSame(scope, combined.cacheScope)
        assertNull(CombinedRequestSecurity(Scoped(null), message3 = byteArrayOf(1)).cacheScope(get, peer))
    }

    @Test
    fun theContextOfTheCombinedRequestIsOfUseOnceTheServerHasMessage3() = runTest {
        val security = CombinedRequestSecurity(Scoped(CacheScope()), message3 = byteArrayOf(1))
        val combined = checkNotNull(security.protectRequest(get, peer))

        assertNull(combined.protectInSameContext(get, maxMessageSize = 1152), "the server would not know it")
        combined.unprotectResponse(CoapMessage.response(get, CoapCode.CONTENT))
        assertSame(get, combined.protectInSameContext(get, maxMessageSize = 1152)?.message)
    }

    @Test
    fun aPeerHasTheScopeOfWhatIsInstalledForIt() = runTest {
        val scope = CacheScope()
        val security = PeerSecurity().apply { install(peer, Scoped(scope)) }

        assertSame(scope, security.cacheScope(get, peer))
        assertSame(scope, security.protectRequest(get, peer)?.cacheScope)

        security.install(peer, Scoped(null))
        assertNull(security.cacheScope(get, peer))
    }

    @Test
    fun whatAPeerSecuritySendsUnprotectedHasTheScopeOfThat() = runTest {
        val edhoc = CoapMessage.request(CoapCode.GET) { options { uriPath(".well-known/edhoc") } }
        val security = PeerSecurity().apply { install(peer, Scoped(CacheScope())) }

        assertSame(CacheScope.Unprotected, security.cacheScope(edhoc, peer))
        assertSame(CacheScope.Unprotected, PeerSecurity(allowUnprotected = true).cacheScope(get, peer))
        assertFailsWith<MessageSecurityException> { PeerSecurity().cacheScope(get, peer) }
    }

    @Test
    fun everySessionStartsWithNothing() = runTest {
        val stack = edhocStack(responseCache = ResponseCacheConfig())
        stack.startCombined()

        repeat(3) { assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText()) }
        assertTrue(stack.sent.last().options.edhoc)
        assertEquals(1, stack.handled.size, "the response to the request with message_3 is kept")

        stack.startCombined()
        repeat(3) { stack.client.get(stack.uri("/lights")) }
        assertEquals(2, stack.handled.size, "the new session asked once")

        stack.security.remove(stack.client.resolvePeer(CoapUri.parse(stack.uri("/lights"))))
        val failure = assertFailsWith<CoapException> { stack.client.get(stack.uri("/lights")) }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        stack.close()
    }

    /** message_3 goes ahead of a Non-confirmable request, sent unprotected through the same client while that is protected. */
    @Test
    fun aResponseIsKeptThoughMessage3WentAheadOfItsRequest() = runTest {
        val stack = edhocStack(responseCache = ResponseCacheConfig())
        stack.startCombined()

        repeat(3) { stack.client.get(stack.uri("/lights")) { nonConfirmable() } }

        assertEquals(1, stack.continuations().size)
        assertEquals(1, stack.handled.size)
        stack.close()
    }
}
