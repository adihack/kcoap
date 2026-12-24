package dev.kcoap.coap.security

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * The values of the message-security SPI on their own. How the stack acts on them is tested in kcoap-coap
 * (`MessageSecurityTest`, `AccessPolicyTest`, `UnverifiedResponseTest`).
 */
class MessageSecurityTypesTest {
    @Test
    fun rfc8613Section8_2AFailedVerificationIsAnUnprotectedBadRequestByDefault() {
        val failure = MessageSecurityException("Decryption failed")
        assertEquals("Decryption failed", failure.message)
        assertEquals(CoapCode.BAD_REQUEST, failure.responseCode)
        assertNull(failure.diagnostic)
        assertNull(failure.errorPayload)
        assertNull(failure.contentFormat)
        assertNull(failure.cause)
    }

    @Test
    fun aStructuredErrorBodyIsCopiedInAndOut() {
        val cause = IllegalStateException("no context")
        val body = byteArrayOf(1, 2)
        val failure = MessageSecurityException("refused", CoapCode.UNAUTHORIZED, "Security context not found", cause, body, 64)
        body[0] = 9
        assertContentEquals(byteArrayOf(1, 2), failure.errorPayload, "a later change of the caller's array does not reach it")
        failure.errorPayload!![1] = 9
        assertContentEquals(byteArrayOf(1, 2), failure.errorPayload, "a change of a returned array does not reach it")
        assertEquals(CoapCode.UNAUTHORIZED, failure.responseCode)
        assertEquals("Security context not found", failure.diagnostic)
        assertEquals(64, failure.contentFormat)
        assertSame(cause, failure.cause)
    }

    @Test
    fun anUnprotectedRequestRequiresNoChallengeAndStaysCurrentUnlessItSaysSo() = runTest {
        val request = object : UnprotectedRequest {
            override val message = CoapMessage.request(CoapCode.GET)
            override val identity = object : SecurityIdentity {
                override val description = "test peer"
            }

            override suspend fun protectResponse(response: CoapMessage) = response
        }
        assertNull(request.challenge)
        assertTrue(request.isCurrent(), "a layer whose contexts cannot be withdrawn has nothing to add")
        // Nor does one that keeps every context care about observations.
        request.onObservationAdded()
        request.onObservationRemoved()
    }

    /** A security layer with only what it has to have, as one written for kcoap 0.1.0. */
    private val minimal = object : ClientMessageSecurity {
        override suspend fun protectRequest(request: CoapMessage, peer: Endpoint) = object : ProtectedRequest {
            override val message = request
            override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)
        }
    }

    /** The stack passes the limit of the link and says when an exchange ends, whether a layer cares or not. */
    @Test
    fun aSecurityLayerThatSendsNothingOfItsOwnNeedsNeitherTheLimitNorTheEndOfAnExchange() = runTest {
        val security: ClientMessageSecurity = minimal
        val request = CoapMessage.request(CoapCode.GET)

        val protected = security.protectRequest(request, Endpoint.Udp("192.0.2.1", 5683), maxMessageSize = 1)!!
        assertSame(request, protected.message)
        repeat(2) { protected.onExchangeEnded() }
        val response = CoapMessage.response(request, CoapCode.CONTENT)
        assertSame(response, protected.unprotectResponse(response).message)
    }

    /** A security layer written before there was a response cache: nothing it protects may be cached. */
    @Test
    fun aSecurityLayerThatSaysNothingAboutCachingIsNotCached() = runTest {
        val security = minimal
        val request = CoapMessage.request(CoapCode.GET)
        val peer = Endpoint.Udp("192.0.2.1", 5683)

        assertNull(security.cacheScope(request, peer))
        assertNull(security.protectRequest(request, peer).cacheScope)
    }

    @Test
    fun cacheScopesAreEqualToThemselvesOnly() {
        val scope = CacheScope()

        assertEquals(scope, scope)
        assertNotEquals(scope, CacheScope())
        assertNotEquals(scope, CacheScope.Unprotected)
        assertEquals(listOf("CacheScope", "CacheScope.Unprotected"), listOf(scope, CacheScope.Unprotected).map { it.toString() })
    }

    @Test
    fun responseVerificationsShowTheCodeAndTheReasonButNoPayload() {
        val content = CoapMessage.build {
            code = CoapCode.CONTENT
            payload("secret")
        }
        val verified = ResponseVerification.Verified(content)
        assertSame(content, verified.message)
        assertEquals("Verified(2.05 Content)", verified.toString())

        val unauthorized = CoapMessage.build { code = CoapCode.UNAUTHORIZED }
        val unverified = ResponseVerification.Unverified(unauthorized, "unprotected error")
        assertSame(unauthorized, unverified.message)
        assertEquals("unprotected error", unverified.reason)
        assertEquals("Unverified(4.01 Unauthorized: unprotected error)", unverified.toString())
    }
}
