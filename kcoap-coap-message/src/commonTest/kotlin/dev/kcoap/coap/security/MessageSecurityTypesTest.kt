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

    /** The one thing a security layer may leave out: nothing it protects is cached then. */
    @Test
    fun aSecurityLayerThatSaysNothingAboutCachingIsNotCached() = runTest {
        val security = object : ClientMessageSecurity {
            override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

            override suspend fun protectRequest(
                request: CoapMessage,
                peer: Endpoint,
                maxMessageSize: Int,
            ) = object : ProtectedRequest {
                override val message = request
                override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)
                override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null
                override suspend fun onExchangeEnded() {}
            }
        }
        val request = CoapMessage.request(CoapCode.GET)
        val peer = Endpoint.Udp("192.0.2.1", 5683)

        assertNull(security.cacheScope(request, peer))
        assertNull(security.protectRequest(request, peer, maxMessageSize = 1152).cacheScope)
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
